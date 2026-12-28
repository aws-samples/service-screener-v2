"""elasticache.LatestInstance must compare the node family with real family names."""
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.elasticache.drivers.ElasticacheRedis import ElasticacheRedis  # noqa: E402
from utils.Tools import aws_get_latest_instance_generations  # noqa: E402


def _redis(nodeType, driverInfo):
    cluster = {'ARN': 'arn:aws:elasticache:us-east-1:123456789012:cluster:c1',
               'Engine': 'redis', 'CacheNodeType': nodeType}
    return ElasticacheRedis(cluster, None, driverInfo)


def test_latest_generations_are_family_names():
    families = {'t4g', 't3a', 't2', 'm5', 'r7g', 'r7i', 'r6gd', 'c7gn'}
    assert aws_get_latest_instance_generations(families) == {'t4g', 'm5', 'r7g', 'r7i', 'c7gn'}


@pytest.mark.parametrize('nodeType, want', [
    ('cache.r7g.large', None),
    ('cache.c7gn.large', None),
    ('cache.r6g.large', [-1, 'r6g.large']),
])
def test_latest_instance(nodeType, want):
    latest = aws_get_latest_instance_generations({'r6g', 'r7g', 'c7gn'})
    d = _redis(nodeType, {'latest_instances': {'redis': latest}})
    d._checkLatestInstanceFamily()
    assert d.results.get('LatestInstance') == want


def test_r_instance_type_names_the_node_type():
    d = _redis('cache.c7gn.large', {})
    d._checkRInstanceFamily()
    assert d.results['RInstanceType'] == [-1, 'c7gn.large']
