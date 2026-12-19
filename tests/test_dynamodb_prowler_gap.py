"""DynamoDB Accelerator (DAX) rules ported from Prowler (lane L5)."""
import os
import sys
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.dynamodb.Dynamodb import Dynamodb  # noqa: E402
from services.dynamodb.drivers.DynamoDbDax import DynamoDbDax  # noqa: E402


@pytest.fixture(autouse=True)
def _config():
    Config.init()
    yield
    Config.init()


GOOD = {'ClusterName': 'good', 'ClusterArn': 'arn:aws:dax:us-east-1:1:cache/good', 'Status': 'available',
        'SSEDescription': {'Status': 'ENABLED'}, 'ClusterEndpointEncryptionType': 'TLS',
        'Nodes': [{'AvailabilityZone': 'us-east-1a'}, {'AvailabilityZone': 'us-east-1b'},
                  {'AvailabilityZone': 'us-east-1c'}]}
BAD = {'ClusterName': 'bad', 'ClusterArn': 'arn:aws:dax:us-east-1:1:cache/bad', 'Status': 'available',
       'SSEDescription': {'Status': 'DISABLED'}, 'ClusterEndpointEncryptionType': 'NONE',
       'Nodes': [{'AvailabilityZone': 'us-east-1a'}, {'AvailabilityZone': 'us-east-1a'}]}


@pytest.mark.parametrize('check, key', [
    ('_checkDaxEncryptionAtRestDisabled', 'daxEncryptionAtRestDisabled'),
    ('_checkDaxEncryptionInTransitDisabled', 'daxEncryptionInTransitDisabled'),
    ('_checkDaxSingleAz', 'daxSingleAz'),
])
def test_dax_rules(check, key):
    for cluster, want in ((BAD, -1), (GOOD, 1)):
        d = DynamoDbDax(cluster)
        getattr(d, check)()
        assert d.results[key][0] == want, (cluster['ClusterName'], d.results)


def test_dax_missing_fields_flagged():
    d = DynamoDbDax({'ClusterName': 'x'})
    for check in ('_checkDaxEncryptionAtRestDisabled', '_checkDaxEncryptionInTransitDisabled', '_checkDaxSingleAz'):
        getattr(d, check)()
    assert {v[0] for v in d.results.values()} == {-1}


class _DynamodbNoInit(Dynamodb):
    # Bypass Service.__init__ (session/config) and its reporting __del__.
    def __del__(self):
        pass


def _service(dax):
    svc = object.__new__(_DynamodbNoInit)
    svc.daxClient = dax
    svc.tags = None
    return svc


def test_list_dax_clusters_paginates_and_skips_transitional():
    dax = MagicMock()
    dax.describe_clusters.side_effect = [
        {'Clusters': [GOOD, dict(BAD, Status='creating')], 'NextToken': 't'},
        {'Clusters': [BAD]},
    ]
    names = [c['ClusterName'] for c in _service(dax).list_dax_clusters()]
    assert names == ['good', 'bad']
    assert dax.describe_clusters.call_args_list[1].kwargs == {'NextToken': 't'}


@pytest.mark.parametrize('err', [
    botocore.exceptions.EndpointConnectionError(endpoint_url='https://dax.xx-1.amazonaws.com'),
    botocore.exceptions.ClientError({'Error': {'Code': 'AccessDeniedException', 'Message': 'no'}}, 'DescribeClusters'),
])
def test_list_dax_clusters_region_without_dax(err):
    dax = MagicMock()
    dax.describe_clusters.side_effect = err
    assert _service(dax).list_dax_clusters() == []


def test_list_dax_clusters_skips_region_without_dax_without_calling():
    dax = MagicMock()
    dax.meta.region_name = 'xx-nodax-1'
    dax.meta.partition = 'aws'
    svc = _service(dax)
    svc.ssBoto = MagicMock()
    svc.ssBoto.get_available_regions.return_value = ['us-east-1', 'eu-west-1']
    assert svc.list_dax_clusters() == []
    dax.describe_clusters.assert_not_called()
    svc.ssBoto.get_available_regions.assert_called_once_with('dax', partition_name='aws')


def test_list_dax_clusters_calls_in_dax_region():
    dax = MagicMock()
    dax.meta.region_name = 'us-east-1'
    dax.meta.partition = 'aws'
    dax.describe_clusters.return_value = {'Clusters': [GOOD]}
    svc = _service(dax)
    svc.ssBoto = MagicMock()
    svc.ssBoto.get_available_regions.return_value = ['us-east-1']
    assert [c['ClusterName'] for c in svc.list_dax_clusters()] == ['good']
