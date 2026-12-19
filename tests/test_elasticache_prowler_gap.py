"""ElastiCache rules ported from Prowler (lane L5): replication group auto minor
version upgrade, Redis AUTH before 6.0, cache cluster in a public subnet."""
import os
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.elasticache.drivers.ElasticacheReplicationGroup import ElasticacheReplicationGroup  # noqa: E402
from services.elasticache.drivers.ElasticacheRedis import ElasticacheRedis  # noqa: E402
from services.elasticache.drivers.ElasticacheMemcached import ElasticacheMemcached  # noqa: E402


@pytest.fixture(autouse=True)
def _config():
    Config.init()
    Config.set('stsInfo', {'Account': '123456789012'})
    yield
    Config.init()


def _rg(**kw):
    g = {'ReplicationGroupId': 'rg1', 'Engine': 'redis', 'NodeGroups': []}
    g.update(kw)
    return g


def _run_rg(group, check, version=None):
    d = ElasticacheReplicationGroup(group, MagicMock(), version)
    getattr(d, check)()
    return d.results


def test_auto_minor_upgrade_flagged_clean_absent():
    key = 'AutoMinorVersionUpgrade'
    assert _run_rg(_rg(AutoMinorVersionUpgrade=False), '_checkAutoMinorVersionUpgrade')[key][0] == -1
    assert _run_rg(_rg(AutoMinorVersionUpgrade=True), '_checkAutoMinorVersionUpgrade')[key][0] == 1
    assert key not in _run_rg(_rg(), '_checkAutoMinorVersionUpgrade')


@pytest.mark.parametrize('group, version, want', [
    (_rg(AuthTokenEnabled=False), '5.0.6', -1),
    (_rg(), '4.0.10', -1),
    (_rg(AuthTokenEnabled=True), '5.0.6', 1),
    # 6.0+ / Valkey: open when there is neither an AUTH token nor an RBAC user group
    (_rg(AuthTokenEnabled=False), '6.2', -1),
    (_rg(AuthTokenEnabled=False, UserGroupIds=[]), '7.1', -1),
    (_rg(Engine='valkey', AuthTokenEnabled=False), '7.2', -1),
    (_rg(AuthTokenEnabled=False, UserGroupIds=['ug-app']), '7.1', 1),
    (_rg(Engine='valkey', UserGroupIds=['ug-app']), '8.0', 1),
    (_rg(AuthTokenEnabled=True), '7.1', 1),
    (_rg(AuthTokenEnabled=False), None, -1),           # version unknown: still open
    (_rg(Engine='memcached'), '1.6.22', None),
])
def test_redis_auth(group, version, want):
    got = _run_rg(group, '_checkRedisAuthDisabled', version).get('RedisAuthDisabled')
    assert (got[0] if got else None) == want


def _paginator(pages):
    p = MagicMock()
    p.paginate.return_value = pages
    return p


def _ec2():
    ec2 = MagicMock()
    ec2.meta.region_name = 'us-east-1'
    rts = [
        {'RouteTableId': 'rtb-main', 'VpcId': 'vpc-1', 'Associations': [{'Main': True}],
         'Routes': [{'DestinationCidrBlock': '10.0.0.0/16', 'GatewayId': 'local'}]},
        {'RouteTableId': 'rtb-pub', 'VpcId': 'vpc-1', 'Associations': [{'SubnetId': 'subnet-pub'}],
         'Routes': [{'DestinationCidrBlock': '0.0.0.0/0', 'GatewayId': 'igw-1'}]},
    ]
    subnets = [{'SubnetId': 'subnet-pub', 'VpcId': 'vpc-1'}, {'SubnetId': 'subnet-priv', 'VpcId': 'vpc-1'}]
    ec2.get_paginator.side_effect = lambda op: {
        'describe_route_tables': _paginator([{'RouteTables': rts}]),
        'describe_subnets': _paginator([{'Subnets': subnets}]),
    }[op]
    return ec2


def _ec_client():
    c = MagicMock()
    c.meta.region_name = 'us-east-1'
    c.get_paginator.return_value = _paginator([{'CacheSubnetGroups': [
        {'CacheSubnetGroupName': 'pub', 'Subnets': [{'SubnetIdentifier': 'subnet-priv'}, {'SubnetIdentifier': 'subnet-pub'}]},
        {'CacheSubnetGroupName': 'priv', 'Subnets': [{'SubnetIdentifier': 'subnet-priv'}]},
    ]}])
    return c


@pytest.mark.parametrize('cls, engine', [(ElasticacheRedis, 'redis'), (ElasticacheMemcached, 'memcached')])
@pytest.mark.parametrize('group, want', [('pub', -1), ('priv', 1), ('missing', 0)])
def test_public_subnet(cls, engine, group, want):
    cluster = {'ARN': 'arn:aws:elasticache:us-east-1:1:cluster:c1', 'Engine': engine, 'CacheSubnetGroupName': group}
    d = cls(cluster, _ec_client(), {'ec2Client': _ec2()})
    d._checkPublicSubnet()
    assert d.results['PublicSubnet'][0] == want, d.results


def test_public_subnet_reads_subnet_groups_once():
    client, ec2 = _ec_client(), _ec2()
    for i in range(3):
        d = ElasticacheRedis({'ARN': 'c%d' % i, 'Engine': 'redis', 'CacheSubnetGroupName': 'priv'}, client, {'ec2Client': ec2})
        d._checkPublicSubnet()
    assert client.get_paginator.call_count == 1


def test_public_subnet_skipped_without_subnet_group():
    d = ElasticacheRedis({'ARN': 'c1', 'Engine': 'redis'}, _ec_client(), {'ec2Client': _ec2()})
    d._checkPublicSubnet()
    assert 'PublicSubnet' not in d.results
