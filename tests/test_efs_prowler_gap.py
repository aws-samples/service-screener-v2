"""EFS rules ported from Prowler (lane L5): access point root directory, access
point POSIX user, mount target in a public subnet."""
import os
import sys
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.efs.drivers.EfsDriver import EfsDriver  # noqa: E402


@pytest.fixture(autouse=True)
def _config():
    Config.init()
    Config.set('stsInfo', {'Account': '123456789012'})
    yield
    Config.init()


def _efs_client(aps=None, mts=None):
    c = MagicMock()
    c.describe_access_points.return_value = {'AccessPoints': aps or []}
    c.describe_mount_targets.return_value = {'MountTargets': mts or []}
    return c


def _paginator(pages):
    p = MagicMock()
    p.paginate.return_value = pages
    return p


def _ec2():
    ec2 = MagicMock()
    ec2.meta.region_name = 'us-east-1'
    rts = [
        {'RouteTableId': 'rtb-main', 'VpcId': 'vpc-1', 'Associations': [{'Main': True}],
         'Routes': [{'DestinationCidrBlock': '0.0.0.0/0', 'NatGatewayId': 'nat-1'}]},
        {'RouteTableId': 'rtb-pub', 'VpcId': 'vpc-1', 'Associations': [{'SubnetId': 'subnet-pub'}],
         'Routes': [{'DestinationIpv6CidrBlock': '::/0', 'GatewayId': 'igw-1'}]},
    ]
    subnets = [{'SubnetId': 'subnet-pub', 'VpcId': 'vpc-1'}, {'SubnetId': 'subnet-priv', 'VpcId': 'vpc-1'}]
    ec2.get_paginator.side_effect = lambda op: {
        'describe_route_tables': _paginator([{'RouteTables': rts}]),
        'describe_subnets': _paginator([{'Subnets': subnets}]),
    }[op]
    return ec2


def _run(check, key, client, ec2=None):
    d = EfsDriver({'FileSystemId': 'fs-1'}, client, ec2)
    getattr(d, check)()
    return d.results.get(key)


AP_ROOT = {'AccessPointId': 'fsap-root', 'RootDirectory': {'Path': '/'}, 'PosixUser': {'Uid': 1000, 'Gid': 1000}}
AP_NOROOTDIR = {'AccessPointId': 'fsap-default'}
AP_GOOD = {'AccessPointId': 'fsap-app', 'RootDirectory': {'Path': '/app'}, 'PosixUser': {'Uid': 1000, 'Gid': 1000}}


@pytest.mark.parametrize('aps, want', [([AP_GOOD, AP_ROOT], -1), ([AP_NOROOTDIR], -1), ([AP_GOOD], 1), ([], None)])
def test_access_point_root_directory(aps, want):
    got = _run('_checkAccessPointRootDirectory', 'AccessPointRootDirectory', _efs_client(aps))
    assert (got[0] if got else None) == want


@pytest.mark.parametrize('aps, want', [([AP_GOOD, AP_NOROOTDIR], -1), ([AP_GOOD, AP_ROOT], 1), ([], None)])
def test_access_point_posix_user(aps, want):
    got = _run('_checkAccessPointNoPosixUser', 'AccessPointNoPosixUser', _efs_client(aps))
    assert (got[0] if got else None) == want


def test_access_point_read_error_is_unable_to_evaluate():
    c = MagicMock()
    c.describe_access_points.side_effect = botocore.exceptions.ClientError(
        {'Error': {'Code': 'AccessDenied', 'Message': 'no'}}, 'DescribeAccessPoints')
    assert _run('_checkAccessPointNoPosixUser', 'AccessPointNoPosixUser', c)[0] == 0


@pytest.mark.parametrize('subnets, want', [(['subnet-priv', 'subnet-pub'], -1), (['subnet-priv'], 1)])
def test_mount_target_public_subnet(subnets, want):
    mts = [{'MountTargetId': 'fsmt-%d' % i, 'SubnetId': s} for i, s in enumerate(subnets)]
    got = _run('_checkMountTargetInPublicSubnet', 'MountTargetInPublicSubnet', _efs_client(mts=mts), _ec2())
    assert got[0] == want, got


def test_mount_target_skipped_without_ec2_or_mount_targets():
    mts = [{'MountTargetId': 'fsmt-1', 'SubnetId': 'subnet-pub'}]
    assert _run('_checkMountTargetInPublicSubnet', 'MountTargetInPublicSubnet', _efs_client(mts=mts)) is None
    assert _run('_checkMountTargetInPublicSubnet', 'MountTargetInPublicSubnet', _efs_client(), _ec2()) is None
