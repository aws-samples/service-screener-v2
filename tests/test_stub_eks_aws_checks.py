"""Stubber tests for eks.eksVpcFlowLogsDisabled and eks.eksWorkersInPublicSubnets.

Both checks read AWS APIs only (no Kubernetes API): ec2:DescribeFlowLogs for
the cluster VPC, and eks:ListNodegroups / eks:DescribeNodegroup plus
ec2:DescribeRouteTables / ec2:DescribeSubnets for subnet placement. Real boto3
clients wrapped in botocore Stubber; no network calls.
"""
import os
import sys

import boto3
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.eks.drivers.EksCommon import EksCommon  # noqa: E402
from utils.Config import Config  # noqa: E402

CLUSTER = 'demo'
VPC = 'vpc-0123456789abcdef0'
FL_PARAMS = {'Filters': [{'Name': 'resource-id', 'Values': [VPC]}]}


def _clients():
    kw = dict(region_name='us-east-1', aws_access_key_id='x', aws_secret_access_key='x')
    return boto3.client('eks', **kw), boto3.client('ec2', **kw)


def _info(subnets=('subnet-c1',), vpcId=VPC):
    return {'name': CLUSTER, 'version': '1.31',
            'resourcesVpcConfig': {'vpcId': vpcId, 'subnetIds': list(subnets)}}


def _flowLog(trafficType, resourceId=VPC):
    return {'FlowLogId': 'fl-1', 'ResourceId': resourceId, 'TrafficType': trafficType,
            'FlowLogStatus': 'ACTIVE', 'LogDestinationType': 's3'}


# ---------------------------------------------------------------- flow logs
def _runFlowLogs(flowLogs=None, error=None, info=None):
    Config.init()
    eks, ec2 = _clients()
    with Stubber(ec2) as s:
        if info is None or (info.get('resourcesVpcConfig') or {}).get('vpcId'):
            if error:
                s.add_client_error('describe_flow_logs', service_error_code=error, expected_params=FL_PARAMS)
            else:
                s.add_response('describe_flow_logs', {'FlowLogs': flowLogs or []}, FL_PARAMS)
        obj = EksCommon(CLUSTER, info or _info(), eks, ec2, None)
        obj._checkVpcFlowLogsDisabled()
        s.assert_no_pending_responses()
    return obj.results.get('eksVpcFlowLogsDisabled')


def test_flowlogs_pass_all():
    r = _runFlowLogs([_flowLog('ALL')])
    assert r[0] == 1 and VPC in r[1], r


def test_flowlogs_pass_reject_only():
    assert _runFlowLogs([_flowLog('REJECT')])[0] == 1


def test_flowlogs_fail_none():
    r = _runFlowLogs([])
    assert r[0] == -1 and VPC in r[1], r


def test_flowlogs_fail_accept_only():
    r = _runFlowLogs([_flowLog('ACCEPT')])
    assert r[0] == -1 and 'ACCEPT' in r[1], r


def test_flowlogs_access_denied_is_unable():
    r = _runFlowLogs(error='UnauthorizedOperation')
    assert r == [0, 'Unable to evaluate (UnauthorizedOperation)'], r


def test_flowlogs_throttled_is_unable_and_not_cached():
    r = _runFlowLogs(error='RequestLimitExceeded')
    assert r[0] == 0 and 'RequestLimitExceeded' in r[1], r
    # Throttling is transient: a second cluster in the same scan calls again.
    eks, ec2 = _clients()
    with Stubber(ec2) as s:
        s.add_response('describe_flow_logs', {'FlowLogs': [_flowLog('ALL')]}, FL_PARAMS)
        obj = EksCommon('other', _info(), eks, ec2, None)
        obj._checkVpcFlowLogsDisabled()
        s.assert_no_pending_responses()
    assert obj.results['eksVpcFlowLogsDisabled'][0] == 1


def test_flowlogs_read_once_per_vpc():
    Config.init()
    eks, ec2 = _clients()
    with Stubber(ec2) as s:
        s.add_response('describe_flow_logs', {'FlowLogs': []}, FL_PARAMS)
        for name in ('a', 'b'):
            obj = EksCommon(name, _info(), eks, ec2, None)
            obj._checkVpcFlowLogsDisabled()
            assert obj.results['eksVpcFlowLogsDisabled'][0] == -1
        s.assert_no_pending_responses()


def test_flowlogs_no_vpc_is_unable():
    r = _runFlowLogs(info={'name': CLUSTER, 'resourcesVpcConfig': {}})
    assert r[0] == 0, r


# ---------------------------------------------------------- public subnets
def _rt(rtId, subnetIds=(), main=False, igw=False, ipv6=False, blackhole=False):
    routes = [{'DestinationCidrBlock': '10.0.0.0/16', 'GatewayId': 'local', 'State': 'active'}]
    if igw:
        r = {'GatewayId': 'igw-1', 'State': 'blackhole' if blackhole else 'active'}
        r['DestinationIpv6CidrBlock' if ipv6 else 'DestinationCidrBlock'] = '::/0' if ipv6 else '0.0.0.0/0'
        routes.append(r)
    assocs = [{'RouteTableAssociationId': 'rtbassoc-' + s, 'SubnetId': s, 'Main': False,
               'AssociationState': {'State': 'associated'}} for s in subnetIds]
    if main:
        assocs.append({'RouteTableAssociationId': 'rtbassoc-main', 'Main': True,
                       'AssociationState': {'State': 'associated'}})
    return {'RouteTableId': rtId, 'VpcId': VPC, 'Routes': routes, 'Associations': assocs}


def _sn(sid, mapPublic=False):
    return {'SubnetId': sid, 'VpcId': VPC, 'MapPublicIpOnLaunch': mapPublic, 'AvailabilityZone': 'us-east-1a'}


def _ng(name, subnets):
    return {'nodegroup': {'nodegroupName': name, 'clusterName': CLUSTER, 'subnets': list(subnets)}}


def _runPublic(routeTables, subnets, nodegroups=(), info=None, ngListError=None, ngDescribeError=None,
               ec2Error=None):
    Config.init()
    eks, ec2 = _clients()
    with Stubber(eks) as es, Stubber(ec2) as s:
        if ngListError:
            es.add_client_error('list_nodegroups', service_error_code=ngListError,
                                expected_params={'clusterName': CLUSTER})
        else:
            es.add_response('list_nodegroups', {'nodegroups': [n['nodegroup']['nodegroupName'] for n in nodegroups]},
                            {'clusterName': CLUSTER})
            for n in nodegroups:
                p = {'clusterName': CLUSTER, 'nodegroupName': n['nodegroup']['nodegroupName']}
                if ngDescribeError:
                    es.add_client_error('describe_nodegroup', service_error_code=ngDescribeError, expected_params=p)
                else:
                    es.add_response('describe_nodegroup', n, p)
        if ec2Error:
            s.add_client_error('describe_route_tables', service_error_code=ec2Error, expected_params={})
        else:
            s.add_response('describe_route_tables', {'RouteTables': routeTables}, {})
            s.add_response('describe_subnets', {'Subnets': subnets}, {})
        obj = EksCommon(CLUSTER, info or _info(), eks, ec2, None)
        obj._checkWorkersInPublicSubnets()
        es.assert_no_pending_responses()
        s.assert_no_pending_responses()
    return obj.results.get('eksWorkersInPublicSubnets')


PRIVATE_RTS = [_rt('rtb-main', main=True)]
PRIVATE_SUBNETS = [_sn('subnet-c1'), _sn('subnet-n1'), _sn('subnet-n2')]


def test_public_pass_all_private():
    r = _runPublic(PRIVATE_RTS, PRIVATE_SUBNETS, [_ng('ng1', ['subnet-n1', 'subnet-n2'])])
    assert r[0] == 1, r
    assert 'subnet-c1' in r[1] and 'subnet-n2' in r[1]


def test_public_fail_nodegroup_igw_route():
    rts = [_rt('rtb-main', main=True), _rt('rtb-pub', ['subnet-n1'], igw=True)]
    r = _runPublic(rts, PRIVATE_SUBNETS, [_ng('ng1', ['subnet-n1', 'subnet-n2'])])
    assert r[0] == -1, r
    assert 'subnet-n1 [nodegroup ng1]' in r[1] and 'igw-1' in r[1]
    assert 'subnet-n2' not in r[1]


def test_public_fail_ipv6_igw_route():
    rts = [_rt('rtb-main', main=True), _rt('rtb-pub', ['subnet-n1'], igw=True, ipv6=True)]
    r = _runPublic(rts, PRIVATE_SUBNETS, [_ng('ng1', ['subnet-n1'])])
    assert r[0] == -1 and '::/0' in r[1], r


def test_public_blackhole_igw_route_is_private():
    rts = [_rt('rtb-main', main=True), _rt('rtb-pub', ['subnet-n1'], igw=True, blackhole=True)]
    assert _runPublic(rts, PRIVATE_SUBNETS, [_ng('ng1', ['subnet-n1'])])[0] == 1


def test_public_fail_map_public_ip_only():
    subnets = [_sn('subnet-c1'), _sn('subnet-n1', mapPublic=True)]
    r = _runPublic(PRIVATE_RTS, subnets, [_ng('ng1', ['subnet-n1'])])
    assert r[0] == -1 and 'MapPublicIpOnLaunch=true' in r[1], r


def test_public_cluster_subnet_only_is_review():
    rts = [_rt('rtb-main', main=True), _rt('rtb-pub', ['subnet-c1'], igw=True)]
    r = _runPublic(rts, PRIVATE_SUBNETS, [_ng('ng1', ['subnet-n1'])])
    assert r[0] == 0 and r[1].startswith('Review:'), r
    assert 'subnet-c1 [cluster]' in r[1] and 'load balancers' in r[1]


def test_public_cluster_subnet_no_nodegroups_is_review():
    rts = [_rt('rtb-main', main=True, igw=True)]
    r = _runPublic(rts, PRIVATE_SUBNETS, [])
    assert r[0] == 0 and r[1].startswith('Review:'), r


def test_public_nodegroup_fail_also_lists_public_cluster_subnet():
    rts = [_rt('rtb-main', main=True), _rt('rtb-pub', ['subnet-c1', 'subnet-n1'], igw=True)]
    r = _runPublic(rts, PRIVATE_SUBNETS, [_ng('ng1', ['subnet-n1'])])
    assert r[0] == -1 and 'subnet-n1 [nodegroup ng1]' in r[1], r
    assert 'Public cluster subnet(s): subnet-c1 [cluster]' in r[1]


def test_public_shared_subnet_marks_both_users():
    rts = [_rt('rtb-main', main=True, igw=True)]
    r = _runPublic(rts, PRIVATE_SUBNETS, [_ng('ng1', ['subnet-c1'])])
    assert r[0] == -1 and 'subnet-c1 [cluster, nodegroup ng1]' in r[1], r


def test_public_route_table_denied_is_unable():
    r = _runPublic([], [], [_ng('ng1', ['subnet-n1'])], ec2Error='UnauthorizedOperation')
    assert r == [0, 'Unable to evaluate (UnauthorizedOperation)'], r


def test_public_route_table_throttled_is_unable():
    r = _runPublic([], [], [_ng('ng1', ['subnet-n1'])], ec2Error='RequestLimitExceeded')
    assert r[0] == 0 and 'RequestLimitExceeded' in r[1], r


def test_public_nodegroup_list_denied_private_cluster_is_unable():
    r = _runPublic(PRIVATE_RTS, PRIVATE_SUBNETS, ngListError='AccessDeniedException')
    assert r[0] == 0 and 'list_nodegroups (AccessDeniedException)' in r[1], r


def test_public_nodegroup_describe_denied_public_cluster_is_unable():
    # Node group subnets unknown: a public cluster subnet alone cannot FAIL.
    rts = [_rt('rtb-main', main=True, igw=True)]
    r = _runPublic(rts, PRIVATE_SUBNETS, [_ng('ng1', ['subnet-n1'])], ngDescribeError='AccessDeniedException')
    assert r[0] == 0 and 'nodegroup ng1 (AccessDeniedException)' in r[1], r


def test_public_route_table_not_visible_is_unable():
    # Subnet shared from another account (AWS RAM): no visible route table.
    rts = [{'RouteTableId': 'rtb-x', 'VpcId': 'vpc-other', 'Routes': [], 'Associations': []}]
    r = _runPublic(rts, [], [_ng('ng1', ['subnet-n1'])], info=_info(subnets=['subnet-c1']))
    assert r[0] == 0 and 'route table not visible' in r[1], r
