"""Lane L1 (EC2 network) Prowler-gap rules: one flagged and one clean case per rule.

Clients are real botocore clients wrapped by Stubber and pointed at an unroutable
loopback endpoint with dummy credentials, so no request leaves the process.
"""
import os
import sys

import botocore.session
import pytest
from botocore.stub import Stubber

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.ec2.acctCache import acctKey  # noqa: E402
from services.ec2.drivers.Ec2SecGroup import Ec2SecGroup  # noqa: E402
from services.ec2.drivers.Ec2Regional import Ec2Regional  # noqa: E402
from services.ec2.drivers.Ec2Vpc import Ec2Vpc  # noqa: E402
from services.ec2.drivers.Ec2VpcEndpoint import Ec2VpcEndpoint  # noqa: E402
from services.ec2.drivers.Ec2VpnConnection import Ec2VpnConnection  # noqa: E402

# Evaluator.__del__ writes to __fork/error.txt, which only exists in a full scan run.
pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

SELF = '111111111111'
OTHER = '222222222222'


@pytest.fixture(autouse=True)
def _account():
    old = Config.get('stsInfo', None)
    Config.set('stsInfo', {'Account': SELF})
    yield
    Config.set('stsInfo', old)


def _client(service='ec2'):
    return botocore.session.get_session().create_client(
        service, region_name='us-east-1', endpoint_url='https://127.0.0.1:1',
        aws_access_key_id='testing', aws_secret_access_key='testing')


def _run(driver, method):
    getattr(driver, method)()
    return driver.results


# --------------------------------------------------------------------------- #
# Ec2SecGroup
# --------------------------------------------------------------------------- #
def _sg(ingress=None, name='app', inUsed=None):
    g = {'GroupId': 'sg-1', 'GroupName': name, 'IpPermissions': ingress or [], 'IpPermissionsEgress': []}
    if inUsed is not None:
        g['inUsed'] = inUsed
    return g


def _perm(proto, lo=None, hi=None, v4=(), v6=()):
    p = {'IpProtocol': proto, 'IpRanges': [{'CidrIp': c} for c in v4], 'Ipv6Ranges': [{'CidrIpv6': c} for c in v6],
         'UserIdGroupPairs': [], 'PrefixListIds': []}
    if proto != '-1':
        p.update(FromPort=lo, ToPort=hi if hi is not None else lo)
    return p


def _sensitive(perms):
    return _run(Ec2SecGroup(_sg(perms), None), '_checkSensitivePortOpenToAll').get('SGSensitivePortOpenToAll')


NEW_PORTS = {
    'Redis': [6379], 'Memcached': [11211], 'Elasticsearch/Kibana': [9200, 9300, 5601], 'Kafka': [9092],
    'Cassandra': [7000, 7001, 7199, 8888, 9042, 9160], 'Telnet': [23], 'FTP': [20, 21], 'CIFS/SMB': [139, 445],
    'LDAP': [389, 636], 'Kerberos': [88, 464, 749, 750], 'Oracle DB': [2483, 2484], 'MSSQL': [1434],
}


@pytest.mark.parametrize('name,port', [(n, p) for n, ports in NEW_PORTS.items() for p in ports])
def test_sensitive_port_new_ports_flagged(name, port):
    res = _sensitive([_perm('tcp', port, v4=['0.0.0.0/0'])])
    assert res[0] == -1 and res[1] == f"{name} open to 0.0.0.0/0"
    res = _sensitive([_perm('tcp', port, v6=['::/0'])])
    assert res[0] == -1 and '::/0' in res[1]


@pytest.mark.parametrize('port', [p for ports in NEW_PORTS.values() for p in ports])
def test_sensitive_port_new_ports_clean(port):
    assert _sensitive([_perm('tcp', port, v4=['10.0.0.0/8'])]) is None     # private source
    assert _sensitive([_perm('udp', port, v4=['0.0.0.0/0'])]) is None      # tcp-only, as in Prowler


def test_sensitive_port_names_every_hit_and_all_traffic():
    res = _sensitive([_perm('tcp', 22, v4=['0.0.0.0/0']), _perm('tcp', 6379, v4=['0.0.0.0/0'])])
    assert res == [-1, 'SSH, Redis open to 0.0.0.0/0'] or res == [-1, 'Redis, SSH open to 0.0.0.0/0']
    assert _sensitive([_perm('-1', v4=['0.0.0.0/0'])]) == [-1, 'All sensitive ports open to 0.0.0.0/0']
    assert _sensitive([_perm('tcp', 443, v4=['0.0.0.0/0'])]) is None


def test_sg_from_launch_wizard():
    run = lambda name: _run(Ec2SecGroup(_sg(name=name), None), '_checkSgFromLaunchWizard')['sgFromLaunchWizard']
    assert run('launch-wizard-3')[0] == -1
    assert run('web-tier')[0] == 1


def test_sg_ingress_from_public_ip():
    run = lambda perms, **kw: _run(Ec2SecGroup(_sg(perms, **kw), None),
                                   '_checkSgIngressFromPublicIp').get('sgIngressFromPublicIp')
    res = run([_perm('tcp', 22, v4=['54.240.196.186/32'])])
    assert res[0] == -1 and '54.240.196.186/32' in res[1]
    assert run([_perm('tcp', 443, v6=['2600:1f18::/36'])])[0] == -1
    # clean: wildcard only (other checks), private / documentation ranges, no rules
    assert run([_perm('tcp', 443, v4=['0.0.0.0/0', '10.0.0.0/8', '192.168.1.0/24'], v6=['::/0', 'fc00::/7'])])[0] == 1
    assert run([])[0] == 1
    # skipped as in Prowler: all traffic open to the internet, unused default group
    assert run([_perm('-1', v4=['0.0.0.0/0']), _perm('tcp', 22, v4=['54.240.196.186/32'])])[0] == 0
    assert run([_perm('tcp', 22, v4=['54.240.196.186/32'])], inUsed='False') is None


def test_sg_ingress_from_public_ip_mixed_rule_and_cgnat():
    run = lambda perms: _run(Ec2SecGroup(_sg(perms), None),
                             '_checkSgIngressFromPublicIp').get('sgIngressFromPublicIp')
    # one rule with 0.0.0.0/0 and a specific public IP: Prowler FAILs on the specific IP
    res = run([_perm('tcp', 443, v4=['0.0.0.0/0', '203.0.113.0/24', '52.94.0.10/32'])])
    assert res[0] == -1 and '52.94.0.10/32' in res[1] and '203.0.113.0/24' not in res[1]
    # carrier-grade NAT and link-local are not public
    assert run([_perm('tcp', 22, v4=['100.64.0.0/10', '169.254.0.0/16'])])[0] == 1


# --------------------------------------------------------------------------- #
# Ec2VpcEndpoint / Ec2VpnConnection
# --------------------------------------------------------------------------- #
def _endpoint(subnets, epType='Interface', state='available'):
    return {'VpcEndpointId': 'vpce-1', 'VpcEndpointType': epType, 'State': state,
            'ServiceName': 'com.amazonaws.us-east-1.ssm', 'SubnetIds': subnets}


def test_vpc_endpoint_single_az():
    run = lambda ep: _run(Ec2VpcEndpoint(ep, True), '_checkVpcEndpointSingleAz').get('vpcEndpointSingleAz')
    assert run(_endpoint(['subnet-a']))[0] == -1
    assert run(_endpoint([]))[0] == -1
    assert run(_endpoint(['subnet-a', 'subnet-b']))[0] == 1
    assert run(_endpoint(['subnet-a'], epType='Gateway')) is None
    assert run(_endpoint(['subnet-a'], state='deleted')) is None


def test_vpc_endpoint_single_az_skips_requester_managed():
    run = lambda ep: _run(Ec2VpcEndpoint(ep, True), '_checkVpcEndpointSingleAz').get('vpcEndpointSingleAz')
    managed = dict(_endpoint(['subnet-a']), RequesterManaged=True)
    assert run(managed) is None
    assert run(dict(_endpoint(['subnet-a']), RequesterManaged=False))[0] == -1


def _vpn(statuses, state='available'):
    return {'VpnConnectionId': 'vpn-1', 'State': state,
            'VgwTelemetry': [{'OutsideIpAddress': f"203.0.113.{i}", 'Status': s} for i, s in enumerate(statuses, 1)]}


def test_vpn_tunnel_down():
    run = lambda vpn: _run(Ec2VpnConnection(vpn), '_checkVpnTunnelDown').get('vpnTunnelDown')
    res = run(_vpn(['UP', 'DOWN']))
    assert res[0] == -1 and '203.0.113.2: DOWN' in res[1]
    assert run(_vpn(['UP', 'UP']))[0] == 1
    assert run(_vpn([]))[0] == 0
    assert run(_vpn(['DOWN', 'DOWN'], state='pending')) is None


# --------------------------------------------------------------------------- #
# Ec2Vpc
# --------------------------------------------------------------------------- #
def _routing(subnets):
    """subnets: {subnetId: public?} in vpc-1."""
    return {'error': None, 'subnetVpc': {s: 'vpc-1' for s in subnets},
            'subnets': {s: {'routeTableId': 'rtb-1', 'igwRoutes': ['0.0.0.0/0 -> igw-1'] if pub else []}
                        for s, pub in subnets.items()}}


def _vpcResult(routing, **vpc):
    v = {'VpcId': 'vpc-1', 'OwnerId': SELF, 'IsDefault': False}
    v.update(vpc)
    return _run(Ec2Vpc(v, [], None, routing, selfAccount=SELF), '_checkVpcSubnetsOnlyPublic').get('vpcSubnetsOnlyPublic')


def test_vpc_subnets_only_public():
    assert _vpcResult(_routing({'subnet-a': True, 'subnet-b': True}))[0] == -1
    assert _vpcResult(_routing({'subnet-a': True, 'subnet-b': False}))[0] == 1
    assert _vpcResult(_routing({'subnet-a': False}))[0] == 0                     # private only: INFO
    assert _vpcResult(_routing({'subnet-a': True}), IsDefault=True) is None       # default VPC skipped
    assert _vpcResult(_routing({'subnet-a': True}), OwnerId=OTHER) is None        # shared VPC skipped
    assert _vpcResult(_routing({})) is None                                      # no subnets
    assert _vpcResult({'error': 'UnauthorizedOperation'})[0] == 0


def test_vpc_subnets_only_public_reads_routing_when_not_given():
    ec2 = _client()
    Config.set(acctKey('ec2::subnetRouting::us-east-1'), None)
    try:
        with Stubber(ec2) as st:
            st.add_response('describe_route_tables', {'RouteTables': [{
                'RouteTableId': 'rtb-1', 'VpcId': 'vpc-1',
                'Associations': [{'Main': True, 'AssociationState': {'State': 'associated'}}],
                'Routes': [{'DestinationCidrBlock': '0.0.0.0/0', 'GatewayId': 'igw-1', 'State': 'active'}]}]}, {})
            st.add_response('describe_subnets', {'Subnets': [{'SubnetId': 'subnet-a', 'VpcId': 'vpc-1'}]}, {})
            v = {'VpcId': 'vpc-1', 'OwnerId': SELF, 'IsDefault': False}
            res = _run(Ec2Vpc(v, [], ec2, None, selfAccount=SELF), '_checkVpcSubnetsOnlyPublic')
            st.assert_no_pending_responses()
        assert res['vpcSubnetsOnlyPublic'][0] == -1
    finally:
        Config.set(acctKey('ec2::subnetRouting::us-east-1'), None)


# --------------------------------------------------------------------------- #
# Ec2Regional
# --------------------------------------------------------------------------- #
def _regional(method, responses):
    ec2 = _client()
    with Stubber(ec2) as st:
        for op, resp, params in responses:
            st.add_response(op, resp, params)
        res = _run(Ec2Regional(ec2), method)
        st.assert_no_pending_responses()
    return res


def _tgw(tid, accept, owner=SELF, state='available'):
    return {'TransitGatewayId': tid, 'OwnerId': owner, 'State': state,
            'Options': {'AutoAcceptSharedAttachments': accept}}


def test_tgw_auto_accept_shared_attachments():
    run = lambda tgws: _regional('_checkTgwAutoAcceptSharedAttachments', [
        ('describe_transit_gateways', {'TransitGateways': tgws}, {})]).get('tgwAutoAcceptSharedAttachments')
    res = run([_tgw('tgw-1', 'enable'), _tgw('tgw-2', 'disable')])
    assert res[0] == -1 and 'tgw-1' in res[1] and 'tgw-2' not in res[1]
    assert run([_tgw('tgw-2', 'disable')])[0] == 1
    assert run([_tgw('tgw-3', 'enable', owner=OTHER)]) is None        # shared into this account
    assert run([_tgw('tgw-4', 'enable', state='deleted')]) is None
    assert run([]) is None


def test_tgw_auto_accept_error_is_info():
    ec2 = _client()
    with Stubber(ec2) as st:
        st.add_client_error('describe_transit_gateways', 'UnauthorizedOperation')
        res = _run(Ec2Regional(ec2), '_checkTgwAutoAcceptSharedAttachments')
    assert res['tgwAutoAcceptSharedAttachments'] == [0, 'Unable to evaluate (UnauthorizedOperation)']


def _cvpn(eid, enabled, status='available'):
    return {'ClientVpnEndpointId': eid, 'Status': {'Code': status},
            'ConnectionLogOptions': {'Enabled': enabled}}


def test_client_vpn_connection_logging():
    run = lambda eps: _regional('_checkClientVpnConnectionLoggingDisabled', [
        ('describe_client_vpn_endpoints', {'ClientVpnEndpoints': eps}, {})]).get('clientVpnConnectionLoggingDisabled')
    res = run([_cvpn('cvpn-endpoint-1', False), _cvpn('cvpn-endpoint-2', True)])
    assert res[0] == -1 and 'cvpn-endpoint-1' in res[1] and 'cvpn-endpoint-2' not in res[1]
    assert run([_cvpn('cvpn-endpoint-2', True)])[0] == 1
    assert run([_cvpn('cvpn-endpoint-3', False, status='deleted')]) is None
    assert run([]) is None


def _endpointServices(perms):
    """perms: {serviceId: [principal, ..]}"""
    responses = [('describe_vpc_endpoint_service_configurations',
                  {'ServiceConfigurations': [{'ServiceId': sid, 'ServiceState': 'Available'} for sid in perms]}, {})]
    for sid, principals in perms.items():
        responses.append(('describe_vpc_endpoint_service_permissions',
                          {'AllowedPrincipals': [{'Principal': p} for p in principals]}, {'ServiceId': sid}))
    return _regional('_checkVpcEndpointServiceOpenPrincipal', responses).get('vpcEndpointServiceOpenPrincipal')


def test_vpc_endpoint_service_open_principal():
    res = _endpointServices({'vpce-svc-1': ['*'], 'vpce-svc-2': [f"arn:aws:iam::{SELF}:root"]})
    assert res[0] == -1 and 'vpce-svc-1' in res[1] and 'vpce-svc-2' not in res[1]
    assert _endpointServices({'vpce-svc-2': [f"arn:aws:iam::{SELF}:root"]})[0] == 1
    assert _endpointServices({'vpce-svc-3': []})[0] == 1
    res = _endpointServices({'vpce-svc-4': [f"arn:aws:iam::{OTHER}:root"]})
    assert res[0] == 0 and OTHER in res[1]                            # named external account: INFO
    assert _regional('_checkVpcEndpointServiceOpenPrincipal', [
        ('describe_vpc_endpoint_service_configurations', {'ServiceConfigurations': []}, {})]
    ).get('vpcEndpointServiceOpenPrincipal') is None
