"""Prowler gap lane L2 (EC2 compute + load balancers): one flagged and one clean
case per new rule, plus the Prowler exceptions each rule keeps.

Clients are real botocore clients wrapped by botocore.stub.Stubber, pointed at an
unroutable loopback endpoint with dummy credentials: no request leaves the process.
"""
import datetime as _dt
import json
import os
import sys

import botocore.session
import pytest
from botocore.stub import Stubber

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.ec2.drivers.Ec2Instance import Ec2Instance  # noqa: E402
from services.ec2.drivers.Ec2LaunchTemplate import Ec2LaunchTemplate  # noqa: E402
from services.ec2.drivers.Ec2AutoScaling import Ec2AutoScaling  # noqa: E402
from services.ec2.drivers.Ec2ElbClassic import Ec2ElbClassic  # noqa: E402
from services.ec2.drivers.Ec2ElbCommon import Ec2ElbCommon  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IID = 'i-0123456789abcdef0'
LB_ARN = 'arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/web/50dc6c495c0c9188'
L2_RULES = ['ec2InstancePublicWithProfile', 'ec2InstanceTooOld', 'ec2InstanceMultipleEni',
            'ec2EnclaveHostNotRunning', 'ec2EnclaveHostVsockExposed', 'ec2LaunchTemplatePublicIp',
            'asgLaunchConfigPublicIp', 'asgNotUsingLaunchTemplate', 'asgCapacityRebalanceDisabled',
            'asgSingleInstanceTypePerAz', 'elbClassicDesyncMitigation', 'elbClassicInternetFacing',
            'elbDeletionProtectionDisabled', 'albDropInvalidHeaderDisabled', 'albDesyncMitigation',
            'elbListenerNotFips', 'elbListenerNotPqTls', 'elbNoListeners']


def _client(service):
    return botocore.session.get_session().create_client(
        service, region_name='us-east-1', endpoint_url='https://127.0.0.1:1',
        aws_access_key_id='testing', aws_secret_access_key='testing')


@pytest.fixture(autouse=True)
def _account():
    Config.set('stsInfo', {'Account': '111111111111'})
    Config.set('__sharedMemo', None)
    yield
    Config.set('__sharedMemo', None)


def _status(driver, key):
    return driver.results.get(key, [None])[0]


# ---------------------------------------------------------------- reporter
def test_reporter_has_every_l2_rule_and_each_driver_has_its_check():
    with open(os.path.join(REPO, 'services', 'ec2', 'ec2.reporter.json'), encoding='utf-8') as f:
        rep = json.load(f)
    methods = {m[6:].lower() for cls in (Ec2Instance, Ec2LaunchTemplate, Ec2AutoScaling, Ec2ElbClassic, Ec2ElbCommon)
               for m in dir(cls) if m.startswith('_check')}
    for k in L2_RULES:
        assert k in rep, k
        assert rep[k]['criticality'] in ('H', 'M', 'L')
        assert any('hub.prowler.com/check/' in r for r in rep[k]['ref'])
        assert k.lower() in methods, k      # --rules filter matches method name


# ---------------------------------------------------------------- Ec2Instance
def _instance(**extra):
    data = {'InstanceId': IID, 'InstanceType': 't3.micro', 'State': {'Name': 'running'},
            'LaunchTime': _dt.datetime.now(_dt.timezone.utc), 'SecurityGroups': []}
    data.update(extra)
    d = Ec2Instance.__new__(Ec2Instance)
    d.init()
    d.ec2InstanceData = data
    d.ec2Client = _client('ec2')
    d.setTimeDeltaInDays()
    return d


PROFILE = {'Arn': 'arn:aws:iam::111111111111:instance-profile/web', 'Id': 'AIPAEXAMPLE'}


def test_public_with_profile_flagged():
    d = _instance(PublicIpAddress='3.3.3.3', IamInstanceProfile=PROFILE)
    d._checkEc2InstancePublicWithProfile()
    assert _status(d, 'ec2InstancePublicWithProfile') == -1


@pytest.mark.parametrize('extra', [{'IamInstanceProfile': PROFILE}, {'PublicIpAddress': '3.3.3.3'}])
def test_public_with_profile_clean(extra):
    d = _instance(**extra)
    d._checkEc2InstancePublicWithProfile()
    assert _status(d, 'ec2InstancePublicWithProfile') == 1


def test_public_with_profile_skips_terminated():
    d = _instance(PublicIpAddress='3.3.3.3', IamInstanceProfile=PROFILE, State={'Name': 'terminated'})
    d._checkEc2InstancePublicWithProfile()
    assert 'ec2InstancePublicWithProfile' not in d.results


def test_too_old_flagged_and_clean():
    old = _instance(LaunchTime=_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=200))
    old._checkEc2InstanceTooOld()
    assert _status(old, 'ec2InstanceTooOld') == -1
    new = _instance(LaunchTime=_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=10))
    new._checkEc2InstanceTooOld()
    assert _status(new, 'ec2InstanceTooOld') == 1


def test_too_old_skips_stopped():
    d = _instance(LaunchTime=_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=400), State={'Name': 'stopped'})
    d._checkEc2InstanceTooOld()
    assert 'ec2InstanceTooOld' not in d.results


def test_multiple_eni_flagged_and_clean():
    two = _instance(NetworkInterfaces=[{'NetworkInterfaceId': 'eni-1', 'InterfaceType': 'interface'},
                                       {'NetworkInterfaceId': 'eni-2', 'InterfaceType': 'efa'}])
    two._checkEc2InstanceMultipleEni()
    assert _status(two, 'ec2InstanceMultipleEni') == -1
    one = _instance(NetworkInterfaces=[{'NetworkInterfaceId': 'eni-1', 'InterfaceType': 'interface'},
                                       {'NetworkInterfaceId': 'eni-2', 'InterfaceType': 'branch'}])
    one._checkEc2InstanceMultipleEni()
    assert _status(one, 'ec2InstanceMultipleEni') == 1


def test_enclave_not_running():
    down = _instance(EnclaveOptions={'Enabled': True}, State={'Name': 'stopped'})
    down._checkEc2EnclaveHostNotRunning()
    assert _status(down, 'ec2EnclaveHostNotRunning') == -1
    up = _instance(EnclaveOptions={'Enabled': True})
    up._checkEc2EnclaveHostNotRunning()
    assert _status(up, 'ec2EnclaveHostNotRunning') == 1
    plain = _instance(State={'Name': 'stopped'})
    plain._checkEc2EnclaveHostNotRunning()
    assert 'ec2EnclaveHostNotRunning' not in plain.results


def _sg(gid, perms):
    return {'SecurityGroups': [{'GroupId': gid, 'GroupName': gid, 'Description': 'x', 'OwnerId': '111111111111',
                                'VpcId': 'vpc-1', 'IpPermissions': perms}]}


def test_enclave_vsock_exposed_flagged():
    d = _instance(EnclaveOptions={'Enabled': True}, SecurityGroups=[{'GroupId': 'sg-1'}])
    with Stubber(d.ec2Client) as st:
        st.add_response('describe_security_groups', _sg('sg-1', [
            {'IpProtocol': 'tcp', 'FromPort': 8000, 'ToPort': 8010, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}]),
            {'GroupIds': ['sg-1']})
        d._checkEc2EnclaveHostVsockExposed()
    assert _status(d, 'ec2EnclaveHostVsockExposed') == -1
    assert '8000' in d.results['ec2EnclaveHostVsockExposed'][1]


def test_enclave_vsock_clean_private_cidr_and_other_port():
    d = _instance(EnclaveOptions={'Enabled': True}, SecurityGroups=[{'GroupId': 'sg-2'}])
    with Stubber(d.ec2Client) as st:
        st.add_response('describe_security_groups', _sg('sg-2', [
            {'IpProtocol': 'tcp', 'FromPort': 8000, 'ToPort': 8090, 'IpRanges': [{'CidrIp': '10.0.0.0/8'}]},
            {'IpProtocol': 'tcp', 'FromPort': 443, 'ToPort': 443, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}]),
            {'GroupIds': ['sg-2']})
        d._checkEc2EnclaveHostVsockExposed()
    assert _status(d, 'ec2EnclaveHostVsockExposed') == 1


def test_enclave_vsock_all_protocols_ipv6_flagged_and_sg_read_once():
    a = _instance(EnclaveOptions={'Enabled': True}, SecurityGroups=[{'GroupId': 'sg-4'}])
    b = _instance(EnclaveOptions={'Enabled': True}, SecurityGroups=[{'GroupId': 'sg-4'}])
    b.ec2Client = a.ec2Client
    with Stubber(a.ec2Client) as st:
        st.add_response('describe_security_groups', _sg('sg-4', [
            {'IpProtocol': '-1', 'Ipv6Ranges': [{'CidrIpv6': '::/0'}]}]), {'GroupIds': ['sg-4']})
        a._checkEc2EnclaveHostVsockExposed()
        b._checkEc2EnclaveHostVsockExposed()     # shared memo: no second call
        st.assert_no_pending_responses()
    assert _status(a, 'ec2EnclaveHostVsockExposed') == -1
    assert _status(b, 'ec2EnclaveHostVsockExposed') == -1


def test_enclave_vsock_skips_non_enclave():
    d = _instance(SecurityGroups=[{'GroupId': 'sg-3'}])
    d._checkEc2EnclaveHostVsockExposed()       # no stub: must not call the API
    assert 'ec2EnclaveHostVsockExposed' not in d.results


# ---------------------------------------------------------------- Ec2LaunchTemplate
def _template(versions, eniResponse=None):
    ec2 = _client('ec2')
    d = Ec2LaunchTemplate({'LaunchTemplateId': 'lt-1', 'LaunchTemplateName': 'web'}, ec2)
    st = Stubber(ec2)
    st.add_response('describe_launch_template_versions', {'LaunchTemplateVersions': versions},
                    {'LaunchTemplateId': 'lt-1'})
    if eniResponse is not None:
        st.add_response('describe_network_interfaces', eniResponse, None)
    return d, st


def _version(n, nis):
    return {'LaunchTemplateId': 'lt-1', 'VersionNumber': n, 'LaunchTemplateData': {'NetworkInterfaces': nis}}


def test_launch_template_public_ip_flagged():
    d, st = _template([_version(1, [{'DeviceIndex': 0}]), _version(2, [{'DeviceIndex': 0, 'AssociatePublicIpAddress': True}])])
    with st:
        d._checkEc2LaunchTemplatePublicIp()
    assert _status(d, 'ec2LaunchTemplatePublicIp') == -1
    assert 'v2' in d.results['ec2LaunchTemplatePublicIp'][1]


def test_launch_template_existing_eni_with_public_ip_flagged():
    d, st = _template([_version(1, [{'DeviceIndex': 0, 'NetworkInterfaceId': 'eni-9'}])],
                      {'NetworkInterfaces': [{'NetworkInterfaceId': 'eni-9', 'PrivateIpAddresses': [
                          {'PrivateIpAddress': '10.0.0.5', 'Association': {'PublicIp': '3.3.3.3'}}]}]})
    with st:
        d._checkEc2LaunchTemplatePublicIp()
    assert _status(d, 'ec2LaunchTemplatePublicIp') == -1


def test_launch_template_deleted_eni_is_clean_and_shared_eni_read_once():
    # Two versions attach the same ENI, which no longer exists: one call, and
    # NotFound means no public IP (Prowler skips ENIs it cannot see), not INFO.
    d, st = _template([_version(1, [{'DeviceIndex': 0, 'NetworkInterfaceId': 'eni-gone'}]),
                       _version(2, [{'DeviceIndex': 0, 'NetworkInterfaceId': 'eni-gone'}])])
    st.add_client_error('describe_network_interfaces', 'InvalidNetworkInterfaceID.NotFound')
    with st:
        d._checkEc2LaunchTemplatePublicIp()
        st.assert_no_pending_responses()
    assert _status(d, 'ec2LaunchTemplatePublicIp') == 1


def test_launch_template_eni_access_denied_is_info():
    d, st = _template([_version(1, [{'DeviceIndex': 0, 'NetworkInterfaceId': 'eni-9'}])])
    st.add_client_error('describe_network_interfaces', 'UnauthorizedOperation')
    with st:
        d._checkEc2LaunchTemplatePublicIp()
    assert _status(d, 'ec2LaunchTemplatePublicIp') == 0


def test_launch_template_public_ip_clean():
    d, st = _template([_version(1, [{'DeviceIndex': 0, 'AssociatePublicIpAddress': False}]), _version(2, [])])
    with st:
        d._checkEc2LaunchTemplatePublicIp()
        d._checkEc2UserDataSecrets()          # shares the one versions call
        st.assert_no_pending_responses()
    assert _status(d, 'ec2LaunchTemplatePublicIp') == 1
    assert _status(d, 'ec2UserDataSecrets') == 1


# ---------------------------------------------------------------- Ec2AutoScaling
def _asg(**extra):
    asg = {'AutoScalingGroupName': 'web', 'HealthCheckType': 'EC2', 'LoadBalancerNames': [],
           'TargetGroupARNs': [], 'AvailabilityZones': ['us-east-1a', 'us-east-1b'], 'Instances': []}
    asg.update(extra)
    asgClient = _client('autoscaling')
    return Ec2AutoScaling(asg, asgClient, _client('elbv2'), _client('elb'), _client('ec2')), asgClient


def _lc(public):
    return {'LaunchConfigurations': [{'LaunchConfigurationName': 'lc-web', 'ImageId': 'ami-1', 'InstanceType': 't3.micro',
                                      'CreatedTime': _dt.datetime(2024, 1, 1), 'AssociatePublicIpAddress': public}]}


@pytest.mark.parametrize('public,expected', [(True, -1), (False, 1)])
def test_asg_launch_config_public_ip(public, expected):
    d, client = _asg(LaunchConfigurationName='lc-web')
    with Stubber(client) as st:
        st.add_response('describe_launch_configurations', _lc(public), {'LaunchConfigurationNames': ['lc-web']})
        d._checkAsgLaunchConfigPublicIp()
    assert _status(d, 'asgLaunchConfigPublicIp') == expected


def test_asg_launch_config_public_ip_skips_launch_template():
    d, _ = _asg(LaunchTemplate={'LaunchTemplateId': 'lt-1', 'Version': '$Default'})
    d._checkAsgLaunchConfigPublicIp()
    assert 'asgLaunchConfigPublicIp' not in d.results


def test_asg_not_using_launch_template():
    lc, _ = _asg(LaunchConfigurationName='lc-web')
    lc._checkAsgNotUsingLaunchTemplate()
    assert _status(lc, 'asgNotUsingLaunchTemplate') == -1
    lt, _ = _asg(MixedInstancesPolicy={'LaunchTemplate': {'LaunchTemplateSpecification': {'LaunchTemplateId': 'lt-1'}}})
    lt._checkAsgNotUsingLaunchTemplate()
    assert _status(lt, 'asgNotUsingLaunchTemplate') == 1


def _spot(rebalance, onDemandPct=0):
    return dict(CapacityRebalance=rebalance, MixedInstancesPolicy={
        'LaunchTemplate': {'LaunchTemplateSpecification': {'LaunchTemplateId': 'lt-1'}},
        'InstancesDistribution': {'OnDemandPercentageAboveBaseCapacity': onDemandPct}})


def test_asg_capacity_rebalance():
    off, _ = _asg(**_spot(False))
    off._checkAsgCapacityRebalanceDisabled()
    assert _status(off, 'asgCapacityRebalanceDisabled') == -1
    on, _ = _asg(**_spot(True))
    on._checkAsgCapacityRebalanceDisabled()
    assert _status(on, 'asgCapacityRebalanceDisabled') == 1
    onDemand, _ = _asg(**_spot(False, onDemandPct=100))
    onDemand._checkAsgCapacityRebalanceDisabled()
    assert 'asgCapacityRebalanceDisabled' not in onDemand.results


def _inst(az, itype):
    return {'InstanceId': 'i-' + az[-1] + itype[:2], 'AvailabilityZone': az, 'InstanceType': itype}


def test_asg_single_instance_type_per_az():
    bad, _ = _asg(Instances=[_inst('us-east-1a', 'm5.large'), _inst('us-east-1b', 'm5.large'), _inst('us-east-1b', 'm6i.large')])
    bad._checkAsgSingleInstanceTypePerAz()
    assert _status(bad, 'asgSingleInstanceTypePerAz') == -1
    good, _ = _asg(Instances=[_inst('us-east-1a', 'm5.large'), _inst('us-east-1a', 'm6i.large'),
                              _inst('us-east-1b', 'm5.large'), _inst('us-east-1b', 'm6i.large')])
    good._checkAsgSingleInstanceTypePerAz()
    assert _status(good, 'asgSingleInstanceTypePerAz') == 1
    oneAz, _ = _asg(Instances=[_inst('us-east-1a', 'm5.large'), _inst('us-east-1a', 'm6i.large')])
    oneAz._checkAsgSingleInstanceTypePerAz()
    assert _status(oneAz, 'asgSingleInstanceTypePerAz') == -1
    empty, _ = _asg()
    empty._checkAsgSingleInstanceTypePerAz()
    assert _status(empty, 'asgSingleInstanceTypePerAz') == 0


# ---------------------------------------------------------------- Ec2ElbClassic
def _clb(scheme='internet-facing'):
    client = _client('elb')
    return Ec2ElbClassic({'LoadBalancerName': 'clb', 'Scheme': scheme, 'DNSName': 'clb.example',
                          'ListenerDescriptions': [], 'SecurityGroups': []}, client), client


@pytest.mark.parametrize('mode,expected', [('monitor', -1), ('defensive', 1), ('strictest', 1)])
def test_clb_desync(mode, expected):
    d, client = _clb()
    with Stubber(client) as st:
        st.add_response('describe_load_balancer_attributes', {'LoadBalancerAttributes': {
            'AdditionalAttributes': [{'Key': 'elb.http.desyncmitigationmode', 'Value': mode}]}},
            {'LoadBalancerName': 'clb'})
        d._checkElbClassicDesyncMitigation()
    assert _status(d, 'elbClassicDesyncMitigation') == expected


def test_clb_internet_facing():
    pub, _ = _clb('internet-facing')
    pub._checkElbClassicInternetFacing()
    assert _status(pub, 'elbClassicInternetFacing') == -1
    internal, _ = _clb('internal')
    internal._checkElbClassicInternetFacing()
    assert _status(internal, 'elbClassicInternetFacing') == 1


# ---------------------------------------------------------------- Ec2ElbCommon
def _lb(lbType='application', attrs=None, listeners=None):
    client = _client('elbv2')
    d = Ec2ElbCommon({'LoadBalancerArn': LB_ARN, 'LoadBalancerName': 'web', 'Type': lbType}, [], client, None)
    st = Stubber(client)
    if attrs is not None:
        st.add_response('describe_load_balancer_attributes',
                        {'Attributes': [{'Key': k, 'Value': v} for k, v in attrs.items()]},
                        {'LoadBalancerArn': LB_ARN})
    if listeners is not None:
        st.add_response('describe_listeners', {'Listeners': listeners}, {'LoadBalancerArn': LB_ARN})
    return d, st


@pytest.mark.parametrize('value,expected', [('false', -1), ('true', 1)])
def test_deletion_protection(value, expected):
    d, st = _lb('network', {'deletion_protection.enabled': value})
    with st:
        d._checkElbDeletionProtectionDisabled()
    assert _status(d, 'elbDeletionProtectionDisabled') == expected


@pytest.mark.parametrize('value,expected', [('false', -1), ('true', 1)])
def test_drop_invalid_header(value, expected):
    d, st = _lb(attrs={'routing.http.drop_invalid_header_fields.enabled': value})
    with st:
        d._checkAlbDropInvalidHeaderDisabled()
    assert _status(d, 'albDropInvalidHeaderDisabled') == expected


def test_drop_invalid_header_skips_nlb():
    d, _ = _lb('network')
    d._checkAlbDropInvalidHeaderDisabled()
    d._checkAlbDesyncMitigation()
    assert d.results == {}


@pytest.mark.parametrize('mode,drop,expected', [
    ('monitor', 'false', -1),
    ('defensive', 'false', 1),
    ('strictest', 'false', 1),
    ('monitor', 'true', 1),          # Prowler exception: dropping invalid headers passes
])
def test_alb_desync(mode, drop, expected):
    d, st = _lb(attrs={'routing.http.desync_mitigation_mode': mode,
                       'routing.http.drop_invalid_header_fields.enabled': drop})
    with st:
        d._checkAlbDesyncMitigation()
    assert _status(d, 'albDesyncMitigation') == expected


def _listener(protocol, port, policy=None):
    l = {'ListenerArn': LB_ARN.replace(':loadbalancer/', ':listener/') + f"/{port}", 'Protocol': protocol, 'Port': port}
    if policy:
        l['SslPolicy'] = policy
    return l


def test_fips_flagged_and_clean():
    bad, st = _lb(listeners=[_listener('HTTPS', 443, 'ELBSecurityPolicy-TLS13-1-2-2021-06')])
    with st:
        bad._checkElbListenerNotFips()
    assert _status(bad, 'elbListenerNotFips') == -1
    good, st = _lb(listeners=[_listener('HTTPS', 443, 'ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04')])
    with st:
        good._checkElbListenerNotFips()
    assert _status(good, 'elbListenerNotFips') == 1


def test_pq_flagged_and_clean():
    bad, st = _lb(listeners=[_listener('TLS', 443, 'ELBSecurityPolicy-TLS13-1-2-2021-06')])
    with st:
        bad._checkElbListenerNotPqTls()
    assert _status(bad, 'elbListenerNotPqTls') == -1
    good, st = _lb(listeners=[_listener('HTTPS', 443, 'ELBSecurityPolicy-TLS13-1-2-PQ-2025-09'), _listener('HTTP', 80)])
    with st:
        good._checkElbListenerNotPqTls()
    assert _status(good, 'elbListenerNotPqTls') == 1


def test_tls_rules_skip_plain_http_only():
    d, st = _lb(listeners=[_listener('HTTP', 80)])
    with st:
        d._checkElbListenerNotFips()
        d._checkElbListenerNotPqTls()          # shares the memoized listeners
    assert d.results == {}


def test_no_listeners():
    empty, st = _lb(listeners=[])
    with st:
        empty._checkElbNoListeners()
    assert _status(empty, 'elbNoListeners') == -1
    some, st = _lb(listeners=[_listener('HTTP', 80)])
    with st:
        some._checkElbNoListeners()
    assert _status(some, 'elbNoListeners') == 1
