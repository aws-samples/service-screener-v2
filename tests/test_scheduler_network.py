"""Scheduler use case: where the scan task runs (SSV2_NETWORK, SUBNET_IDS, VPC_ID).

Needs aws-cdk-lib (usecases/scheduler/src/infra/requirements.txt); skipped without it,
except when SSV2_REQUIRE_IAC_TESTS is set (CI), where a missing dependency fails.
"""
import os
import sys

import pytest

if os.environ.get('SSV2_REQUIRE_IAC_TESTS'):
    import aws_cdk as cdk
    from aws_cdk import assertions
    import aws_solutions_constructs.aws_eventbridge_lambda  # noqa: F401
else:
    cdk = pytest.importorskip("aws_cdk")
    assertions = pytest.importorskip("aws_cdk.assertions")
    pytest.importorskip("aws_solutions_constructs.aws_eventbridge_lambda")

INFRA = os.path.join(os.path.dirname(__file__), '..', 'usecases', 'scheduler', 'src', 'infra')
sys.path.insert(0, INFRA)

from service_screener_automation import service_screener_automation_stack as ssa  # noqa: E402

SHA = '0123456789abcdef0123456789abcdef01234567'
SUB_A = 'subnet-0123456789abcdef0'
SUB_B = 'subnet-0123456789abcdef1'
VPC = 'vpc-0123456789abcdef0'
NET_VARS = ('SSV2_NETWORK', 'SUBNET_IDS', 'VPC_ID')


def _clear(monkeypatch):
    for k in NET_VARS:
        monkeypatch.delenv(k, raising=False)


def _template(monkeypatch, **env):
    monkeypatch.setenv('BUCKET_NAME', 'unit-test-bucket')
    for k in ('SCREENER_IMAGE', 'CROSS_ACCOUNT_ROLE_NAMES', 'SSV2_REPO') + NET_VARS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv('SSV2_REF', SHA)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    stack = ssa.ServiceScreenerAutomationStack(cdk.App(), 'T', env=cdk.Environment(account='111122223333', region='us-east-1'))
    return assertions.Template.from_stack(stack).to_json()


def _of_type(tpl, typ):
    return [r for r in tpl['Resources'].values() if r['Type'] == typ]


def _ce_subnets(tpl):
    (ce,) = _of_type(tpl, 'AWS::Batch::ComputeEnvironment')
    return ce['Properties']['ComputeResources']['Subnets']


def _public_ip(tpl):
    (jd,) = _of_type(tpl, 'AWS::Batch::JobDefinition')
    return jd['Properties']['ContainerProperties']['NetworkConfiguration']['AssignPublicIp']


def _subnet_ids_by_kind(tpl, kind):
    # CDK names subnets VPC<Kind>Subnet<N>Subnet...
    return {k for k, r in tpl['Resources'].items()
            if r['Type'] == 'AWS::EC2::Subnet' and k.startswith('VPC' + kind + 'Subnet')}


# --- input validation (no synth) ---

def test_mode_default_is_public(monkeypatch):
    _clear(monkeypatch)
    assert ssa.networkMode() == ('public', None, None)


@pytest.mark.parametrize('value,mode', [('public', 'public'), ('nat', 'nat'), (' NAT ', 'nat')])
def test_mode_named(monkeypatch, value, mode):
    _clear(monkeypatch)
    monkeypatch.setenv('SSV2_NETWORK', value)
    assert ssa.networkMode() == (mode, None, None)


def test_mode_subnets_dedupes_and_trims(monkeypatch):
    _clear(monkeypatch)
    monkeypatch.setenv('SUBNET_IDS', ' %s,%s, %s,' % (SUB_A, SUB_B, SUB_A))
    monkeypatch.setenv('VPC_ID', VPC)
    assert ssa.networkMode() == ('subnets', VPC, [SUB_A, SUB_B])


@pytest.mark.parametrize('env,msg', [
    ({'SSV2_NETWORK': 'private'}, 'SSV2_NETWORK must be'),
    ({'SSV2_NETWORK': 'nat', 'SUBNET_IDS': SUB_A, 'VPC_ID': VPC}, 'not both'),
    ({'SSV2_NETWORK': 'public', 'SUBNET_IDS': SUB_A, 'VPC_ID': VPC}, 'not both'),
    ({'VPC_ID': VPC}, 'only used with SUBNET_IDS'),
    ({'SUBNET_IDS': SUB_A}, 'needs VPC_ID'),
    ({'SUBNET_IDS': SUB_A, 'VPC_ID': 'vpc-xyz'}, 'needs VPC_ID'),
    ({'SUBNET_IDS': 'subnet-123', 'VPC_ID': VPC}, 'Invalid subnet ID'),
    ({'SUBNET_IDS': SUB_A + ';' + SUB_B, 'VPC_ID': VPC}, 'Invalid subnet ID'),
    ({'SUBNET_IDS': ' , ', 'VPC_ID': VPC}, 'no subnet IDs'),
])
def test_mode_refuses_bad_input(monkeypatch, env, msg):
    _clear(monkeypatch)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ValueError, match=msg):
        ssa.networkMode()


def test_synth_fails_on_bad_combo(monkeypatch):
    with pytest.raises(ValueError, match='not both'):
        _template(monkeypatch, SSV2_NETWORK='nat', SUBNET_IDS=SUB_A, VPC_ID=VPC)


# --- synth per mode ---

def test_synth_public_default_unchanged(monkeypatch):
    tpl = _template(monkeypatch)
    assert _of_type(tpl, 'AWS::EC2::NatGateway') == []
    assert _of_type(tpl, 'AWS::EC2::EIP') == []
    assert _of_type(tpl, 'AWS::EC2::VPCEndpoint') == []
    public = _subnet_ids_by_kind(tpl, 'Public')
    assert len(public) == 2 and _subnet_ids_by_kind(tpl, 'Private') == set()
    assert {s['Ref'] for s in _ce_subnets(tpl)} == public
    assert _public_ip(tpl) == 'ENABLED'


def test_synth_nat(monkeypatch):
    tpl = _template(monkeypatch, SSV2_NETWORK='nat')
    assert len(_of_type(tpl, 'AWS::EC2::NatGateway')) == 1
    assert len(_of_type(tpl, 'AWS::EC2::EIP')) == 1
    private = _subnet_ids_by_kind(tpl, 'Private')
    public = _subnet_ids_by_kind(tpl, 'Public')
    assert len(private) == 2 and len(public) == 2
    # The task runs in the private subnets only, with no public IP
    assert {s['Ref'] for s in _ce_subnets(tpl)} == private
    assert _public_ip(tpl) == 'DISABLED'
    # Private subnets default-route to the NAT, not the internet gateway
    for r in _of_type(tpl, 'AWS::EC2::Route'):
        rt = r['Properties']['RouteTableId']['Ref']
        if rt.startswith('VPCPrivate'):
            assert 'NatGatewayId' in r['Properties'] and 'GatewayId' not in r['Properties']
    # Free S3 gateway endpoint on the private route tables
    (ep,) = _of_type(tpl, 'AWS::EC2::VPCEndpoint')
    assert ep['Properties']['VpcEndpointType'] == 'Gateway'
    assert 's3' in str(ep['Properties']['ServiceName'])
    assert {t['Ref'] for t in ep['Properties']['RouteTableIds']} == {
        k for k, r in tpl['Resources'].items()
        if r['Type'] == 'AWS::EC2::RouteTable' and k.startswith('VPCPrivate')}


def test_synth_nat_keeps_public_subnet_cidrs(monkeypatch):
    # A stack deployed in the default mode updates in place: its public subnets keep their CIDRs
    def cidrs(tpl):
        return {k: r['Properties']['CidrBlock'] for k, r in tpl['Resources'].items()
                if r['Type'] == 'AWS::EC2::Subnet' and k.startswith('VPCPublic')}
    assert cidrs(_template(monkeypatch)) == cidrs(_template(monkeypatch, SSV2_NETWORK='nat'))


def test_synth_own_subnets(monkeypatch):
    tpl = _template(monkeypatch, SUBNET_IDS=SUB_A + ',' + SUB_B, VPC_ID=VPC)
    for typ in ('AWS::EC2::VPC', 'AWS::EC2::Subnet', 'AWS::EC2::NatGateway', 'AWS::EC2::InternetGateway',
                'AWS::EC2::EIP', 'AWS::EC2::VPCEndpoint'):
        assert _of_type(tpl, typ) == [], typ
    assert _ce_subnets(tpl) == [SUB_A, SUB_B]
    assert _public_ip(tpl) == 'DISABLED'
    (sg,) = _of_type(tpl, 'AWS::EC2::SecurityGroup')
    assert sg['Properties']['VpcId'] == VPC


def _ce_id(tpl):
    (cid,) = [k for k, r in tpl['Resources'].items() if r['Type'] == 'AWS::Batch::ComputeEnvironment']
    return cid


def test_compute_environment_replaced_on_network_change(monkeypatch):
    # Batch refuses a CloudFormation in-place update of a Fargate compute environment's
    # subnets, so each network gets its own logical ID. Public keeps the original ID.
    public = _ce_id(_template(monkeypatch))
    nat = _ce_id(_template(monkeypatch, SSV2_NETWORK='nat'))
    own = _ce_id(_template(monkeypatch, SUBNET_IDS=SUB_A, VPC_ID=VPC))
    own2 = _ce_id(_template(monkeypatch, SUBNET_IDS=SUB_A + ',' + SUB_B, VPC_ID=VPC))
    own_again = _ce_id(_template(monkeypatch, SUBNET_IDS=SUB_A, VPC_ID=VPC))
    assert public.startswith('ScreenerEnv') and not public.startswith(('ScreenerEnvNat', 'ScreenerEnvSubnets'))
    assert nat.startswith('ScreenerEnvNat')
    assert own.startswith('ScreenerEnvSubnets')
    assert len({public, nat, own, own2}) == 4
    assert own == own_again


@pytest.mark.parametrize('env', [{}, {'SSV2_NETWORK': 'nat'}, {'SUBNET_IDS': SUB_A, 'VPC_ID': VPC}])
def test_job_queue_uses_the_compute_environment(monkeypatch, env):
    tpl = _template(monkeypatch, **env)
    (q,) = _of_type(tpl, 'AWS::Batch::JobQueue')
    refs = [o['ComputeEnvironment'] for o in q['Properties']['ComputeEnvironmentOrder']]
    assert refs == [{'Fn::GetAtt': [_ce_id(tpl), 'ComputeEnvironmentArn']}] or refs == [{'Ref': _ce_id(tpl)}]


@pytest.mark.parametrize('env', [{}, {'SSV2_NETWORK': 'nat'}, {'SUBNET_IDS': SUB_A, 'VPC_ID': VPC}])
def test_synth_no_ingress_any_mode(monkeypatch, env):
    tpl = _template(monkeypatch, **env)
    for sg in _of_type(tpl, 'AWS::EC2::SecurityGroup'):
        assert 'SecurityGroupIngress' not in sg['Properties']
    assert _of_type(tpl, 'AWS::EC2::SecurityGroupIngress') == []
