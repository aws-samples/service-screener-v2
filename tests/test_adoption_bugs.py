"""Adoption bugs: aws-samples#212 (ASG with a deleted target group),
aws-samples#218 (innodb_open_files left at the engine default), the raw traceback
when there are no AWS credentials (old issue #119), and the README zip path.
All AWS calls are stubbed."""
import os
import sys

import botocore.exceptions
import botocore.session
import pytest
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import main  # noqa: E402
from utils import AccountTargets, RunWorkspace, ScanRunner  # noqa: E402
from utils.Config import Config  # noqa: E402
from services.Evaluator import runSingleCheck  # noqa: E402
from services.ec2.drivers.Ec2AutoScaling import Ec2AutoScaling  # noqa: E402
from services.rds.drivers.RdsMysql import RdsMysql  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

TG_OK = 'arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/ok/0123456789abcdef'
TG_GONE = 'arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/gone/fedcba9876543210'
LB_ARN = 'arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/web/50dc6c495c0c9188'


@pytest.fixture(autouse=True)
def _restoreConfig():
    cache = Config.retrieveAllCache()
    saved = dict(cache)
    Config.set('stsInfo', {'Account': '111111111111'})
    Config.set('__sharedMemo', None)
    yield
    cache.clear()
    cache.update(saved)


def _client(service):
    return botocore.session.get_session().create_client(
        service, region_name='us-east-1', endpoint_url='https://127.0.0.1:1',
        aws_access_key_id='testing', aws_secret_access_key='testing')


def _asg(**extra):
    asg = {'AutoScalingGroupName': 'web', 'HealthCheckType': 'ELB', 'LoadBalancerNames': [],
           'TargetGroupARNs': [TG_OK, TG_GONE]}
    asg.update(extra)
    elb = _client('elbv2')
    return Ec2AutoScaling(asg, _client('autoscaling'), elb, _client('elb'), _client('ec2')), elb


def _tg(arn, lbs):
    return {'TargetGroupArn': arn, 'LoadBalancerArns': lbs}


# ------------------------------------------------------------ aws-samples#212
def test_deleted_target_group_is_a_finding_not_an_error():
    d, elb = _asg()
    with Stubber(elb) as st:
        st.add_client_error('describe_target_groups', 'TargetGroupNotFound',
                            'One or more target groups not found',
                            expected_params={'TargetGroupArns': [TG_OK, TG_GONE]})
        st.add_response('describe_target_groups', {'TargetGroups': [_tg(TG_OK, [LB_ARN])]},
                        {'TargetGroupArns': [TG_OK]})
        st.add_client_error('describe_target_groups', 'TargetGroupNotFound', 'not found',
                            expected_params={'TargetGroupArns': [TG_GONE]})
        assert runSingleCheck(d, '_checkTargetGroupELBAssociation') == 'OK'
        st.assert_no_pending_responses()
    assert d.results['ASGTargetGroupELBExist'] == [-1, 'Target group not found: ' + TG_GONE]


def test_live_target_groups_keep_one_call_and_old_result():
    d, elb = _asg(TargetGroupARNs=[TG_OK])
    with Stubber(elb) as st:
        st.add_response('describe_target_groups', {'TargetGroups': [_tg(TG_OK, [LB_ARN])]},
                        {'TargetGroupArns': [TG_OK]})
        d._checkTargetGroupELBAssociation()
        st.assert_no_pending_responses()
    assert 'ASGTargetGroupELBExist' not in d.results

    d, elb = _asg(TargetGroupARNs=[TG_OK])
    with Stubber(elb) as st:
        st.add_response('describe_target_groups', {'TargetGroups': [_tg(TG_OK, [])]},
                        {'TargetGroupArns': [TG_OK]})
        d._checkTargetGroupELBAssociation()
    assert d.results['ASGTargetGroupELBExist'] == [-1, '']


def test_other_target_group_errors_still_raise():
    d, elb = _asg()
    with Stubber(elb) as st:
        st.add_client_error('describe_target_groups', 'AccessDenied', 'no')
        with pytest.raises(botocore.exceptions.ClientError):
            d._checkTargetGroupELBAssociation()


def test_asg_missing_fields_do_not_fail_checks():
    asg = {'AutoScalingGroupName': 'web',
           'MixedInstancesPolicy': {'LaunchTemplate': {'LaunchTemplateSpecification': {'LaunchTemplateName': 'lt'}}}}
    d = Ec2AutoScaling(asg, _client('autoscaling'), _client('elbv2'), _client('elb'), _client('ec2'))
    for m in ('_checkELBHealthCheckWithoutAssociation', '_checkELBHealthCheckEnabled',
              '_checkTargetGroupELBAssociation', '_checkClassicLBAssociation', '_checkAMIExist'):
        assert runSingleCheck(d, m) == 'OK', m


def test_deleted_launch_template_is_a_finding_not_an_error():
    asg = {'AutoScalingGroupName': 'web',
           'MixedInstancesPolicy': {'LaunchTemplate': {'LaunchTemplateSpecification': {
               'LaunchTemplateId': 'lt-0123456789abcdef0', 'Version': '$Latest'}}}}
    ec2 = _client('ec2')
    d = Ec2AutoScaling(asg, _client('autoscaling'), _client('elbv2'), _client('elb'), ec2)
    with Stubber(ec2) as st:
        st.add_client_error('describe_launch_template_versions', 'InvalidLaunchTemplateId.NotFound', 'gone')
        assert runSingleCheck(d, '_checkAMIExist') == 'OK'
    assert d.results['ASGAMIExist'] == [-1, 'Launch template not found: lt-0123456789abcdef0 ($Latest)']

    Config.set('__sharedMemo', None)
    d = Ec2AutoScaling(asg, _client('autoscaling'), _client('elbv2'), _client('elb'), ec2)
    with Stubber(ec2) as st:
        st.add_client_error('describe_launch_template_versions', 'UnauthorizedOperation', 'no')
        with pytest.raises(botocore.exceptions.ClientError):
            d._checkAMIExist()


# ------------------------------------------------------------ aws-samples#218
def _mysql(params):
    d = RdsMysql.__new__(RdsMysql)
    d.results = {}
    d.dbParams = params
    d._checkParamInnodbSettings()
    return d.results.get('MYSQL__innodb_open_files')


@pytest.mark.parametrize('params', [{}, {'innodb_open_files': '-1'},
                                    {'innodb_open_files': '{DBInstanceClassMemory/1048576}'},
                                    {'innodb_open_files': '2000'}, {'innodb_open_files': '65'}])
def test_innodb_open_files_default_auto_or_high_not_flagged(params):
    assert _mysql(params) is None


@pytest.mark.parametrize('value', ['10', '64', '0'])
def test_innodb_open_files_low_value_flagged(value):
    assert _mysql({'innodb_open_files': value}) == [-1, 'Configured: {}, Recommended: 65'.format(value)]


# ------------------------------------------------------------ no credentials
@pytest.fixture
def env(tmp_path, monkeypatch):
    import constants as _C
    adminlte = tmp_path / 'adminlte' / 'aws'
    adminlte.mkdir(parents=True)
    monkeypatch.setattr(_C, 'ADMINLTE_DIR', str(adminlte))
    monkeypatch.setattr(_C, 'FORK_DIR', str(tmp_path / '__fork'))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(RunWorkspace, 'setup_logging', lambda: str(tmp_path / 'ssv2.log'))
    monkeypatch.setattr(ScanRunner.Checkpoint, 'prepareForRun', staticmethod(lambda *a, **k: None))


class _Sts:
    def __init__(self, err):
        self.err = err

    def get_caller_identity(self):
        raise self.err


class _Session:
    def __init__(self, err):
        self.err = err

    def client(self, name, **k):
        return _Sts(self.err)


def _runMain(monkeypatch, err, *extra):
    monkeypatch.setattr(AccountTargets.boto3, 'Session', lambda **k: _Session(err))
    monkeypatch.setattr(sys, 'argv', ['main.py', '--regions', 'us-east-1', '--services', 's3',
                                      '--skip-role-check', '1', *extra])
    main.main()


def test_no_credentials_prints_one_line_and_exits_1(env, monkeypatch, capsys):
    with pytest.raises(SystemExit) as e:
        _runMain(monkeypatch, botocore.exceptions.NoCredentialsError())
    assert e.value.code == 1
    err = capsys.readouterr().err
    lines = [l for l in err.splitlines() if l.strip()]
    assert len(lines) == 1
    assert 'Unable to locate credentials' in lines[0]
    assert 'aws sts get-caller-identity' in lines[0] and '--profile' in lines[0]
    assert 'Traceback' not in err


def test_expired_token_prints_one_line(env, monkeypatch, capsys):
    err = botocore.exceptions.ClientError(
        {'Error': {'Code': 'ExpiredToken', 'Message': 'expired'}}, 'GetCallerIdentity')
    with pytest.raises(SystemExit) as e:
        _runMain(monkeypatch, err)
    assert e.value.code == 1
    assert 'AWS rejected the credentials (ExpiredToken)' in capsys.readouterr().err


def test_no_credentials_with_debug_keeps_traceback(env, monkeypatch):
    with pytest.raises(botocore.exceptions.NoCredentialsError):
        _runMain(monkeypatch, botocore.exceptions.NoCredentialsError(), '--debug', '1')


def test_missing_profile_prints_one_line(env, monkeypatch, capsys):
    def noProfile(**k):
        raise botocore.exceptions.ProfileNotFound(profile='nope')
    monkeypatch.setattr(AccountTargets.boto3, 'Session', noProfile)
    monkeypatch.setattr(sys, 'argv', ['main.py', '--regions', 'us-east-1', '--services', 's3', '--profile', 'nope'])
    with pytest.raises(SystemExit) as e:
        main.main()
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "The config profile (nope) could not be found" in err and 'Traceback' not in err


def test_other_errors_are_not_hidden():
    assert AccountTargets.credentialErrorLine(ValueError('x')) is None
    assert AccountTargets.credentialErrorLine(botocore.exceptions.ClientError(
        {'Error': {'Code': 'Throttling', 'Message': 'slow'}}, 'GetCallerIdentity')) is None


# ------------------------------------------------------------ README zip path
def test_readme_zip_path_matches_main():
    # main.py (utils/RunWorkspace.py) prints the zip path of the clone it runs from; the README clones
    # into ~/service-screener-v2, which CloudShell keeps between sessions.
    with open(os.path.join(ROOT, 'utils', 'RunWorkspace.py'), encoding='utf-8') as f:
        src = f.read()
    assert "os.path.join(_C.ROOT_DIR, 'output.zip')" in src
    assert '/tmp/service-screener-v2/output.zip' not in src
    with open(os.path.join(ROOT, 'README.md'), encoding='utf-8') as f:
        readme = f.read()
    # The CloudShell Download file dialog takes an absolute path or one
    # relative to the home folder; it does not expand '~'.
    assert '/home/cloudshell-user/service-screener-v2/output.zip' in readme
    assert '`service-screener-v2/output.zip` also works' in readme
    assert '~/service-screener-v2/output.zip' not in readme
    assert 'git clone https://github.com/aws-samples/service-screener-v2.git ~/service-screener-v2' in readme
    assert '/tmp/service-screener-v2' not in readme
