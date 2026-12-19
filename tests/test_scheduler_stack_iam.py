"""Scheduler use case: the scan image is pinned and the job role is least privilege.

Needs aws-cdk-lib (usecases/scheduler/src/infra/requirements.txt); skipped without it,
except when SSV2_REQUIRE_IAC_TESTS is set (CI), where a missing dependency fails.
"""
import json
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


def _template(monkeypatch, **env):
    monkeypatch.setenv('BUCKET_NAME', 'unit-test-bucket')
    for k in ('SCREENER_IMAGE', 'CROSS_ACCOUNT_ROLE_NAMES', 'SSV2_REPO'):
        monkeypatch.delenv(k, raising=False)
    # Fixed source commit, so the template does not depend on this checkout's HEAD
    monkeypatch.setenv('SSV2_REF', SHA)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    # Skip Lambda bundling (pip): tests/test_scheduler_lambda_bundle.py covers it
    app = cdk.App(context={'aws:cdk:bundling-stacks': []})
    stack = ssa.ServiceScreenerAutomationStack(app, 'T', env=cdk.Environment(account='111122223333', region='us-east-1'))
    return assertions.Template.from_stack(stack).to_json()


def _statements(tpl):
    out = []
    for res in tpl['Resources'].values():
        if res['Type'] == 'AWS::IAM::Policy':
            for st in res['Properties']['PolicyDocument']['Statement']:
                acts = st['Action'] if isinstance(st['Action'], list) else [st['Action']]
                rs = st['Resource'] if isinstance(st['Resource'], list) else [st['Resource']]
                out.append((res['Properties']['PolicyName'], acts, rs))
    return out


def _image(tpl):
    for res in tpl['Resources'].values():
        if res['Type'] == 'AWS::Batch::JobDefinition':
            return res['Properties']['ContainerProperties']['Image']


@pytest.mark.parametrize('image', [
    'yingtingaws/screener-scheduler@sha256:' + 'a' * 64,
    'example.com:5000/team/screener:1.2.3',
])
def test_screener_image_accepts_pinned(monkeypatch, image):
    monkeypatch.setenv('SCREENER_IMAGE', image)
    assert ssa.screenerImage() == image


@pytest.mark.parametrize('image', [
    'yingtingaws/screener-scheduler:latest',
    'yingtingaws/screener-scheduler',
    'example.com:5000/team/screener',
])
def test_screener_image_refuses_mutable(monkeypatch, image):
    monkeypatch.setenv('SCREENER_IMAGE', image)
    with pytest.raises(ValueError):
        ssa.screenerImage()


def test_no_override_builds_from_source(monkeypatch):
    monkeypatch.delenv('SCREENER_IMAGE', raising=False)
    assert ssa.screenerImage() is None


@pytest.mark.parametrize('names', ['*', 'Role*', 'a b', ' , '])
def test_role_names_refuse_wildcards_and_empty(monkeypatch, names):
    monkeypatch.setenv('CROSS_ACCOUNT_ROLE_NAMES', names)
    with pytest.raises(ValueError):
        ssa.crossAccountRoleArns()


def test_role_names_default_list(monkeypatch):
    # Existing setups using OrganizationAccountAccessRole must keep working after redeploy
    monkeypatch.delenv('CROSS_ACCOUNT_ROLE_NAMES', raising=False)
    assert ssa.crossAccountRoleArns() == [
        'arn:aws:iam::*:role/ServiceScreenerAutomationRole',
        'arn:aws:iam::*:role/ServiceScreenerAssumeRole',
        'arn:aws:iam::*:role/OrganizationAccountAccessRole',
    ]


def test_role_names_override_replaces_default(monkeypatch):
    monkeypatch.setenv('CROSS_ACCOUNT_ROLE_NAMES', 'ServiceScreenerAutomationRole')
    assert ssa.crossAccountRoleArns() == ['arn:aws:iam::*:role/ServiceScreenerAutomationRole']


def test_synth_assume_role_default(monkeypatch):
    tpl = _template(monkeypatch)
    assume = [rs for _, acts, rs in _statements(tpl) if 'sts:AssumeRole' in acts]
    assert len(assume) == 1
    assert sorted(assume[0]) == sorted(ssa.crossAccountRoleArns())
    assert 'arn:aws:iam::*:role/OrganizationAccountAccessRole' in assume[0]


def test_role_names_build_arns(monkeypatch):
    monkeypatch.setenv('CROSS_ACCOUNT_ROLE_NAMES', 'OrganizationAccountAccessRole, path/to/Role ')
    assert ssa.crossAccountRoleArns() == [
        'arn:aws:iam::*:role/OrganizationAccountAccessRole',
        'arn:aws:iam::*:role/path/to/Role',
    ]


def test_synth_job_image_override(monkeypatch):
    image = 'yingtingaws/screener-scheduler@sha256:' + 'a' * 64
    tpl = _template(monkeypatch, SCREENER_IMAGE=image)
    assert _image(tpl) == image
    types = {r['Type'] for r in tpl['Resources'].values()}
    assert 'AWS::ECR::Repository' not in types and 'AWS::CodeBuild::Project' not in types


def test_synth_job_image_built_from_source(monkeypatch):
    # Default: the job runs this stack's ECR image, tagged with the source commit
    tpl = _template(monkeypatch)
    parts = _image(tpl)['Fn::Join'][1]
    assert parts[-1] == ':' + SHA
    repo_id = next(k for k, r in tpl['Resources'].items() if r['Type'] == 'AWS::ECR::Repository')
    assert {'Ref': repo_id} in parts


def test_synth_assume_role_scoped(monkeypatch):
    tpl = _template(monkeypatch, CROSS_ACCOUNT_ROLE_NAMES='OrganizationAccountAccessRole')
    assume = [rs for _, acts, rs in _statements(tpl) if 'sts:AssumeRole' in acts]
    assert assume == [['arn:aws:iam::*:role/OrganizationAccountAccessRole']]


def _actions(tpl):
    return {a for _, acts, _ in _statements(tpl) for a in acts}


def test_synth_no_service_wildcard_actions(monkeypatch):
    for a in _actions(_template(monkeypatch)):
        assert not a.endswith(':*'), a


def test_synth_only_expected_star_resources(monkeypatch):
    # Only actions with no resource-level permissions are on "*". The CDK-owned
    # custom resource behind event_bridge_enabled may also put
    # s3:PutBucketNotification on "*"; newer aws-cdk-lib scopes it to the bucket.
    # ecr:GetAuthorizationToken: the image build and the Batch image pull.
    tpl = _template(monkeypatch)
    star = {a for _, acts, rs in _statements(tpl) if '*' in rs for a in acts}
    assert 'iam:SetSecurityTokenServicePreferences' in star, star
    assert star - {'s3:PutBucketNotification'} == {'iam:SetSecurityTokenServicePreferences', 'ecr:GetAuthorizationToken'}, star


def _job_role(tpl):
    roles = [r for r in tpl['Resources'].values() if r['Type'] == 'AWS::IAM::Role'
             and r['Properties'].get('Description') == 'Screener ECS JOB Scheduler Role']
    assert len(roles) == 1
    return roles[0]


def test_synth_job_role_least_privilege_reads(monkeypatch):
    tpl = _template(monkeypatch)
    arns = json.dumps(_job_role(tpl)['Properties']['ManagedPolicyArns'])
    assert ':iam::aws:policy/SecurityAudit' in arns
    assert ':iam::aws:policy/job-function/ViewOnlyAccess' in arns
    assert 'ReadOnlyAccess' not in arns
    managed = [r for r in tpl['Resources'].values() if r['Type'] == 'AWS::IAM::ManagedPolicy']
    assert len(managed) == 1
    with open(os.path.join(os.path.dirname(__file__), '..', 'docs', 'iam', 'ServiceScreenerExtraRead.json')) as f:
        want = json.load(f)['Statement']
    # CDK writes a one-item Action list as a plain string
    got = [dict(st, Action=st['Action'] if isinstance(st['Action'], list) else [st['Action']])
           for st in managed[0]['Properties']['PolicyDocument']['Statement']]
    assert got == want


def test_synth_removed_actions(monkeypatch):
    acts = _actions(_template(monkeypatch))
    for a in ('s3:DeleteObject', 'scheduler:*', 'sns:*', 'dynamodb:Scan', 'dynamodb:Query'):
        assert a not in acts, a
    for a in ('s3:PutObject', 's3:GetObject', 's3:ListBucket', 'sts:AssumeRole',
              'scheduler:CreateSchedule', 'scheduler:UpdateSchedule', 'scheduler:DeleteSchedule',
              'sns:CreateTopic', 'sns:DeleteTopic', 'sns:Subscribe', 'sns:Unsubscribe',
              'sns:ListSubscriptionsByTopic', 'sns:ListTopics', 'sns:Publish', 'batch:SubmitJob',
              'cloudformation:CreateStack'):
        assert a in acts, a


def test_synth_bucket_denies_plain_http(monkeypatch):
    tpl = _template(monkeypatch)
    pols = [r for r in tpl['Resources'].values() if r['Type'] == 'AWS::S3::BucketPolicy']
    sts = [s for p in pols for s in p['Properties']['PolicyDocument']['Statement']]
    assert any(s['Effect'] == 'Deny' and s.get('Condition', {}).get('Bool', {}).get('aws:SecureTransport') == 'false' for s in sts)


def _bucket_policy_statements(tpl, bucket_id):
    return [s for r in tpl['Resources'].values() if r['Type'] == 'AWS::S3::BucketPolicy'
            and r['Properties']['Bucket'] == {'Ref': bucket_id}
            for s in r['Properties']['PolicyDocument']['Statement']]


def test_synth_results_bucket_has_access_logging(monkeypatch):
    tpl = _template(monkeypatch)
    buckets = {k: r for k, r in tpl['Resources'].items() if r['Type'] == 'AWS::S3::Bucket'}
    log_ids = [k for k in buckets if k.startswith('AccessLogBucket')]
    assert len(log_ids) == 1, list(buckets)
    log_id = log_ids[0]
    results = [r for k, r in buckets.items() if k != log_id]
    assert len(results) == 1
    cfg = results[0]['Properties']['LoggingConfiguration']
    assert cfg['DestinationBucketName'] == {'Ref': log_id}
    assert cfg['LogFilePrefix'] == 'access-logs/'

    log = buckets[log_id]['Properties']
    assert 'LoggingConfiguration' not in log
    assert log['PublicAccessBlockConfiguration'] == {
        'BlockPublicAcls': True, 'BlockPublicPolicy': True,
        'IgnorePublicAcls': True, 'RestrictPublicBuckets': True}
    assert log['VersioningConfiguration'] == {'Status': 'Enabled'}
    assert log['BucketEncryption']['ServerSideEncryptionConfiguration'][0]['ServerSideEncryptionByDefault']['SSEAlgorithm'] == 'AES256'
    assert any(r.get('ExpirationInDays') == 90 for r in log['LifecycleConfiguration']['Rules'])
    assert buckets[log_id]['DeletionPolicy'] == 'Retain'
    sts = _bucket_policy_statements(tpl, log_id)
    assert any(s['Effect'] == 'Deny' and s.get('Condition', {}).get('Bool', {}).get('aws:SecureTransport') == 'false' for s in sts)


# Helper functions CDK adds itself; they have no log group setting (see README "Deleting the stack")
CDK_HELPER_FUNCTIONS = ('CustomVpcRestrictDefaultSG', 'BucketNotificationsHandler')


@pytest.mark.parametrize('env', [{}, {'SCREENER_IMAGE': 'yingtingaws/screener-scheduler@sha256:' + 'a' * 64}])
def test_synth_functions_log_to_stack_owned_groups(monkeypatch, env):
    # Otherwise Lambda creates /aws/lambda/<fn> itself: no retention, kept after stack delete
    tpl = _template(monkeypatch, **env)
    res = tpl['Resources']
    fns = {k: r for k, r in res.items() if r['Type'] == 'AWS::Lambda::Function'}
    ours = {k: r for k, r in fns.items() if not k.startswith(CDK_HELPER_FUNCTIONS)}
    assert any(k.startswith('ScreenerUpdate') for k in ours) and any(k.startswith('ScreenerResultsProcessor') for k in ours)
    for k, r in ours.items():
        ref = r['Properties'].get('LoggingConfig', {}).get('LogGroup', {}).get('Ref')
        assert ref, k
        group = res[ref]
        assert group['Type'] == 'AWS::Logs::LogGroup', k
        assert group['Properties']['RetentionInDays'] == 30, k
        assert group['DeletionPolicy'] == 'Delete', k


def test_synth_functions_use_python_313(monkeypatch):
    # Same minimum as the scanner (setup.py python_requires); older runtimes get fewer fixes
    fns = {k: r for k, r in _template(monkeypatch)['Resources'].items()
           if r['Type'] == 'AWS::Lambda::Function' and 'Providerframework' not in k
           and not k.startswith(CDK_HELPER_FUNCTIONS)}
    # The CDK custom-resource provider framework functions are Node.js, chosen by CDK
    assert sorted(k[:-8] for k in fns) == ['ScreenerImageBuildCheck', 'ScreenerImageBuildStart',
                                           'ScreenerResultsProcessor', 'ScreenerUpdate'], sorted(fns)
    for k, r in fns.items():
        assert r['Properties']['Runtime'] == 'python3.13', k


def test_synth_retained_resources_are_listed_in_readme(monkeypatch):
    # README "Deleting the stack" names every resource the stack keeps on delete
    tpl = _template(monkeypatch)
    kept = sorted(r['Type'] for r in tpl['Resources'].values() if r.get('DeletionPolicy') == 'Retain')
    assert kept == ['AWS::DynamoDB::GlobalTable', 'AWS::ECR::Repository', 'AWS::S3::Bucket', 'AWS::S3::Bucket'], kept
    readme = open(os.path.join(INFRA, '..', '..', 'README.md')).read()
    section = readme.split('## Deleting the stack', 1)[1].split('\n## ', 1)[0]
    for name in ('Results S3 bucket', 'Access-log S3 bucket', 'ECR repository', 'DynamoDB table'):
        assert name in section, name
