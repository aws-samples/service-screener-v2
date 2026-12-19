"""Scheduler use case: the scan image is built from repo source in CodeBuild into private ECR.

Stack tests need aws-cdk-lib (usecases/scheduler/src/infra/requirements.txt); skipped
without it, except when SSV2_REQUIRE_IAC_TESTS is set (CI). The Dockerfile and Lambda
handler tests need no CDK.
"""
import importlib.util
import json
import os
import re
import sys

import pytest

ROOT = os.path.join(os.path.dirname(__file__), '..')
INFRA = os.path.join(ROOT, 'usecases', 'scheduler', 'src', 'infra')
DOCKERFILE = os.path.join(ROOT, 'usecases', 'scheduler', 'docker', 'Dockerfile')
HANDLER = os.path.join(ROOT, 'usecases', 'scheduler', 'src', 'lambda', 'ssv2_imageBuilder', 'imageBuilder.py')
SHA = '0123456789abcdef0123456789abcdef01234567'


def _cdk():
    if os.environ.get('SSV2_REQUIRE_IAC_TESTS'):
        import aws_cdk as cdk
        from aws_cdk import assertions
        import aws_solutions_constructs.aws_eventbridge_lambda  # noqa: F401
    else:
        cdk = pytest.importorskip("aws_cdk")
        assertions = pytest.importorskip("aws_cdk.assertions")
        pytest.importorskip("aws_solutions_constructs.aws_eventbridge_lambda")
    if INFRA not in sys.path:
        sys.path.insert(0, INFRA)
    from service_screener_automation import service_screener_automation_stack as ssa
    return cdk, assertions, ssa


@pytest.fixture
def ssa():
    return _cdk()[2]


@pytest.fixture
def tpl(monkeypatch):
    cdk, assertions, ssa = _cdk()
    monkeypatch.setenv('BUCKET_NAME', 'unit-test-bucket')
    for k in ('SCREENER_IMAGE', 'CROSS_ACCOUNT_ROLE_NAMES'):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv('SSV2_REF', SHA)
    monkeypatch.setenv('SSV2_REPO', 'https://github.com/aws-samples/service-screener-v2.git')
    # Skip Lambda bundling (pip): tests/test_scheduler_lambda_bundle.py covers it
    stack = ssa.ServiceScreenerAutomationStack(cdk.App(context={'aws:cdk:bundling-stacks': []}), 'T', env=cdk.Environment(account='111122223333', region='us-east-1'))
    return assertions.Template.from_stack(stack).to_json()


def _of_type(tpl, typ):
    return {k: r for k, r in tpl['Resources'].items() if r['Type'] == typ}


def _role_statements(tpl, role_id):
    out = []
    for r in _of_type(tpl, 'AWS::IAM::Policy').values():
        if {'Ref': role_id} in r['Properties']['Roles']:
            for st in r['Properties']['PolicyDocument']['Statement']:
                acts = st['Action'] if isinstance(st['Action'], list) else [st['Action']]
                rs = st['Resource'] if isinstance(st['Resource'], list) else [st['Resource']]
                out.append((acts, rs))
    return out


# --- source repo and ref ---

@pytest.mark.parametrize('url', [
    'https://github.com/aws-samples/service-screener-v2.git',
    'https://github.com/someone/service-screener-v2',
])
def test_source_repo_accepts_public_github(monkeypatch, ssa, url):
    monkeypatch.setenv('SSV2_REPO', url)
    assert ssa.sourceRepo() == url


@pytest.mark.parametrize('url', [
    'http://github.com/aws-samples/service-screener-v2.git',
    'https://user:token@github.com/aws-samples/service-screener-v2.git',
    'https://gitlab.com/aws-samples/service-screener-v2.git',
    'https://github.com/aws-samples/service-screener-v2.git; curl x',
    'git@github.com:aws-samples/service-screener-v2.git',
])
def test_source_repo_refuses_others(monkeypatch, ssa, url):
    monkeypatch.setenv('SSV2_REPO', url)
    with pytest.raises(ValueError):
        ssa.sourceRepo()


@pytest.mark.parametrize('origin, expected', [
    ('https://github.com/someone/service-screener-v2.git', 'https://github.com/someone/service-screener-v2.git'),
    ('git@github.com:someone/service-screener-v2.git', 'https://github.com/someone/service-screener-v2.git'),
    # Not public GitHub over HTTPS (credentials, other host, local path): fall back
    ('https://user:token@github.com/someone/service-screener-v2.git', 'DEFAULT'),
    ('/home/me/service-screener-v2', 'DEFAULT'),
    ('', 'DEFAULT'),
])
def test_source_repo_default_from_origin(monkeypatch, ssa, origin, expected):
    monkeypatch.delenv('SSV2_REPO', raising=False)
    monkeypatch.setattr(ssa, '_git', lambda *a: origin)
    assert ssa.sourceRepo() == (ssa.DEFAULT_SOURCE_REPO if expected == 'DEFAULT' else expected)


def test_source_ref_default_is_checkout_head(monkeypatch, ssa):
    monkeypatch.delenv('SSV2_REF', raising=False)
    monkeypatch.setattr(ssa, '_git', lambda *a: SHA if a == ('rev-parse', 'HEAD') else '')
    assert ssa.sourceRef() == SHA


@pytest.mark.parametrize('ref', ['main', 'v1.0', SHA[:7], SHA.upper(), SHA + '0'])
def test_source_ref_refuses_moving_or_short(monkeypatch, ssa, ref):
    monkeypatch.setenv('SSV2_REF', ref)
    with pytest.raises(ValueError):
        ssa.sourceRef()


def test_source_ref_no_git(monkeypatch, ssa):
    monkeypatch.delenv('SSV2_REF', raising=False)
    monkeypatch.setattr(ssa, '_git', lambda *a: '')
    with pytest.raises(ValueError):
        ssa.sourceRef()


# --- synthesized resources ---

def test_ecr_repository_hardened(tpl):
    repos = _of_type(tpl, 'AWS::ECR::Repository')
    assert len(repos) == 1
    p = list(repos.values())[0]['Properties']
    assert p['ImageScanningConfiguration'] == {'ScanOnPush': True}
    assert p['ImageTagMutability'] == 'IMMUTABLE'
    # AES256 is the ECR default and CDK leaves it implicit; KMS would show here
    assert p.get('EncryptionConfiguration', {'EncryptionType': 'AES256'})['EncryptionType'] == 'AES256'
    assert '"countNumber":10' in p['LifecyclePolicy']['LifecyclePolicyText']
    assert 'RepositoryPolicyText' not in p


def test_codebuild_project_uses_public_source_without_credentials(tpl):
    projects = _of_type(tpl, 'AWS::CodeBuild::Project')
    assert len(projects) == 1
    p = list(projects.values())[0]['Properties']
    assert p['Source']['Type'] == 'NO_SOURCE'
    assert 'Auth' not in p['Source']
    env = {v['Name']: v for v in p['Environment']['EnvironmentVariables']}
    assert env['SSV2_REF']['Value'] == SHA and env['IMAGE_TAG']['Value'] == SHA
    assert env['SSV2_REPO']['Value'] == 'https://github.com/aws-samples/service-screener-v2.git'
    assert all(v['Type'] == 'PLAINTEXT' for v in env.values())
    assert p['Environment']['PrivilegedMode'] is True
    assert p['TimeoutInMinutes'] == 30
    spec = '\n'.join(json.loads(p['Source']['BuildSpec'])['phases']['build']['commands'])
    assert 'git clone' in spec and 'checkout --quiet --detach "$SSV2_REF"' in spec
    assert 'docker push "$IMAGE_REPO_URI:$IMAGE_TAG"' in spec
    assert 'describe-images' in spec  # skip the build when the tag is already there


def test_codebuild_role_scoped_to_repo(tpl):
    project = list(_of_type(tpl, 'AWS::CodeBuild::Project').values())[0]
    role_id = project['Properties']['ServiceRole']['Fn::GetAtt'][0]
    repo_id = next(iter(_of_type(tpl, 'AWS::ECR::Repository')))
    ecr = [(a, rs) for acts, rs in _role_statements(tpl, role_id) for a in acts if a.startswith('ecr:')]
    assert {a for a, _ in ecr} == {
        'ecr:GetAuthorizationToken', 'ecr:BatchCheckLayerAvailability', 'ecr:BatchGetImage',
        'ecr:GetDownloadUrlForLayer', 'ecr:PutImage', 'ecr:InitiateLayerUpload',
        'ecr:UploadLayerPart', 'ecr:CompleteLayerUpload', 'ecr:DescribeImages'}
    for a, rs in ecr:
        if a == 'ecr:GetAuthorizationToken':
            assert rs == ['*']
        else:
            assert rs == [{'Fn::GetAtt': [repo_id, 'Arn']}], (a, rs)


def test_build_lambdas_least_privilege(tpl):
    project_id = next(iter(_of_type(tpl, 'AWS::CodeBuild::Project')))
    fns = _of_type(tpl, 'AWS::Lambda::Function')
    seen = {}
    for k, fn in fns.items():
        handler = fn['Properties'].get('Handler', '')
        if handler.startswith('imageBuilder.'):
            role_id = fn['Properties']['Role']['Fn::GetAtt'][0]
            seen[handler] = _role_statements(tpl, role_id)
    assert seen == {
        'imageBuilder.on_event': [(['codebuild:StartBuild'], [{'Fn::GetAtt': [project_id, 'Arn']}])],
        'imageBuilder.is_complete': [(['codebuild:BatchGetBuilds'], [{'Fn::GetAtt': [project_id, 'Arn']}])],
    }


def test_job_definition_waits_for_build(tpl):
    run = [k for k, r in tpl['Resources'].items()
           if r['Type'] == 'AWS::CloudFormation::CustomResource' and r['Properties'].get('ImageTag') == SHA]
    assert len(run) == 1
    job = list(_of_type(tpl, 'AWS::Batch::JobDefinition').values())[0]
    assert run[0] in job['DependsOn']


def test_execution_role_pulls_only_this_repo(tpl):
    job = list(_of_type(tpl, 'AWS::Batch::JobDefinition').values())[0]
    role_id = job['Properties']['ContainerProperties']['ExecutionRoleArn']['Fn::GetAtt'][0]
    repo_id = next(iter(_of_type(tpl, 'AWS::ECR::Repository')))
    for acts, rs in _role_statements(tpl, role_id):
        for a in acts:
            if a.startswith('ecr:') and a != 'ecr:GetAuthorizationToken':
                assert rs == [{'Fn::GetAtt': [repo_id, 'Arn']}], (a, rs)


def test_output_names_image(tpl):
    assert tpl['Outputs']['ScreenerImage']['Value']['Fn::Join'][1][-1] == ':' + SHA


# --- Dockerfile (no CDK needed) ---

def test_dockerfile_base_pinned_and_non_root():
    text = open(DOCKERFILE).read()
    froms = re.findall(r'^FROM\s+(.+)$', text, re.M)
    assert len(froms) == 1
    assert re.search(r'@sha256:[0-9a-f]{64}$', froms[0].strip()), froms
    users = re.findall(r'^USER\s+(\S+)', text, re.M)
    assert users and users[-1].split(':')[0] not in ('root', '0')
    assert 'git clone' not in text  # code comes from the build context, not a moving branch


def test_dockerfile_takes_os_security_fixes():
    text = open(DOCKERFILE).read()
    assert re.search(r'apt-get update\s*\\\s*\n\s*&& apt-get upgrade -y', text), 'apt-get upgrade must follow apt-get update'


def test_dockerfile_platform_amd64_not_constant():
    # Batch runs x86_64; a constant --platform makes BuildKit warn (FromPlatformFlagConstDisallowed)
    text = open(DOCKERFILE).read()
    (frm,) = re.findall(r'^FROM\s+(.+)$', text, re.M)
    assert frm.startswith('--platform=${SCAN_PLATFORM} '), frm
    assert re.search(r'^ARG SCAN_PLATFORM=linux/amd64$', text, re.M)


# --- custom resource handler (no AWS calls) ---

class _StubCodeBuild:
    def __init__(self, status='IN_PROGRESS'):
        self.status, self.started = status, []

    def start_build(self, projectName):
        self.started.append(projectName)
        return {'build': {'id': projectName + ':build-1'}}

    def batch_get_builds(self, ids):
        return {'builds': [{'id': ids[0], 'buildStatus': self.status, 'logs': {'deepLink': 'https://example/log'}}]}


@pytest.fixture
def handler(monkeypatch):
    monkeypatch.setenv('AWS_DEFAULT_REGION', 'us-east-1')
    spec = importlib.util.spec_from_file_location('imageBuilder_under_test', HANDLER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    stub = _StubCodeBuild()
    mod.codebuild = stub
    return mod, stub


def _event(kind, **extra):
    ev = {'RequestType': kind, 'ResourceProperties': {'ProjectName': 'proj', 'ImageTag': SHA}}
    ev.update(extra)
    return ev


def test_handler_create_and_update_start_build(handler):
    mod, stub = handler
    for kind in ('Create', 'Update'):
        out = mod.on_event(_event(kind, PhysicalResourceId='old'), None)
        assert out == {'PhysicalResourceId': 'proj:' + SHA, 'Data': {'BuildId': 'proj:build-1'}}
    assert stub.started == ['proj', 'proj']


def test_handler_delete_does_nothing(handler):
    mod, stub = handler
    assert mod.on_event(_event('Delete', PhysicalResourceId='proj:x'), None) == {'PhysicalResourceId': 'proj:x'}
    assert mod.is_complete(_event('Delete'), None) == {'IsComplete': True}
    assert stub.started == []


@pytest.mark.parametrize('status, done', [('IN_PROGRESS', False), ('SUCCEEDED', True)])
def test_handler_is_complete(handler, status, done):
    mod, stub = handler
    stub.status = status
    assert mod.is_complete(_event('Create', Data={'BuildId': 'b'}), None)['IsComplete'] is done


@pytest.mark.parametrize('status', ['FAILED', 'FAULT', 'STOPPED', 'TIMED_OUT'])
def test_handler_failed_build_fails_deploy(handler, status):
    mod, stub = handler
    stub.status = status
    with pytest.raises(RuntimeError, match=status):
        mod.is_complete(_event('Create', Data={'BuildId': 'b'}), None)
