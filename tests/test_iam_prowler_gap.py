"""
Flag / clean tests for the IAM rules ported from Prowler (lane L3).

Drivers get prefetched authorization-details shapes directly; boto3 clients are
real clients behind an activated botocore Stubber (fake credentials,
unroutable endpoint), so no network call is made and any unexpected call fails.
"""
import datetime
import json
import os
import sys

import boto3
import pytest
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.iam.drivers import IamProwlerGap as Gap  # noqa: E402
from services.iam.drivers.IamAccount import IamAccount  # noqa: E402
from services.iam.drivers.IamRole import IamRole  # noqa: E402
from services.iam.drivers.IamUser import IamUser  # noqa: E402

ACCOUNT = '111122223333'
ORG_ID = 'o-abcdefghij'
ROOT_ID = 'r-ab12'
NOW = datetime.datetime.now(datetime.timezone.utc)
ADMIN = {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': '*', 'Resource': '*'}]}


def _client(service, region='us-east-1'):
    c = boto3.session.Session().client(service, region_name=region, aws_access_key_id='testing',
                                       aws_secret_access_key='testing', endpoint_url='https://127.0.0.1:1')
    stub = Stubber(c)
    stub.activate()
    return c, stub


@pytest.fixture(autouse=True)
def cfg():
    saved = {k: Config.get(k, None) for k in ('stsInfo', 'REGIONS_SELECTED')}
    Config.set('stsInfo', {'Account': ACCOUNT, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/x'})
    Config.set('REGIONS_SELECTED', ['us-east-1'])
    yield
    for k, v in saved.items():
        Config.set(k, v)


def _doc(*stmts):
    return {'Version': '2012-10-17', 'Statement': list(stmts)}


def _allow(action, resource='*', **extra):
    s = {'Effect': 'Allow', 'Action': action, 'Resource': resource}
    s.update(extra)
    return s


def _svcTrust(service='states.amazonaws.com', condition=None):
    s = {'Effect': 'Allow', 'Principal': {'Service': service}, 'Action': 'sts:AssumeRole'}
    if condition is not None:
        s['Condition'] = condition
    return _doc(s)


HUMAN_TRUST = _doc({'Effect': 'Allow', 'Principal': {'AWS': f'arn:aws:iam::{ACCOUNT}:root'}, 'Action': 'sts:AssumeRole'})


def _awsManaged(name):
    return {'PolicyName': name, 'PolicyArn': f'arn:aws:iam::aws:policy/{name}'}


# --------------------------------------------------------------------------- #
# Role rules
# --------------------------------------------------------------------------- #
def _role(trust=HUMAN_TRUST, attached=(), inline=(), docMap=None, name='app-role'):
    role = {'RoleName': name, 'Path': '/', 'Arn': f'arn:aws:iam::{ACCOUNT}:role/{name}',
            'CreateDate': NOW, 'RoleLastUsed': {}, 'AssumeRolePolicyDocument': trust,
            'AttachedManagedPolicies': list(attached),
            'RolePolicyList': [{'PolicyName': n, 'PolicyDocument': d} for n, d in inline]}
    iam, stub = _client('iam')
    r = IamRole(role, iam, {'roles': [role], 'users': [], 'groups': [], 'policies': []}, docMap or {})
    return r, stub


def _runRole(method, key, **kw):
    r, stub = _role(**kw)
    getattr(r, '_check' + method)()
    stub.assert_no_pending_responses()
    return r.results.get(key)


class TestRoleConfusedDeputy:
    K = 'roleConfusedDeputy'

    def test_flag_and_clean(self):
        assert _runRole('RoleConfusedDeputy', self.K, trust=_svcTrust())[0] == -1
        ok = _svcTrust(condition={'StringEquals': {'aws:SourceAccount': ACCOUNT}})
        assert _runRole('RoleConfusedDeputy', self.K, trust=ok)[0] == 1

    def test_exempt_service_and_non_service_role(self):
        # Not in SOURCE_KEY_TRUST_SERVICES (and Prowler-exempt): no result.
        assert _runRole('RoleConfusedDeputy', self.K, trust=_svcTrust('secretsmanager.amazonaws.com')) is None
        both = _svcTrust(['states.amazonaws.com', 'secretsmanager.amazonaws.com'])
        assert _runRole('RoleConfusedDeputy', self.K, trust=both)[0] == 1
        assert _runRole('RoleConfusedDeputy', self.K, trust=HUMAN_TRUST) is None

    def test_wildcard_value_is_not_restrictive(self):
        weak = _svcTrust(condition={'StringLike': {'aws:SourceAccount': '*'}})
        assert _runRole('RoleConfusedDeputy', self.K, trust=weak)[0] == -1


class TestRoleServiceTrustSourceNotScoped:
    K = 'roleServiceTrustSourceNotScoped'

    def test_flag_and_clean(self):
        weak = _svcTrust(condition={'StringLike': {'aws:SourceAccount': '1111*'}})
        assert _runRole('RoleServiceTrustSourceNotScoped', self.K, trust=weak)[0] == -1
        ok = _svcTrust(condition={'ArnLike': {'aws:SourceArn': f'arn:aws:sns:us-east-1:{ACCOUNT}:topic'}})
        assert _runRole('RoleServiceTrustSourceNotScoped', self.K, trust=ok)[0] == 1

    def test_unconditional_left_to_confused_deputy(self):
        assert _runRole('RoleServiceTrustSourceNotScoped', self.K, trust=_svcTrust()) is None

    def test_ifexists_needs_null_guard(self):
        # IfExists alone is not an enforced condition: Prowler leaves it to the
        # confused deputy check, which reports it.
        weak = _svcTrust(condition={'StringEqualsIfExists': {'aws:SourceAccount': ACCOUNT}})
        assert _runRole('RoleServiceTrustSourceNotScoped', self.K, trust=weak) is None
        assert _runRole('RoleConfusedDeputy', 'roleConfusedDeputy', trust=weak)[0] == -1
        unguarded = _svcTrust(condition={'StringEqualsIfExists': {'aws:SourceAccount': ACCOUNT},
                                         'Bool': {'aws:SecureTransport': 'true'}})
        assert _runRole('RoleServiceTrustSourceNotScoped', self.K, trust=unguarded)[0] == -1
        guarded = _svcTrust(condition={'StringEqualsIfExists': {'aws:SourceAccount': ACCOUNT},
                                       'Null': {'aws:SourceAccount': 'false'}})
        assert _runRole('RoleServiceTrustSourceNotScoped', self.K, trust=guarded)[0] == 1

    def test_org_pin_passes_and_notaction_is_manual(self):
        org = _svcTrust(condition={'StringEquals': {'aws:SourceOrgID': 'o-abcdefghij'}})
        r = _runRole('RoleServiceTrustSourceNotScoped', self.K, trust=org)
        assert r[0] == 1 and 'organization' in r[1]
        na = _doc({'Effect': 'Allow', 'Principal': {'Service': 'lambda.amazonaws.com'}, 'NotAction': 's3:*'})
        assert _runRole('RoleServiceTrustSourceNotScoped', self.K, trust=na)[0] == 0


@pytest.mark.parametrize('method,key,policy,serviceRoleSkipped', [
    ('RoleBedrockFullAccess', 'roleBedrockFullAccess', 'AmazonBedrockFullAccess', True),
    ('RoleSageMakerFullAccess', 'roleSageMakerFullAccess', 'AmazonSageMakerFullAccess', False),
    ('RoleAgentCoreFullAccess', 'roleAgentCoreFullAccess', 'BedrockAgentCoreFullAccess', True),
    ('RoleAgentCoreFullAccess', 'roleAgentCoreFullAccess', 'AgentRegistryFullAccess', True),
])
def test_aws_managed_full_access(method, key, policy, serviceRoleSkipped):
    r = _runRole(method, key, attached=[_awsManaged(policy)])
    assert r[0] == -1 and policy in r[1]
    assert _runRole(method, key, attached=[_awsManaged('ReadOnlyAccess')])[0] == 1
    # A customer managed policy with the same name is not the AWS managed one.
    same = {'PolicyName': policy, 'PolicyArn': f'arn:aws:iam::{ACCOUNT}:policy/{policy}'}
    assert _runRole(method, key, attached=[same])[0] == 1
    svc = _runRole(method, key, trust=_svcTrust('sagemaker.amazonaws.com'), attached=[_awsManaged(policy)])
    assert (svc is None) if serviceRoleSkipped else (svc[0] == -1)


class TestRoleAgentCorePaymentNoSeparation:
    K = 'roleAgentCorePaymentNoSeparation'
    M = 'RoleAgentCorePaymentNoSeparation'

    def test_flag_and_clean(self):
        both = _doc(_allow(['bedrock-agentcore:CreatePaymentSession', 'bedrock-agentcore:ProcessPayment']))
        assert _runRole(self.M, self.K, inline=[('pay', both)])[0] == -1
        one = _doc(_allow('bedrock-agentcore:ProcessPayment'))
        assert _runRole(self.M, self.K, inline=[('pay', one)])[0] == 1

    def test_deny_in_other_policy_removes_and_neither_is_silent(self):
        both = _doc(_allow('bedrock-agentcore:*Payment*'))
        deny = _doc({'Effect': 'Deny', 'Action': 'bedrock-agentcore:ProcessPayment', 'Resource': '*'})
        assert _runRole(self.M, self.K, inline=[('a', both), ('b', deny)])[0] == 1
        assert _runRole(self.M, self.K, inline=[('a', _doc(_allow('s3:GetObject')))]) is None

    def test_attached_managed_doc_from_map(self):
        arn = f'arn:aws:iam::{ACCOUNT}:policy/pay'
        r = _runRole(self.M, self.K, attached=[{'PolicyName': 'pay', 'PolicyArn': arn}], docMap={arn: ADMIN})
        assert r[0] == -1


# --------------------------------------------------------------------------- #
# User rule
# --------------------------------------------------------------------------- #
class TestBedrockApiKeyOverprivileged:
    K = 'bedrockApiKeyOverprivileged'

    def _run(self, inline, creds=True, attached=(), groups=()):
        name = 'BedrockAPIKey-abcd'
        detail = {'UserName': name, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/{name}', 'Path': '/',
                  'UserPolicyList': [{'PolicyName': 'p', 'PolicyDocument': d} for d in inline],
                  'AttachedManagedPolicies': list(attached), 'GroupList': list(groups), 'Tags': []}
        auth = {'users': [detail], 'roles': [], 'groups': [], 'policies': []}
        credMap = {name: [{'UserName': name, 'Status': 'Inactive', 'ServiceName': 'bedrock.amazonaws.com',
                           'ServiceSpecificCredentialId': 'ACCA1', 'CreateDate': NOW}]} if creds else {}
        iam, stub = _client('iam')
        u = IamUser({'user': name}, iam, auth, {'arn:aws:iam::aws:policy/AdministratorAccess': ADMIN}, credMap)
        u._checkBedrockApiKeyOverprivileged()
        stub.assert_no_pending_responses()
        return u.results.get(self.K)

    def test_flag_and_clean(self):
        assert self._run([ADMIN])[0] == -1
        assert self._run([_doc(_allow('bedrock:InvokeModel'))])[0] == 1

    def test_privesc_full_bedrock_and_attached_admin(self):
        r = self._run([_doc(_allow('iam:AttachUserPolicy'))])
        assert r[0] == -1 and 'iam:AttachUserPolicy' in r[1]
        assert 'bedrock:*' in self._run([_doc(_allow('bedrock:*'))])[1]
        assert self._run([], attached=[_awsManaged('AdministratorAccess')])[0] == -1

    def test_no_api_key_no_result(self):
        assert self._run([ADMIN], creds=False) is None


# --------------------------------------------------------------------------- #
# Account rules
# --------------------------------------------------------------------------- #
class _FakeSession:
    def __init__(self, clients):
        self.clients = clients

    def client(self, name, config=None):
        return self.clients[name]


def _account(auth=None, docMap=None, orgMaster=None, regional=None):
    clients, stubs = {}, {}
    for k, svc in (('iamClient', 'iam'), ('orgClient', 'organizations'), ('accClient', 'account'),
                   ('sppClient', 'support'), ('budgetClient', 'budgets'), ('curClient', 'cur'),
                   ('ctClient', 'cloudtrail'), ('backupClient', 'backup')):
        clients[k], stubs[k] = _client(svc)
    if orgMaster is None:
        stubs['orgClient'].add_client_error('describe_organization', 'AWSOrganizationsNotInUseException')
    else:
        stubs['orgClient'].add_response('describe_organization', {'Organization': {
            'Id': ORG_ID, 'MasterAccountId': orgMaster, 'FeatureSet': 'ALL',
            'Arn': f'arn:aws:organizations::{orgMaster}:organization/{ORG_ID}'}})
    auth = auth or {'roles': [], 'users': [], 'groups': [], 'policies': []}
    acc = IamAccount(None, clients, [], [], _FakeSession(regional or {}), auth, docMap or {})
    return acc, stubs


def _runAccount(method, key, **kw):
    acc, stubs = _account(**kw)
    getattr(acc, '_check' + method)()
    for s in stubs.values():
        s.assert_no_pending_responses()
    return acc.results.get(key)


def _managedAuth(doc, attached=1, name='custom'):
    return {'roles': [], 'users': [], 'groups': [], 'policies': [{
        'PolicyName': name, 'Arn': f'arn:aws:iam::{ACCOUNT}:policy/{name}', 'AttachmentCount': attached,
        'PolicyVersionList': [{'IsDefaultVersion': True, 'Document': doc}]}]}


def _inlineAuth(doc):
    return {'roles': [{'RoleName': 'r', 'Path': '/', 'RolePolicyList': [{'PolicyName': 'inl', 'PolicyDocument': doc}]}],
            'users': [], 'groups': [], 'policies': []}


class TestCustomPolicyPermissiveRoleAssumption:
    K, M = 'customPolicyPermissiveRoleAssumption', 'CustomPolicyPermissiveRoleAssumption'

    def test_flag_and_clean(self):
        assert _runAccount(self.M, self.K, auth=_managedAuth(_doc(_allow('sts:AssumeRole'))))[0] == -1
        ok = _doc(_allow('sts:AssumeRole', f'arn:aws:iam::{ACCOUNT}:role/deploy'))
        assert _runAccount(self.M, self.K, auth=_managedAuth(ok))[0] == 1

    def test_unattached_and_inline_not_in_scope(self):
        assert _runAccount(self.M, self.K, auth=_managedAuth(_doc(_allow('sts:*')), attached=0)) is None
        assert _runAccount(self.M, self.K, auth=_inlineAuth(_doc(_allow('sts:*')))) is None


class TestMarketplaceSubscribeWildcard:
    K, M = 'marketplaceSubscribeWildcard', 'MarketplaceSubscribeWildcard'

    def test_flag_and_clean_managed(self):
        assert _runAccount(self.M, self.K, auth=_managedAuth(_doc(_allow('aws-marketplace:Subscribe'))))[0] == -1
        ok = _doc(_allow('aws-marketplace:Subscribe', 'arn:aws:aws-marketplace::aws:prod-abc'))
        assert _runAccount(self.M, self.K, auth=_managedAuth(ok))[0] == 1

    def test_inline_and_deny(self):
        assert _runAccount(self.M, self.K, auth=_inlineAuth(_doc(_allow('aws-marketplace:*'))))[0] == -1
        denied = _doc(_allow('*'), {'Effect': 'Deny', 'Action': 'aws-marketplace:Subscribe', 'Resource': '*'})
        assert _runAccount(self.M, self.K, auth=_inlineAuth(denied))[0] == 1


class TestBedrockInvokeNoGuardrailCondition:
    K, M = 'bedrockInvokeNoGuardrailCondition', 'BedrockInvokeNoGuardrailCondition'

    def test_flag_and_clean(self):
        assert _runAccount(self.M, self.K, auth=_managedAuth(_doc(_allow('bedrock:InvokeModel'))))[0] == -1
        ok = _doc(_allow('bedrock:InvokeModel*', Condition={'StringEquals': {
            'bedrock:GuardrailIdentifier': f'arn:aws:bedrock:us-east-1:{ACCOUNT}:guardrail/g1:1'}}))
        assert _runAccount(self.M, self.K, auth=_managedAuth(ok))[0] == 1

    def test_deny_when_missing_and_out_of_scope(self):
        deny = _doc(_allow('bedrock:InvokeModel'), {'Effect': 'Deny', 'Action': 'bedrock:InvokeModel*', 'Resource': '*',
                                                    'Condition': {'Null': {'bedrock:GuardrailIdentifier': 'true'}}})
        assert _runAccount(self.M, self.K, auth=_inlineAuth(deny))[0] == 1
        assert _runAccount(self.M, self.K, auth=_inlineAuth(_doc(_allow('s3:GetObject')))) is None
        assert _runAccount(self.M, self.K, auth=_inlineAuth(_doc(_allow('bedrock:InvokeModel', 'arn:aws:s3:::b/*')))) is None


class TestAgentCoreWorkloadTokenWildcard:
    K, M = 'agentCoreWorkloadTokenWildcard', 'AgentCoreWorkloadTokenWildcard'

    def test_flag_and_clean(self):
        bad = _doc(_allow('bedrock-agentcore:GetWorkloadAccessToken*'))
        assert _runAccount(self.M, self.K, auth=_managedAuth(bad))[0] == -1
        ok = _doc(_allow('bedrock-agentcore:GetWorkloadAccessToken',
                         f'arn:aws:bedrock-agentcore:us-east-1:{ACCOUNT}:workload-identity-directory/default/workload-identity/agent1'))
        assert _runAccount(self.M, self.K, auth=_managedAuth(ok))[0] == 1

    def test_star_star_left_to_admin_and_notaction_manual(self):
        assert _runAccount(self.M, self.K, auth=_managedAuth(ADMIN))[0] == 1
        na = _doc({'Effect': 'Allow', 'NotAction': 'iam:*', 'Resource': '*'})
        assert _runAccount(self.M, self.K, auth=_managedAuth(na))[0] == 0


class TestAgentCorePassRoleUnrestricted:
    K, M = 'agentCorePassRoleUnrestricted', 'AgentCorePassRoleUnrestricted'

    def test_flag_and_clean(self):
        bad = _doc(_allow('iam:PassRole', Condition={'StringEquals': {'iam:PassedToService': 'bedrock-agentcore.amazonaws.com'}}))
        assert _runAccount(self.M, self.K, auth=_managedAuth(bad))[0] == -1
        ok = _doc(_allow('iam:PassRole', f'arn:aws:iam::{ACCOUNT}:role/agentcore-exec',
                         Condition={'StringEquals': {'iam:PassedToService': 'bedrock-agentcore.amazonaws.com'}}))
        assert _runAccount(self.M, self.K, auth=_managedAuth(ok))[0] == 1

    def test_unpinned_needs_agentcore_actions(self):
        unpinned = _doc(_allow('iam:PassRole', f'arn:aws:iam::{ACCOUNT}:role/*'), _allow('bedrock-agentcore:CreateAgentRuntime'))
        assert _runAccount(self.M, self.K, auth=_managedAuth(unpinned))[0] == -1
        other = _doc(_allow('iam:PassRole', Condition={'StringEquals': {'iam:PassedToService': 'lambda.amazonaws.com'}}))
        assert _runAccount(self.M, self.K, auth=_managedAuth(other))[0] == 1


class TestCloudShellFullAccessAttached:
    K, M = 'cloudShellFullAccessAttached', 'CloudShellFullAccessAttached'

    def test_flag_and_clean(self):
        auth = {'roles': [], 'groups': [], 'policies': [],
                'users': [{'UserName': 'dev', 'AttachedManagedPolicies': [_awsManaged('AWSCloudShellFullAccess')]}]}
        r = _runAccount(self.M, self.K, auth=auth)
        assert r[0] == -1 and 'user dev' in r[1]
        auth['users'][0]['AttachedManagedPolicies'] = [_awsManaged('ReadOnlyAccess')]
        assert _runAccount(self.M, self.K, auth=auth)[0] == 1


class TestNoSecurityAuditRole:
    K, M = 'noSecurityAuditRole', 'NoSecurityAuditRole'

    def test_flag_and_clean(self):
        auth = {'users': [], 'groups': [], 'policies': [],
                'roles': [{'RoleName': 'audit', 'Path': '/', 'AttachedManagedPolicies': [_awsManaged('SecurityAudit')]}]}
        assert _runAccount(self.M, self.K, auth=auth)[0] == 1
        auth['roles'][0]['Path'] = '/aws-service-role/x/'
        assert _runAccount(self.M, self.K, auth=auth)[0] == -1


class TestOrgAiServicesOptOutMissing:
    K, M = 'orgAiServicesOptOutMissing', 'OrgAiServicesOptOutMissing'
    T = 'AISERVICES_OPT_OUT_POLICY'

    def _run(self, content, targets=True, enabled=True):
        acc, stubs = _account(orgMaster=ACCOUNT)
        org = stubs['orgClient']
        org.add_response('list_roots', {'Roots': [{'Id': ROOT_ID, 'Name': 'Root', 'Arn': f'arn:aws:organizations::{ACCOUNT}:root/{ORG_ID}/{ROOT_ID}',
                                                   'PolicyTypes': [{'Type': self.T, 'Status': 'ENABLED'}] if enabled else []}]}, {})
        if enabled:
            org.add_response('list_policies', {'Policies': [{'Id': 'p-ai1', 'Name': 'ai', 'Type': self.T, 'AwsManaged': False,
                                                             'Arn': f'arn:aws:organizations::{ACCOUNT}:policy/{ORG_ID}/x/p-ai1'}]},
                             {'Filter': self.T})
            org.add_response('list_targets_for_policy', {'Targets': [{'TargetId': ROOT_ID, 'Name': 'Root', 'Type': 'ROOT',
                                                                      'Arn': 'arn:aws:organizations::x:root'}] if targets else []},
                             {'PolicyId': 'p-ai1'})
            org.add_response('describe_policy', {'Policy': {'PolicySummary': {'Id': 'p-ai1', 'Name': 'ai'},
                                                            'Content': json.dumps(content)}}, {'PolicyId': 'p-ai1'})
        acc._checkOrgAiServicesOptOutMissing()
        for s in stubs.values():
            s.assert_no_pending_responses()
        return acc.results[self.K]

    def _content(self, child=('@@none',)):
        pol = {'@@assign': 'optOut'}
        if child is not None:
            pol['@@operators_allowed_for_child_policies'] = list(child)
        return {'services': {'default': {'opt_out_policy': pol}}}

    def test_flag_and_clean(self):
        assert self._run(self._content(child=None))[0] == -1
        assert self._run(self._content())[0] == 1

    def test_unattached_and_disabled_flag(self):
        assert self._run(self._content(), targets=False)[0] == -1
        assert self._run(None, enabled=False)[0] == -1

    def test_standalone_not_applicable(self):
        assert _runAccount(self.M, self.K)[0] == 0


class TestRolesAnywhereProfileUnscoped:
    K, M = 'rolesAnywhereProfileUnscoped', 'RolesAnywhereProfileUnscoped'
    ROLE = f'arn:aws:iam::{ACCOUNT}:role/ra-role'

    def _run(self, profile, roleDoc=ADMIN):
        ra, st = _client('rolesanywhere')
        base = {'profileId': '11111111-2222-3333-4444-555555555555', 'name': 'prof', 'enabled': True, 'roleArns': [self.ROLE]}
        base.update(profile)
        st.add_response('list_profiles', {'profiles': [base]}, {})
        auth = {'users': [], 'groups': [], 'policies': [],
                'roles': [{'RoleName': 'ra-role', 'Arn': self.ROLE, 'Path': '/', 'AttachedManagedPolicies': [],
                           'RolePolicyList': [{'PolicyName': 'p', 'PolicyDocument': roleDoc}]}]}
        r = _runAccount(self.M, self.K, auth=auth, regional={'rolesanywhere': ra})
        st.assert_no_pending_responses()
        return r

    def test_flag_and_clean(self):
        assert self._run({})[0] == -1
        assert self._run({'sessionPolicy': json.dumps(_doc(_allow('s3:GetObject')))})[0] == 1

    def test_non_admin_role_and_disabled_profile(self):
        assert self._run({}, roleDoc=_doc(_allow('s3:GetObject')))[0] == 1
        assert self._run({'enabled': False})[0] == 1
        assert self._run({'managedPolicyArns': ['arn:aws:iam::aws:policy/AdministratorAccess']})[0] == -1


# --------------------------------------------------------------------------- #
# Helper edge cases
# --------------------------------------------------------------------------- #
def test_pattern_matches_is_iam_style():
    assert Gap.patternMatches('sts:Assume*', 'sts:AssumeRole')
    assert Gap.patternMatches('STS:assumerol?', 'sts:AssumeRole')
    assert not Gap.patternMatches('sts:[A]ssumeRole', 'sts:AssumeRole')


def test_is_service_role():
    assert Gap.isServiceRole(_svcTrust())
    assert not Gap.isServiceRole(HUMAN_TRUST)
    assert not Gap.isServiceRole(None)


def test_parse_doc_url_encoded():
    import urllib.parse
    assert Gap.parseDoc(urllib.parse.quote(json.dumps(ADMIN))) == ADMIN
    assert Gap.parseDoc('not json') is None


# --------------------------------------------------------------------------- #
# Tester edge cases (lane L3 review)
# --------------------------------------------------------------------------- #
class TestConfusedDeputyScope:
    """Only principals whose AWS docs show aws:SourceAccount / aws:SourceArn in a
    role trust policy are judged (Gap.SOURCE_KEY_TRUST_SERVICES)."""
    K = 'roleConfusedDeputy'

    @pytest.mark.parametrize('service', ['lambda.amazonaws.com', 'ec2.amazonaws.com', 'ecs-tasks.amazonaws.com',
                                         'edgelambda.amazonaws.com', 'glue.amazonaws.com'])
    def test_undocumented_principal_not_reported(self, service):
        assert _runRole('RoleConfusedDeputy', self.K, trust=_svcTrust(service)) is None
        weak = _svcTrust(service, {'StringLike': {'aws:SourceAccount': '1111*'}})
        assert _runRole('RoleServiceTrustSourceNotScoped', 'roleServiceTrustSourceNotScoped', trust=weak) is None

    def test_mixed_list_reports_only_documented(self):
        r = _runRole('RoleConfusedDeputy', self.K,
                     trust=_svcTrust(['lambda.amazonaws.com', 'states.amazonaws.com']))
        assert r[0] == -1 and 'states.amazonaws.com' in r[1] and 'lambda' not in r[1]

    def test_star_principal_still_reported(self):
        assert _runRole('RoleConfusedDeputy', self.K, trust=_svcTrust('*'))[0] == -1

    def test_every_listed_service_has_doc(self):
        for svc, url in Gap.SOURCE_KEY_TRUST_SERVICES.items():
            assert svc == svc.lower() and svc.endswith('.amazonaws.com')
            assert url.startswith('https://docs.aws.amazon.com/')

    @pytest.mark.parametrize('condition', [
        {'StringEquals': {'aws:SourceAccount': [ACCOUNT]}},
        {'StringEquals': {'AWS:SourceAccount': ACCOUNT}},
        {'ArnLike': {'aws:SourceArn': f'arn:aws:states:us-east-1:{ACCOUNT}:stateMachine:*'}},
        {'ArnEquals': {'aws:SourceArn': [f'arn:aws:states:us-east-1:{ACCOUNT}:stateMachine:a']}},
        {'StringEquals': {'aws:SourceOrgID': ORG_ID}},
        {'ForAnyValue:StringEquals': {'aws:SourceAccount': [ACCOUNT, '444455556666']}},
    ])
    def test_condition_shapes_pass(self, condition):
        assert _runRole('RoleConfusedDeputy', self.K, trust=_svcTrust(condition=condition))[0] == 1

    @pytest.mark.parametrize('condition', [
        {'StringNotEquals': {'aws:SourceAccount': '999988887777'}},
        {'Bool': {'aws:SecureTransport': 'true'}},
        {'StringEquals': {'sts:ExternalId': 'x'}},
    ])
    def test_non_restricting_condition_fails(self, condition):
        assert _runRole('RoleConfusedDeputy', self.K, trust=_svcTrust(condition=condition))[0] == -1

    def test_action_list_and_other_actions(self):
        both = _doc({'Effect': 'Allow', 'Principal': {'Service': 'bedrock.amazonaws.com'},
                     'Action': ['sts:AssumeRole', 'sts:TagSession']})
        assert _runRole('RoleConfusedDeputy', self.K, trust=both)[0] == -1

    def test_sso_and_federated_roles_not_service_roles(self):
        sso = _doc({'Effect': 'Allow', 'Principal': {'Federated': f'arn:aws:iam::{ACCOUNT}:saml-provider/AWSSSO_x_DO_NOT_DELETE'},
                    'Action': ['sts:AssumeRoleWithSAML', 'sts:TagSession'],
                    'Condition': {'StringEquals': {'SAML:aud': 'https://signin.aws.amazon.com/saml'}}})
        assert _runRole('RoleConfusedDeputy', self.K, trust=sso) is None
        mixed = _doc({'Effect': 'Allow', 'Principal': {'Service': 'states.amazonaws.com', 'AWS': f'arn:aws:iam::{ACCOUNT}:root'},
                      'Action': 'sts:AssumeRole'})
        assert _runRole('RoleConfusedDeputy', self.K, trust=mixed) is None


class TestGuardrailAdminSkip:
    K, M = 'bedrockInvokeNoGuardrailCondition', 'BedrockInvokeNoGuardrailCondition'

    def test_full_admin_left_to_admin_rules(self):
        assert _runAccount(self.M, self.K, auth=_managedAuth(ADMIN)) is None
        assert _runAccount(self.M, self.K, auth=_inlineAuth(_doc(_allow(['*'], ['*'])))) is None

    def test_conditional_star_and_bedrock_star_still_reported(self):
        cond = _doc(_allow('*', Condition={'StringEquals': {'aws:RequestedRegion': 'us-east-1'}}))
        assert _runAccount(self.M, self.K, auth=_managedAuth(cond))[0] == -1
        assert _runAccount(self.M, self.K, auth=_managedAuth(_doc(_allow(['bedrock:*']))))[0] == -1

    def test_notaction_grants_invoke(self):
        na = _doc({'Effect': 'Allow', 'NotAction': 'iam:*', 'Resource': '*'})
        assert _runAccount(self.M, self.K, auth=_managedAuth(na))[0] == -1
        na2 = _doc({'Effect': 'Allow', 'NotAction': ['bedrock:Invoke*'], 'Resource': '*'})
        assert _runAccount(self.M, self.K, auth=_managedAuth(na2)) is None


def test_policy_parsing_string_or_list():
    assert Gap.allowsPermissiveRoleAssumption(_doc(_allow(['s3:GetObject', 'sts:AssumeRole'], ['arn:aws:s3:::b', '*'])))
    assert Gap.allowsPermissiveRoleAssumption({'Statement': _allow('sts:AssumeRole', 'arn:aws:iam::*:role/x')})
    assert not Gap.allowsPermissiveRoleAssumption(_doc(_allow('sts:AssumeRole', [f'arn:aws:iam::{ACCOUNT}:role/x'])))
    assert Gap.allowsMarketplaceSubscribeOnAll(_doc({'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': '*'}))
    assert not Gap.allowsMarketplaceSubscribeOnAll(_doc({'Effect': 'Allow', 'NotAction': ['aws-marketplace:*'], 'Resource': ['*']}))
    assert Gap.grantedPaymentActions([_doc(_allow('bedrock-agentcore:*'))]) == list(Gap.PAYMENT_ACTIONS)
    assert Gap.grantedPaymentActions([_doc(_allow('bedrock-agentcore:*'),
                                           {'Effect': 'Deny', 'Action': 'bedrock-agentcore:ProcessPayment', 'Resource': '*'})]) \
        == ['bedrock-agentcore:CreatePaymentSession']


class TestNoSupportRole:
    K, M = 'noSupportRole', 'NoSupportRole'

    def test_flag_and_clean(self):
        auth = {'users': [], 'groups': [], 'policies': [],
                'roles': [{'RoleName': 'support', 'Path': '/', 'AttachedManagedPolicies': [_awsManaged('AWSSupportAccess')]}]}
        r = _runAccount(self.M, self.K, auth=auth)
        assert r[0] == 1 and 'support' in r[1]
        auth['roles'][0]['Path'] = '/aws-service-role/x/'
        assert _runAccount(self.M, self.K, auth=auth)[0] == -1
        ## Attached to a user only: CIS asks for a role.
        auth = {'roles': [], 'groups': [], 'policies': [],
                'users': [{'UserName': 'u', 'AttachedManagedPolicies': [_awsManaged('AWSSupportAccess')]}]}
        assert _runAccount(self.M, self.K, auth=auth)[0] == -1
