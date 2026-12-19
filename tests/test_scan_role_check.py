"""utils/ScanRoleCheck.py: the scan-start check of the scanning identity.

Every IAM call goes through a real boto3 client wrapped by an activated
botocore Stubber with fake credentials, so an unexpected call fails the test
and nothing reaches AWS.
"""
import json
import math
import os
import sys

import boto3
import pytest
from botocore.stub import ANY, Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils import ScanRoleCheck as S  # noqa: E402
from utils.Config import Config  # noqa: E402
from utils.ArguParser import ArguParser  # noqa: E402
from services.iam.drivers.IamAccount import IamAccount  # noqa: E402

ACCT = '111122223333'
AWS = 'arn:aws:iam::aws:policy/'
EXTRA_ARN = 'arn:aws:iam::{}:policy/ServiceScreenerExtraRead'.format(ACCT)
with open(os.path.join(ROOT, 'docs', 'iam', 'ServiceScreenerExtraRead.json')) as f:
    EXTRA_DOC = json.load(f)


class _Sess:
    def __init__(self):
        self.client_ = boto3.session.Session().client(
            'iam', region_name='us-east-1', aws_access_key_id='testing',
            aws_secret_access_key='testing', endpoint_url='https://127.0.0.1:1')
        self.stub = Stubber(self.client_)
        self.stub.activate()

    def client(self, svc, config=None):
        assert svc == 'iam'
        return self.client_


def _attached(*arns):
    return {'AttachedPolicies': [{'PolicyName': a.rsplit('/', 1)[-1], 'PolicyArn': a} for a in arns],
            'IsTruncated': False}


def _names(*names):
    return {'PolicyNames': list(names), 'IsTruncated': False}


def _doc(*statements):
    return {'Version': '2012-10-17', 'Statement': list(statements)}


def _role(sess, name, managed=(), inline=None):
    st = sess.stub
    st.add_response('list_attached_role_policies', _attached(*managed), {'RoleName': name})
    inline = inline or {}
    st.add_response('list_role_policies', _names(*inline), {'RoleName': name})
    for pn, doc in inline.items():
        st.add_response('get_role_policy', {'RoleName': name, 'PolicyName': pn, 'PolicyDocument': json.dumps(doc)},
                        {'RoleName': name, 'PolicyName': pn})


def _customer(sess, arn, doc):
    sess.stub.add_response('get_policy', {'Policy': {'Arn': arn, 'PolicyName': arn.rsplit('/', 1)[-1],
                                                     'DefaultVersionId': 'v1'}}, {'PolicyArn': arn})
    sess.stub.add_response('get_policy_version', {'PolicyVersion': {'Document': json.dumps(doc), 'VersionId': 'v1'}},
                           {'PolicyArn': arn, 'VersionId': 'v1'})


def _simulate(sess, roleName, nActions, deny=()):
    """get_role then one simulate call per batch; actions in deny come back implicitDeny."""
    sess.stub.add_response('get_role', {'Role': {
        'Path': '/x/', 'RoleName': roleName, 'RoleId': 'AROAEXAMPLEEXAMPLE1', 'CreateDate': '2026-01-01T00:00:00Z',
        'Arn': 'arn:aws:iam::{}:role/x/{}'.format(ACCT, roleName)}}, {'RoleName': roleName})
    for _ in range(math.ceil(nActions / S.SIM_BATCH)):
        sess.stub.add_response('simulate_principal_policy', {'EvaluationResults': [
            {'EvalActionName': a, 'EvalDecision': 'implicitDeny'} for a in deny], 'IsTruncated': False},
            {'PolicySourceArn': ANY, 'ActionNames': ANY})
        deny = ()


def _run(sess, arn, **kw):
    r = S.ScanRoleCheck(sess, {'Arn': arn, 'Account': ACCT}, **kw).run()
    sess.stub.assert_no_pending_responses()
    return r


def _todo(managedNames, grants=()):
    chk = S.ScanRoleCheck(None, {'Arn': ''})
    chk.allowedGrants = list(grants)
    needed = chk.neededActions()
    return [a for a in sorted(needed)
            if not any(S.ips.matches(a, chk.managedActions[n]) for n in managedNames)
            and not any('*' in res and S.ips.matches(a, acts) for acts, res in grants)]


# ---------------------------------------------------------------- scenarios

def test_admin_role_is_over_permissive_and_skips_simulation():
    s = _Sess()
    _role(s, 'Admin', [AWS + 'AdministratorAccess'])
    r = _run(s, 'arn:aws:sts::{}:assumed-role/Admin/me'.format(ACCT))
    assert any(x.startswith('AdministratorAccess (AWS managed)') for x in r['over'])
    assert r['missing'] == {} and r['missingChecked'] and r['error'] is None


def test_readonlyaccess_flags_data_reads():
    s = _Sess()
    _role(s, 'Scan', [AWS + 'ReadOnlyAccess'])
    _simulate(s, 'Scan', len(_todo(set())))
    r = _run(s, 'arn:aws:sts::{}:assumed-role/Scan/me'.format(ACCT), budget=60)
    assert r['over'] == ['ReadOnlyAccess (AWS managed): ' + S.FLAGGED_MANAGED['ReadOnlyAccess']]
    assert r['missingChecked'] and r['missing'] == {}


def test_recommended_set_gives_no_warning_and_no_simulation():
    s = _Sess()
    cfn = _doc({'Effect': 'Allow', 'Action': ['cloudformation:CreateStack', 'cloudformation:DeleteStack'],
                'Resource': 'arn:aws:cloudformation:*:*:stack/ssv2-*'})
    _role(s, 'Scan', [AWS + 'SecurityAudit', AWS + 'job-function/ViewOnlyAccess',
                      AWS + 'AWSCloudShellFullAccess', EXTRA_ARN], {'CfnMarker': cfn})
    _customer(s, EXTRA_ARN, EXTRA_DOC)
    r = _run(s, 'arn:aws:sts::{}:assumed-role/Scan/me'.format(ACCT))
    assert r['over'] == [] and r['missing'] == {} and r['missingChecked'] and r['error'] is None
    assert S.consoleBlock(r)[0].endswith(': OK')


def test_optional_data_reads_are_never_required():
    """ssm:GetMaintenanceWindowTask moved to the optional data-read policy:
    a role without it must not be told it is missing."""
    todo = _todo({'SecurityAudit', 'ViewOnlyAccess'})
    for act in S.ips.HELD_BACK:
        assert act not in todo, act
    assert 'ssm:GetMaintenanceWindowTask' in S.ips.HELD_BACK


def test_missing_extra_policy_reports_may_be_missing():
    s = _Sess()
    _role(s, 'Scan', [AWS + 'SecurityAudit', AWS + 'job-function/ViewOnlyAccess'])
    todo = _todo({'SecurityAudit', 'ViewOnlyAccess'})
    assert 'ce:GetCostAndUsage' in todo
    _simulate(s, 'Scan', len(todo), deny=['ce:GetCostAndUsage', 'rbin:ListRules'])
    r = _run(s, 'arn:aws:sts::{}:assumed-role/Scan/me'.format(ACCT))
    assert r['over'] == []
    assert set(r['missing']) == {'ce:GetCostAndUsage', 'rbin:ListRules'}
    assert r['missing']['ce:GetCostAndUsage'] == ['ce']
    block = '\n'.join(S.consoleBlock(r))
    assert 'May be missing 2 permission(s)' in block and 'ce: GetCostAndUsage' in block


def test_sso_role_resolves_name_and_reads_inline():
    s = _Sess()
    name = 'AWSReservedSSO_AdministratorAccess_0123456789abcdef'
    inline = _doc({'Effect': 'Allow', 'Action': 's3:GetObject', 'Resource': '*'})
    _role(s, name, [AWS + 'AdministratorAccess'], {'AwsSSOInlinePolicy': inline})
    r = _run(s, 'arn:aws:sts::{}:assumed-role/{}/alice@example.com'.format(ACCT, name))
    assert r['kind'] == 'role' and r['name'] == name
    assert 'inline AwsSSOInlinePolicy: can read data: s3:GetObject' in r['over']


def test_iam_user_via_group():
    s = _Sess()
    st = s.stub
    st.add_response('list_attached_user_policies', _attached(), {'UserName': 'bob'})
    st.add_response('list_user_policies', _names(), {'UserName': 'bob'})
    st.add_response('list_groups_for_user', {'Groups': [{
        'Path': '/', 'GroupName': 'ops', 'GroupId': 'AGPAEXAMPLEEXAMPLE1', 'CreateDate': '2026-01-01T00:00:00Z',
        'Arn': 'arn:aws:iam::{}:group/ops'.format(ACCT)}], 'IsTruncated': False}, {'UserName': 'bob'})
    st.add_response('list_attached_group_policies', _attached(AWS + 'PowerUserAccess'), {'GroupName': 'ops'})
    st.add_response('list_group_policies', _names('ec2ops'), {'GroupName': 'ops'})
    st.add_response('get_group_policy', {'GroupName': 'ops', 'PolicyName': 'ec2ops', 'PolicyDocument': json.dumps(
        _doc({'Effect': 'Allow', 'Action': ['ec2:*', 'ec2:Describe*'], 'Resource': '*'}))},
        {'GroupName': 'ops', 'PolicyName': 'ec2ops'})
    grants = [(['ec2:*', 'ec2:Describe*'], ['*'])]
    todo = _todo(set(), grants)
    for _ in range(math.ceil(len(todo) / S.SIM_BATCH)):
        st.add_response('simulate_principal_policy', {'EvaluationResults': [], 'IsTruncated': False},
                        {'PolicySourceArn': 'arn:aws:iam::{}:user/bob'.format(ACCT), 'ActionNames': ANY})
    r = _run(s, 'arn:aws:iam::{}:user/bob'.format(ACCT), budget=60)
    assert r['kind'] == 'user'
    assert 'PowerUserAccess (AWS managed): ' + S.FLAGGED_MANAGED['PowerUserAccess'] in r['over']
    assert 'group ops inline ec2ops: allows writes: ec2:*' in r['over']


def test_root_is_over_permissive_without_calls():
    s = _Sess()
    r = _run(s, 'arn:aws:iam::{}:root'.format(ACCT))
    assert r['kind'] == 'root' and r['over'] and r['missingChecked']


def test_access_denied_on_list_is_silent():
    s = _Sess()
    s.stub.add_client_error('list_attached_role_policies', 'AccessDenied', 'no', 403)
    r = _run(s, 'arn:aws:sts::{}:assumed-role/Scan/me'.format(ACCT))
    assert r['over'] == [] and r['missing'] == {}
    assert r['error'] == 'AccessDenied on iam:ListAttachedRolePolicies'
    assert S.consoleBlock(r) == ['[info] Scan role check ({}, {}s): skipped, {}'.format(r['arn'], r['seconds'], r['error'])]


def test_simulator_denied_skips_missing_quietly():
    s = _Sess()
    _role(s, 'Scan', [AWS + 'SecurityAudit'])
    s.stub.add_client_error('get_role', 'AccessDenied', 'no', 403)
    r = _run(s, 'arn:aws:sts::{}:assumed-role/Scan/me'.format(ACCT))
    assert r['error'] is None and r['missing'] == {} and not r['missingChecked']


def test_time_budget_stops_the_check():
    ticks = iter([0, 0, 100, 100, 100])
    s = _Sess()
    s.stub.add_response('list_attached_role_policies', _attached(AWS + 'SecurityAudit'), {'RoleName': 'Scan'})
    r = _run(s, 'arn:aws:sts::{}:assumed-role/Scan/me'.format(ACCT), clock=lambda: next(ticks))
    assert 'time limit' in r['error']


def test_federated_and_odd_arns_are_skipped():
    for arn in ('arn:aws:sts::{}:federated-user/bob'.format(ACCT), 'garbage', ''):
        r = S.ScanRoleCheck(None, {'Arn': arn}).run()
        assert r['over'] == [] and r['error'].startswith('identity type not supported')


def test_runcheck_never_raises():
    class Broken:
        def client(self, *a, **k):
            raise RuntimeError('boom')
    r = S.runCheck(Broken(), {'Arn': 'arn:aws:sts::{}:assumed-role/Scan/me'.format(ACCT)})
    assert r['error'] == 'check failed (RuntimeError)'
    assert S.runCheck(Broken(), None)['error'].startswith('identity type not supported')


# ---------------------------------------------------------------- helpers

@pytest.mark.parametrize('arn,expected', [
    ('arn:aws:iam::1:root', ('root', 'root')),
    ('arn:aws:iam::1:user/path/to/alice', ('user', 'alice')),
    ('arn:aws-cn:sts::1:assumed-role/R/s', ('role', 'R')),
    ('arn:aws:sts::1:assumed-role/AWSReservedSSO_X_1/a@b.c', ('role', 'AWSReservedSSO_X_1')),
    ('arn:aws:sts::1:federated-user/f', ('federated', 'f')),
    ('arn:aws:sts::1:assumed-role/', ('unknown', '')),
])
def test_parse_arn(arn, expected):
    assert S.parseArn(arn) == expected


def test_classify_statements():
    chk = S.ScanRoleCheck(None, {'Arn': ''})
    chk.result['over'] = []
    chk._judgeDoc('p', _doc(
        {'Effect': 'Allow', 'Action': 's3:PutObject', 'Resource': 'arn:aws:s3:::reports/*'},   # scheduler upload
        {'Effect': 'Allow', 'Action': ['ec2:Describe*', 'states:ValidateStateMachineDefinition',
                                       'iam:SetSecurityTokenServicePreferences', 'sts:AssumeRole'], 'Resource': '*'},
        {'Effect': 'Allow', 'Action': ['ssm:GetParameter'], 'Resource': 'arn:aws:ssm:*::parameter/aws/service/*'},
        {'Effect': 'Deny', 'Action': '*', 'Resource': '*'},
    ))
    assert chk.result['over'] == []
    chk._judgeDoc('q', json.dumps(_doc(
        {'Effect': 'Allow', 'Action': ['s3:PutObject', 'iam:*Policy'], 'Resource': '*'},
        {'Effect': 'Allow', 'Action': ['s3:Get*', 'ssm:GetParameter'], 'Resource': '*'},
        {'Effect': 'Allow', 'NotAction': 'iam:*', 'Resource': '*'})).replace('{', '%7B'))
    assert chk.result['over'] == ['q: Allow with NotAction (allows every action not listed)',
                                  'q: allows writes: s3:PutObject, iam:*Policy',
                                  'q: can read data: s3:Get*, ssm:GetParameter']


def test_classify_wildcards_data_reads_and_deny():
    chk = S.ScanRoleCheck(None, {'Arn': ''})
    # '*' and 'svc:*' are writes, even though they also match data reads.
    assert chk._classify('*', ['*']) == 'write'
    assert chk._classify('s3:*', ['*']) == 'write'
    assert chk._classify('kms:GenerateDataKey*', ['*']) == 'data'
    for a in ('s3:GetObject', 'secretsmanager:GetSecretValue', 'ssm:GetParameter', 'dynamodb:Query'):
        assert chk._classify(a, ['*']) == 'data', a
    # Every action of the extra policy, whatever its verb, is fine on its own resources.
    for st in EXTRA_DOC['Statement']:
        for a in S._asList(st['Action']):
            assert chk._classify(a, S._asList(st['Resource'])) == '', a
    chk.result['over'] = []
    chk._judgeDoc('d', _doc({'Effect': 'Deny', 'NotAction': 'ec2:Describe*', 'Resource': '*'},
                            {'Effect': 'Deny', 'Action': ['s3:*', 'iam:*'], 'Resource': '*'}))
    assert chk.result['over'] == []
    chk._judgeDoc('w', _doc({'Effect': 'Allow', 'Action': '*', 'Resource': '*'}))
    assert chk.result['over'] == ['w: allows writes: *']


def test_readonlyaccess_timeout_in_simulation_is_not_missing():
    # ~660 actions to simulate; the budget runs out mid-way: no 'missing', no error.
    s = _Sess()
    _role(s, 'Scan', [AWS + 'ReadOnlyAccess'])
    s.stub.add_response('get_role', {'Role': {
        'Path': '/', 'RoleName': 'Scan', 'RoleId': 'AROAEXAMPLEEXAMPLE1', 'CreateDate': '2026-01-01T00:00:00Z',
        'Arn': 'arn:aws:iam::{}:role/Scan'.format(ACCT)}}, {'RoleName': 'Scan'})
    s.stub.add_response('simulate_principal_policy', {'EvaluationResults': [
        {'EvalActionName': 'ce:GetCostAndUsage', 'EvalDecision': 'implicitDeny'}], 'IsTruncated': False},
        {'PolicySourceArn': ANY, 'ActionNames': ANY})
    calls = {'n': 0}

    def clock():
        calls['n'] += 1
        return 0 if calls['n'] < 6 else 100
    r = _run(s, 'arn:aws:sts::{}:assumed-role/Scan/me'.format(ACCT), clock=clock)
    assert len(_todo(set())) > 600
    assert r['over'] == ['ReadOnlyAccess (AWS managed): ' + S.FLAGGED_MANAGED['ReadOnlyAccess']]
    assert r['missing'] == {} and not r['missingChecked'] and r['error'] is None


def test_iam_account_results_from_config():
    # The two checks on a bare object: a real IamAccount needs every client,
    # and Evaluator.__del__ would write to __fork/.
    class Acct:
        MAX_DETAIL_LINES = IamAccount.MAX_DETAIL_LINES
        _detail = IamAccount._detail
        _scanRole = IamAccount._scanRole
        _checkScannerRoleOverPermissive = IamAccount._checkScannerRoleOverPermissive
        _checkScannerRoleMissingPermissions = IamAccount._checkScannerRoleMissingPermissions
    acct = Acct()
    acct.results = {}
    Config.set('scanRoleCheck', None)
    acct._checkScannerRoleOverPermissive()
    acct._checkScannerRoleMissingPermissions()
    assert acct.results == {}
    Config.set('scanRoleCheck', {'arn': 'arn:aws:sts::1:assumed-role/A/b', 'over': ['AdministratorAccess (AWS managed): x'],
                                 'missing': {'ce:GetCostAndUsage': ['ce']}, 'missingChecked': True, 'error': None})
    acct._checkScannerRoleOverPermissive()
    acct._checkScannerRoleMissingPermissions()
    assert acct.results['scannerRoleOverPermissive'][0] == -1
    assert 'AdministratorAccess' in acct.results['scannerRoleOverPermissive'][1]
    assert acct.results['scannerRoleMissingPermissions'] == [
        -1, 'Scan identity: arn:aws:sts::1:assumed-role/A/b<br>May be missing 1 permission(s):<br>ce: GetCostAndUsage']
    Config.set('scanRoleCheck', {'arn': 'x', 'over': [], 'missing': {}, 'missingChecked': False,
                                 'error': 'AccessDenied on iam:ListAttachedRolePolicies'})
    acct._checkScannerRoleOverPermissive()
    acct._checkScannerRoleMissingPermissions()
    assert acct.results['scannerRoleOverPermissive'] == [0, 'Unable to evaluate (AccessDenied on iam:ListAttachedRolePolicies)']
    assert acct.results['scannerRoleMissingPermissions'][0] == 0
    Config.set('scanRoleCheck', None)


def test_reporter_and_flag():
    with open(os.path.join(ROOT, 'services', 'iam', 'iam.reporter.json')) as f:
        rep = json.load(f)
    assert {'scannerRoleOverPermissive', 'scannerRoleMissingPermissions'} <= set(rep)
    assert 'skip-role-check' in ArguParser.CLI_ARGUMENT_RULES
