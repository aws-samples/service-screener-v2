"""Stubber tests for iamCompromisedKeyQuarantined (IamUser / IamRole / IamGroup)
and healthOpenAbuseEvents (IamAccount).

No network calls: every client is a real boto3 client with fake keys wrapped
in an activated Stubber, so an unexpected call fails the test.
"""
import datetime
import os
import sys

import boto3
import pytest
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.iam.drivers.IamCommon import IamCommon  # noqa: E402
from services.iam.drivers.IamUser import IamUser  # noqa: E402
from services.iam.drivers.IamRole import IamRole  # noqa: E402
from services.iam.drivers.IamGroup import IamGroup  # noqa: E402
from services.iam.drivers.IamAccount import IamAccount  # noqa: E402

ACCOUNT = '111122223333'
NAMES = IamCommon.QUARANTINE_POLICY_NAMES
K = 'iamCompromisedKeyQuarantined'
H = 'healthOpenAbuseEvents'


def _client(service, region='us-east-1'):
    c = boto3.session.Session().client(service, region_name=region, aws_access_key_id='testing',
                                       aws_secret_access_key='testing', endpoint_url='https://127.0.0.1:1')
    stub = Stubber(c)
    stub.activate()
    return c, stub


@pytest.fixture
def cfg():
    saved = {k: Config.get(k, None) for k in ('stsInfo', '__sharedMemo')}
    Config.set('stsInfo', {'Account': ACCOUNT, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/x'})
    Config.set('__sharedMemo', None)
    yield
    for k, v in saved.items():
        Config.set(k, v)


# --------------------------------------------------------------------------- #
# iamCompromisedKeyQuarantined
# --------------------------------------------------------------------------- #
def _stubEntities(stub, partition='aws', attached=None, missing=(), error=None):
    """One list_entities_for_policy per quarantine policy, in order.
    attached: {policyName: {'User': [...], 'Role': [...], 'Group': [...]}}"""
    attached = attached or {}
    for name in NAMES:
        params = {'PolicyArn': f'arn:{partition}:iam::aws:policy/{name}'}
        if error:
            stub.add_client_error('list_entities_for_policy', error, expected_params=params)
            return
        if name in missing:
            stub.add_client_error('list_entities_for_policy', 'NoSuchEntity', expected_params=params)
            continue
        ents = attached.get(name, {})
        stub.add_response('list_entities_for_policy', {
            'PolicyUsers': [{'UserName': n, 'UserId': ('AIDA' + n.upper()).ljust(16, 'X')} for n in ents.get('User', [])],
            'PolicyRoles': [{'RoleName': n, 'RoleId': ('AROA' + n.upper()).ljust(16, 'X')} for n in ents.get('Role', [])],
            'PolicyGroups': [{'GroupName': n, 'GroupId': ('AGPA' + n.upper()).ljust(16, 'X')} for n in ents.get('Group', [])],
            'IsTruncated': False}, params)


def _user(iam, name='alice'):
    return IamUser({'user': name}, iam)


def _role(iam, name='app'):
    return IamRole({'RoleName': name, 'Path': '/', 'RoleLastUsed': {},
                    'CreateDate': datetime.datetime.now(datetime.timezone.utc)}, iam)


def _group(iam, name='devs'):
    return IamGroup({'GroupName': name}, iam)


class TestQuarantine:
    def test_user_flag_then_fix(self, cfg):
        iam, stub = _client('iam')
        _stubEntities(stub, attached={'AWSCompromisedKeyQuarantineV3': {'User': ['alice']}})
        u = _user(iam)
        u._checkCompromisedKeyQuarantined()
        stub.assert_no_pending_responses()
        assert u.results[K][0] == -1
        assert 'AWSCompromisedKeyQuarantineV3' in u.results[K][1] and 'leaked' in u.results[K][1]

        Config.set('__sharedMemo', None)
        iam, stub = _client('iam')
        _stubEntities(stub)
        u = _user(iam)
        u._checkCompromisedKeyQuarantined()
        assert u.results[K][0] == 1

    @pytest.mark.parametrize('policy', NAMES)
    def test_each_policy_version(self, cfg, policy):
        iam, stub = _client('iam')
        _stubEntities(stub, attached={policy: {'User': ['alice']}})
        u = _user(iam)
        u._checkCompromisedKeyQuarantined()
        assert u.results[K][0] == -1 and policy in u.results[K][1]

    def test_role_and_group_one_finding_each(self, cfg):
        iam, stub = _client('iam')
        _stubEntities(stub, attached={'AWSCompromisedKeyQuarantine': {'Role': ['app']},
                                      'AWSCompromisedKeyQuarantineV2': {'Group': ['devs'], 'User': ['bob']}})
        r, g, other, bob = _role(iam), _group(iam), _user(iam, 'alice'), _user(iam, 'bob')
        for d in (r, g, other, bob):
            d._checkCompromisedKeyQuarantined()
        # one list_entities_for_policy per policy for the whole scan
        stub.assert_no_pending_responses()
        assert r.results[K][0] == -1 and 'role' in r.results[K][1]
        assert g.results[K][0] == -1 and 'group' in g.results[K][1]
        assert bob.results[K][0] == -1
        assert other.results[K][0] == 1
        # a role named like a flagged user is not flagged
        sameName = _role(iam, 'bob')
        sameName._checkCompromisedKeyQuarantined()
        assert sameName.results[K][0] == 1

    def test_no_such_entity_policy_skipped(self, cfg):
        iam, stub = _client('iam')
        _stubEntities(stub, missing=('AWSCompromisedKeyQuarantineV4',),
                      attached={'AWSCompromisedKeyQuarantineV3': {'User': ['alice']}})
        u = _user(iam)
        u._checkCompromisedKeyQuarantined()
        stub.assert_no_pending_responses()
        assert u.results[K][0] == -1

    def test_access_denied_not_evaluable(self, cfg):
        iam, stub = _client('iam')
        _stubEntities(stub, error='AccessDenied')
        u = _user(iam)
        u._checkCompromisedKeyQuarantined()
        assert u.results[K] == [0, 'Unable to evaluate (AccessDenied)']

    def test_root_row_skipped(self, cfg):
        iam, stub = _client('iam')
        u = _user(iam, '<root_account>')
        u._checkCompromisedKeyQuarantined()
        assert K not in u.results

    @pytest.mark.parametrize('partition,region', [('aws-cn', 'cn-north-1'), ('aws-us-gov', 'us-gov-west-1')])
    def test_partition_from_caller_arn(self, cfg, partition, region):
        Config.set('stsInfo', {'Account': ACCOUNT, 'Arn': f'arn:{partition}:iam::{ACCOUNT}:user/x'})
        iam, stub = _client('iam', region)
        _stubEntities(stub, partition=partition, attached={'AWSCompromisedKeyQuarantineV2': {'User': ['alice']}})
        u = _user(iam)
        u._checkCompromisedKeyQuarantined()
        stub.assert_no_pending_responses()
        assert u.results[K][0] == -1

    def test_partition_from_client_when_no_caller_arn(self, cfg):
        Config.set('stsInfo', {'Account': ACCOUNT})
        iam, stub = _client('iam', 'cn-north-1')
        _stubEntities(stub, partition='aws-cn')
        u = _user(iam)
        u._checkCompromisedKeyQuarantined()
        stub.assert_no_pending_responses()
        assert u.results[K][0] == 1


# --------------------------------------------------------------------------- #
# healthOpenAbuseEvents
# --------------------------------------------------------------------------- #
FILTER = {'filter': {'eventTypeCategories': ['issue', 'accountNotification'], 'eventStatusCodes': ['open']}}


def _event(code, region='us-east-1', n=1):
    return {'arn': f'arn:aws:health:{region}::event/X/{code}/{code}_{n}', 'eventTypeCode': code,
            'eventTypeCategory': 'issue', 'region': region, 'statusCode': 'open'}


def _account(health):
    clients = {}
    for k, svc in (('iamClient', 'iam'), ('orgClient', 'organizations'), ('accClient', 'account'),
                   ('sppClient', 'support'), ('budgetClient', 'budgets'), ('curClient', 'cur'),
                   ('ctClient', 'cloudtrail'), ('backupClient', 'backup')):
        clients[k], stub = _client(svc)
        if svc == 'organizations':
            stub.add_client_error('describe_organization', 'AWSOrganizationsNotInUseException')
    clients['healthClient'] = health
    return IamAccount(None, clients, [], [], None, {'roles': [], 'users': [], 'groups': [], 'policies': []}, {})


class TestHealthAbuse:
    def _run(self, events=None, error=None, orgStatus=None, orgEvents=None, orgError=None, affected=None):
        """affected: {event ARN: [account IDs] or an error code}, one
        describe_affected_accounts_for_organization per abuse org event."""
        h, stub = _client('health')
        if error:
            stub.add_client_error('describe_events', error, expected_params=FILTER)
        else:
            stub.add_response('describe_events', {'events': events or []}, FILTER)
            if orgStatus is None:
                stub.add_client_error('describe_health_service_status_for_organization', 'AccessDeniedException')
            else:
                stub.add_response('describe_health_service_status_for_organization',
                                  {'healthServiceAccessStatusForOrganization': orgStatus})
                if orgStatus == 'ENABLED':
                    if orgError:
                        stub.add_client_error('describe_events_for_organization', orgError, expected_params=FILTER)
                    else:
                        stub.add_response('describe_events_for_organization', {'events': orgEvents or []}, FILTER)
                        for ev in orgEvents or []:
                            if not ev['eventTypeCode'].startswith(('AWS_ABUSE_', 'AWS_RISK_')):
                                continue
                            got = (affected or {}).get(ev['arn'], [ACCOUNT])
                            if isinstance(got, str):
                                stub.add_client_error('describe_affected_accounts_for_organization', got,
                                                      expected_params={'eventArn': ev['arn']})
                            else:
                                stub.add_response('describe_affected_accounts_for_organization',
                                                  {'affectedAccounts': got}, {'eventArn': ev['arn']})
        acc = _account(h)
        acc._checkHealthOpenAbuseEvents()
        stub.assert_no_pending_responses()
        return acc.results[H]

    def test_flag_then_fix(self, cfg):
        bad = self._run([_event('AWS_ABUSE_PII_CONTENT_REMOVAL_REPORT'), _event('AWS_RISK_CREDENTIALS_EXPOSED', 'global'),
                         _event('AWS_EC2_OPERATIONAL_ISSUE')])
        assert bad[0] == -1
        assert 'AWS_ABUSE_PII_CONTENT_REMOVAL_REPORT (us-east-1) x1' in bad[1]
        assert 'AWS_RISK_CREDENTIALS_EXPOSED' in bad[1] and 'AWS_EC2_OPERATIONAL_ISSUE' not in bad[1]
        good = self._run([_event('AWS_EC2_OPERATIONAL_ISSUE')])
        assert good[0] == 1

    def test_subscription_required_not_evaluable_once(self, cfg):
        r = self._run(error='SubscriptionRequiredException')
        assert r[0] == 0 and r[1].startswith('Not evaluable') and 'Business' in r[1]

    def test_other_error_unable_to_evaluate(self, cfg):
        assert self._run(error='AccessDeniedException') == [0, 'Unable to evaluate (AccessDeniedException)']

    def test_org_view_on_adds_member_events_deduped(self, cfg):
        own = _event('AWS_RISK_CREDENTIALS_COMPROMISED')
        r = self._run([own], orgStatus='ENABLED',
                      orgEvents=[own, _event('AWS_ABUSE_DOS_REPORT', 'eu-west-1')])
        assert r[0] == -1
        assert 'AWS_RISK_CREDENTIALS_COMPROMISED (us-east-1) x1' in r[1]  # same ARN counted once
        assert 'AWS_ABUSE_DOS_REPORT (eu-west-1) x1' in r[1]

    def test_account_view_names_own_account(self, cfg):
        r = self._run([_event('AWS_RISK_CREDENTIALS_EXPOSED')])
        assert 'AWS_RISK_CREDENTIALS_EXPOSED (us-east-1) x1, account(s): ' + ACCOUNT in r[1]

    def test_org_view_names_member_accounts(self, cfg):
        own = _event('AWS_ABUSE_DOS_REPORT')
        member = _event('AWS_RISK_CREDENTIALS_EXPOSED', 'global', 2)
        ignored = _event('AWS_EC2_OPERATIONAL_ISSUE')  # not abuse: no affected-accounts call
        r = self._run([own], orgStatus='ENABLED', orgEvents=[own, member, ignored],
                      affected={own['arn']: [ACCOUNT, '444455556666'], member['arn']: ['777788889999']})
        assert r[0] == -1
        assert 'AWS_ABUSE_DOS_REPORT (us-east-1) x1, account(s): 111122223333, 444455556666' in r[1]
        assert 'AWS_RISK_CREDENTIALS_EXPOSED (global) x1, account(s): 777788889999' in r[1]
        assert 'AWS_EC2_OPERATIONAL_ISSUE' not in r[1]

    def test_org_view_many_accounts_truncated(self, cfg):
        ev = _event('AWS_ABUSE_DOS_REPORT')
        ids = ['{:012d}'.format(i) for i in range(1, 14)]
        r = self._run([], orgStatus='ENABLED', orgEvents=[ev], affected={ev['arn']: ids})
        assert ', '.join(ids[:10]) + ' and 3 more' in r[1]

    def test_org_affected_accounts_error_still_flags(self, cfg):
        ev = _event('AWS_ABUSE_DOS_REPORT', 'eu-west-1')
        r = self._run([], orgStatus='ENABLED', orgEvents=[ev], affected={ev['arn']: 'AccessDeniedException'})
        assert r[0] == -1 and 'AWS_ABUSE_DOS_REPORT (eu-west-1) x1, account(s): unknown' in r[1]

    def test_org_view_on_clean(self, cfg):
        r = self._run([], orgStatus='ENABLED', orgEvents=[])
        assert r[0] == 1 and 'organization view' in r[1]

    def test_org_view_off_account_only(self, cfg):
        assert self._run([], orgStatus='DISABLED')[0] == 1

    def test_org_events_error_not_a_pass(self, cfg):
        r = self._run([], orgStatus='ENABLED', orgError='AccessDeniedException')
        assert r[0] == 0 and 'AccessDeniedException' in r[1]
        r = self._run([_event('AWS_RISK_IAM_QUARANTINE')], orgStatus='ENABLED', orgError='AccessDeniedException')
        assert r[0] == -1 and 'AccessDeniedException' in r[1]
