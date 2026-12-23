"""Prowler gap (L7): cloudtrail_threat_detection_privilege_escalation,
_enumeration, _llm_jacking (bounded LookupEvents sample) and
cloudtrail_agentcore_data_events_enabled."""
import datetime
import json
import os
import sys
from unittest.mock import MagicMock, patch

import boto3
import botocore
import pytest
from botocore.stub import Stubber, ANY

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.cloudtrail.drivers import CloudtrailThreatHelper as threat  # noqa: E402
from services.cloudtrail.drivers.CloudtrailAccount import CloudtrailAccount  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCT = '111122223333'
NOW = datetime.datetime(2026, 12, 16, tzinfo=datetime.timezone.utc)
ATTACKER = f'arn:aws:iam::{ACCT}:user/mallory'
SCANNER = f'arn:aws:sts::{ACCT}:assumed-role/ScannerRole/ssv2'


@pytest.fixture(autouse=True)
def _cfg():
    Config.init()
    Config.set('stsInfo', {'Account': ACCT, 'Arn': SCANNER})
    yield
    Config.init()


def ev(i, name, arn=ATTACKER, typ='IAMUser'):
    ident = {'type': typ}
    if arn:
        ident['arn'] = arn
    # Only userIdentity is read; other event fields are left out on purpose.
    return {'EventId': f'e{i}', 'EventName': name, 'CloudTrailEvent': json.dumps({'userIdentity': ident})}


class FakeLookup:
    """lookup_events by scan: {'all': [pages], 'write': [...], 'bedrock': [...]}"""
    def __init__(self, scans, error=None):
        self.scans, self.error, self.calls = scans, error, []

    def lookup_events(self, **kw):
        attrs = kw.get('LookupAttributes') or [{}]
        scan = {None: 'all', 'ReadOnly': 'write', 'EventSource': 'bedrock'}[attrs[0].get('AttributeKey')]
        self.calls.append((scan, kw.get('NextToken')))
        if self.error and len(self.calls) >= self.error[0]:
            raise botocore.exceptions.ClientError({'Error': {'Code': self.error[1], 'Message': 'x'}}, 'LookupEvents')
        pages = self.scans.get(scan) or [[]]
        idx = int(kw.get('NextToken') or 0)
        resp = {'Events': pages[idx]}
        if idx + 1 < len(pages):
            resp['NextToken'] = str(idx + 1)
        return resp


def sample(client):
    slept = []
    return threat.sampleEvents(client, NOW, sleep=slept.append, clock=lambda: 0.0), slept


def evaluate(scans, name):
    s, _ = sample(FakeLookup(scans))
    return threat.evaluateThreat(s, name, SCANNER)


PRIVESC = threat.PRIVILEGE_ESCALATION_ACTIONS
ENUM = sorted(set(threat.ENUMERATION_ACTIONS))
LLM = threat.LLM_JACKING_ACTIONS


def test_privilege_escalation_flagged_from_write_scan():
    events = [ev(i, n) for i, n in enumerate(PRIVESC[:11])]   # 11 > 0.2 x 51 = 10.2
    r = evaluate({'write': [events]}, 'privesc')
    assert r[0] == -1 and 'mallory' in r[1]


def test_privilege_escalation_below_threshold_passes():
    events = [ev(i, n) for i, n in enumerate(PRIVESC[:10])]   # 10 <= 10.2
    assert evaluate({'write': [events]}, 'privesc')[0] == 1


def test_threat_trigger_counts_are_pinned():
    # Absolute triggers as on main / Prowler (share x Prowler's own list size).
    # Adding names to a list must not raise them: a higher trigger means a
    # less sensitive detector. Change these only on purpose.
    assert len(threat.PROWLER_PRIVILEGE_ESCALATION_ACTIONS) == 51
    assert threat.triggerCount('privesc') == 11
    assert threat.triggerCount('enumeration') == 28
    assert threat.triggerCount('llm') == 6
    grown = list(threat.THREATS['privesc'])
    grown[0] = grown[0] + ['Extra%d' % i for i in range(20)]
    with patch.dict(threat.THREATS, {'privesc': tuple(grown)}):
        assert threat.triggerCount('privesc') == 11


def test_lambda_versioned_event_names_match():
    # Lambda logs CreateFunction20150331, UpdateFunctionCode20150331v2, ...
    assert threat.actionName('CreateFunction20150331') == 'CreateFunction'
    assert threat.actionName('UpdateFunctionCode20150331v2') == 'UpdateFunctionCode'
    assert threat.actionName('AddPermission20150331v2') == 'AddPermission'
    assert threat.actionName('CreateFunctionUrlConfig') == 'CreateFunctionUrlConfig'
    names = ['AddPermission20150331v2', 'CreateFunction20150331', 'CreateEventSourceMapping20150331',
             'UpdateFunctionCode20150331v2', 'UpdateEventSourceMapping20150331',
             'PassRole', 'RunInstances', 'CreateRole', 'AttachRolePolicy', 'AttachUserPolicy',
             'CreateAccessKey']
    r = evaluate({'write': [[ev(i, n) for i, n in enumerate(names)]]}, 'privesc')
    assert r[0] == -1 and '11 of 56' in r[1]


def test_persistence_events_count_toward_privilege_escalation():
    assert len(PRIVESC) == 56
    for name in ('CreateUser', 'CreateFunctionUrlConfig', 'PutRule', 'PutTargets',
                 'ModifyInstanceMetadataOptions'):
        assert name in PRIVESC and name not in threat.ENUMERATION_ACTIONS
    # 6 Prowler actions + the 5 persistence events = 11: flagged once.
    names = PRIVESC[:6] + threat.PERSISTENCE_ACTIONS
    events = [ev(i, n) for i, n in enumerate(names)]
    r = evaluate({'write': [events]}, 'privesc')
    assert r[0] == -1 and r[1].startswith('1 identity(ies) flagged') and '11 of 56' in r[1]
    assert 'flagged at 11 or more' in r[1]
    # The 5 persistence events alone (a normal admin day) are not flagged.
    alone = [ev(i, n) for i, n in enumerate(threat.PERSISTENCE_ACTIONS)]
    assert evaluate({'write': [alone]}, 'privesc')[0] == 1
    # The persistence events alone are not an enumeration finding.
    assert evaluate({'all': [events]}, 'enumeration')[0] == 1


def test_enumeration_flagged_and_clean():
    bad = [ev(i, n) for i, n in enumerate(ENUM[:28])]          # 28/92 = 0.30 > 0.3
    assert evaluate({'all': [bad[:14], bad[14:]]}, 'enumeration')[0] == -1
    assert evaluate({'all': [bad[:27]]}, 'enumeration')[0] == 1


def test_llm_jacking_flagged_and_clean():
    bad = [ev(i, n) for i, n in enumerate(LLM[:6])]            # 6/14 = 0.43 > 0.4
    assert evaluate({'bedrock': [bad]}, 'llm')[0] == -1
    assert evaluate({'bedrock': [bad[:5]]}, 'llm')[0] == 1


def test_scanner_and_aws_service_events_skipped():
    scannerEvents = [ev(i, n, arn=f'arn:aws:sts::{ACCT}:assumed-role/ScannerRole/other') for i, n in enumerate(ENUM)]
    serviceEvents = [ev(100 + i, n, arn=None, typ='AWSService') for i, n in enumerate(ENUM)]
    assert evaluate({'all': [scannerEvents + serviceEvents]}, 'enumeration')[0] == 1


def test_sample_is_capped_paced_and_info_when_capped():
    page = [ev(i, 'DescribeInstances', arn=f'arn:aws:iam::{ACCT}:user/u{i}') for i in range(50)]
    pages = [[dict(e, EventId=f'p{p}-{e["EventId"]}') for e in page] for p in range(10)]
    client = FakeLookup({'all': pages})
    s, slept = sample(client)
    allCalls = [c for c in client.calls if c[0] == 'all']
    assert len(allCalls) == threat.SCANS[0][2] // threat.PAGE_SIZE   # 300 / 50 = 6 pages
    assert s['capped']['all'] is True
    assert len(slept) == len(client.calls) - 1 and all(x == threat.PAGE_INTERVAL_SECONDS for x in slept)
    assert threat.evaluateThreat(s, 'enumeration', SCANNER)[0] == 0


def test_throttle_stops_sampling_at_once():
    client = FakeLookup({'all': [[ev(1, 'ListUsers')], [ev(2, 'ListRoles')]]}, error=(2, 'ThrottlingException'))
    s, _ = sample(client)
    assert s['stopped'] == 'throttled'
    assert len(client.calls) == 2           # no write / bedrock scans after the throttle
    assert threat.evaluateThreat(s, 'privesc', SCANNER)[0] == 0


def test_deadline_stops_sampling():
    ticks = iter([0.0, 0.0, threat.DEADLINE_SECONDS + 1] + [99.0] * 10)
    client = FakeLookup({'all': [[ev(1, 'ListUsers')], [ev(2, 'ListRoles')]]})
    s = threat.sampleEvents(client, NOW, sleep=lambda x: None, clock=lambda: next(ticks))
    assert s['stopped'] == 'deadline' and len(client.calls) == 1


def test_lookup_events_request_shape():
    """The real CloudTrail model accepts the requests the sampler sends."""
    c = boto3.client('cloudtrail', region_name='us-east-1', aws_access_key_id='testing',
                     aws_secret_access_key='testing')  # nosec - dummy, Stubber only
    st = Stubber(c)
    for attr in (None, {'AttributeKey': 'ReadOnly', 'AttributeValue': 'false'},
                 {'AttributeKey': 'EventSource', 'AttributeValue': 'bedrock.amazonaws.com'}):
        params = {'StartTime': ANY, 'EndTime': ANY, 'MaxResults': 50}
        if attr:
            params['LookupAttributes'] = [attr]
        st.add_response('lookup_events', {'Events': []}, params)
    st.activate()
    s, _ = sample(c)
    st.assert_no_pending_responses()
    assert s['stopped'] is None


def test_driver_wires_three_checks_to_one_sample():
    client = FakeLookup({'write': [[ev(i, n) for i, n in enumerate(PRIVESC[:11])]]})
    d = CloudtrailAccount(MagicMock(), 1, lookupClient=client)
    d._checkThreatPrivilegeEscalation()
    d._checkThreatEnumeration()
    d._checkThreatLlmJacking()
    assert d.results['cloudtrailThreatPrivilegeEscalation'][0] == -1
    assert d.results['cloudtrailThreatEnumeration'][0] == 1
    assert d.results['cloudtrailThreatLlmJacking'][0] == 1
    assert len(client.calls) == 3


# ---------------------------------------------------------------- AgentCore

TRAIL = {'Name': 't', 'TrailARN': f'arn:aws:cloudtrail:us-east-1:{ACCT}:trail/t', 'HomeRegion': 'us-east-1'}


def agentcore(runtimes=True, selectors=None, logging=True):
    ac = MagicMock()
    ac.list_agent_runtimes.return_value = {'agentRuntimes': [{'agentRuntimeId': 'r1'}] if runtimes else []}
    ac.list_memories.return_value = {'memories': []}
    ac.list_gateways.return_value = {'items': []}
    ac.list_code_interpreters.return_value = {'codeInterpreterSummaries': []}
    ac.list_browsers.return_value = {'browserSummaries': []}
    ct = MagicMock()
    ct.meta.region_name = 'us-east-1'
    ct.describe_trails.return_value = {'trailList': [TRAIL]}
    ct.get_trail_status.return_value = {'IsLogging': logging}
    ct.get_event_selectors.return_value = selectors or {'EventSelectors': [{'IncludeManagementEvents': True}]}
    d = CloudtrailAccount(ct, 1, agentcoreClient=ac)
    d._checkAgentCoreDataEvents()
    ac.list_code_interpreters.assert_called_once_with(maxResults=1, type='CUSTOM')
    return d.results.get('cloudtrailAgentCoreDataEventsMissing')


def dataSel(*extra, types=('AWS::BedrockAgentCore::Runtime',)):
    return {'AdvancedEventSelectors': [{'FieldSelectors': [
        {'Field': 'eventCategory', 'Equals': ['Data']},
        {'Field': 'resources.type', 'Equals': list(types)}] + list(extra)}]}


def test_agentcore_runtime_without_data_events_flagged():
    assert agentcore()[0] == -1


def test_agentcore_runtime_with_data_events_passes():
    assert agentcore(selectors=dataSel())[0] == 1


def test_agentcore_narrowed_selector_or_stopped_trail():
    narrowed = dataSel({'Field': 'resources.ARN', 'StartsWith': ['arn:aws:bedrock-agentcore:us-east-1:1:runtime/x']})
    assert agentcore(selectors=narrowed)[0] == 0
    Config.init()   # trail status / selectors are cached for the whole scan
    Config.set('stsInfo', {'Account': ACCT, 'Arn': SCANNER})
    assert agentcore(selectors=dataSel(), logging=False)[0] == -1


def test_agentcore_not_used_not_judged():
    assert agentcore(runtimes=False) is None


def test_lookup_client_config_has_no_retries_and_keeps_region():
    from botocore.config import Config as bConfig
    from services.cloudtrail.Cloudtrail import Cloudtrail
    svc = Cloudtrail.__new__(Cloudtrail)
    svc.bConfig = bConfig(region_name='eu-west-1', retries={'mode': 'standard', 'max_attempts': 5})
    c = svc._noRetryConfig()
    assert c.region_name == 'eu-west-1' and c.retries['max_attempts'] == 1
    svc.bConfig = None
    assert svc._noRetryConfig().retries['max_attempts'] == 1
