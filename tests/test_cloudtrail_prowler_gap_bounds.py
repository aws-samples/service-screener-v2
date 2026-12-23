"""Tester checks for the L7 CloudTrail threat sample: time bound per Region and
no reading of event content (requestParameters / responseElements)."""
import datetime
import json
import os
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.cloudtrail.drivers import CloudtrailThreatHelper as threat  # noqa: E402
from services.cloudtrail.drivers.CloudtrailAccount import CloudtrailAccount  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCT = '111122223333'
NOW = datetime.datetime(2026, 12, 16, tzinfo=datetime.timezone.utc)
SCANNER = f'arn:aws:sts::{ACCT}:assumed-role/ScannerRole/ssv2'
CANARY = 'CANARY-s3cr3t-value'


@pytest.fixture(autouse=True)
def _cfg():
    Config.init()
    Config.set('stsInfo', {'Account': ACCT, 'Arn': SCANNER})
    yield
    Config.init()


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


class EndlessLookup:
    """Busy Region: every page is full and has a NextToken. Each call takes
    `latency` seconds on the fake clock."""
    def __init__(self, clock, latency, content=False):
        self.clock, self.latency, self.content, self.starts, self.n = clock, latency, content, [], 0

    def lookup_events(self, **kw):
        self.starts.append(self.clock.t)
        self.clock.t += self.latency
        evs = []
        for _ in range(threat.PAGE_SIZE):
            self.n += 1
            body = {'userIdentity': {'type': 'IAMUser', 'arn': f'arn:aws:iam::{ACCT}:user/u{self.n % 3}'}}
            if self.content:
                body['requestParameters'] = {'secretString': CANARY, 'userName': CANARY}
                body['responseElements'] = {'accessKey': {'secretAccessKey': CANARY}}
                body['additionalEventData'] = {'note': CANARY}
            name = (threat.ENUMERATION_ACTIONS + threat.PRIVILEGE_ESCALATION_ACTIONS)[self.n % 140]
            evs.append({'EventId': f'e{self.n}', 'EventName': name, 'CloudTrailEvent': json.dumps(body),
                        'Username': 'u', 'Resources': [{'ResourceName': CANARY}] if self.content else []})
        return {'Events': evs, 'NextToken': 'more'}


@pytest.mark.parametrize('latency', [0.05, 0.5, 1.5, 3.0])
def test_no_call_starts_after_deadline_and_total_is_bounded(latency):
    clock = Clock()
    client = EndlessLookup(clock, latency)
    s = threat.sampleEvents(client, NOW, sleep=clock.sleep, clock=clock)
    assert client.starts, 'at least one call'
    assert max(client.starts) <= threat.DEADLINE_SECONDS
    # worst case per Region: deadline + one call (bounded by the client socket timeouts)
    assert clock.t <= threat.DEADLINE_SECONDS + latency
    assert len(client.starts) <= 12   # 300/50 + 200/50 + 100/50 pages at most


def test_quiet_region_is_three_calls():
    clock = Clock()
    calls = []

    class Quiet:
        def lookup_events(self, **kw):
            calls.append(clock.t)
            clock.t += 0.3
            return {'Events': []}
    threat.sampleEvents(Quiet(), NOW, sleep=clock.sleep, clock=clock)
    assert len(calls) == 3 and clock.t < 2.1


def test_lookup_client_has_socket_timeouts():
    from botocore.config import Config as bConfig
    from services.cloudtrail.Cloudtrail import Cloudtrail
    svc = Cloudtrail.__new__(Cloudtrail)
    svc.bConfig = bConfig(region_name='eu-west-1', retries={'mode': 'standard', 'max_attempts': 5})
    c = svc._noRetryConfig()
    assert c.connect_timeout == threat.CONNECT_TIMEOUT_SECONDS
    assert c.read_timeout == threat.READ_TIMEOUT_SECONDS
    assert threat.DEADLINE_SECONDS + threat.CONNECT_TIMEOUT_SECONDS + threat.READ_TIMEOUT_SECONDS <= 13


def test_threat_rules_never_keep_or_report_event_content():
    clock = Clock()
    client = EndlessLookup(clock, 0.1, content=True)
    threat_sample = threat.sampleEvents(client, NOW, sleep=clock.sleep, clock=clock)
    assert CANARY not in repr(threat_sample)            # only (eventName, arn, type) kept
    for v in threat_sample['events'].values():
        assert len(v) == 3

    d = CloudtrailAccount(MagicMock(), 1, lookupClient=EndlessLookup(Clock(), 0.0, content=True))
    d._threatSample = lambda: threat_sample
    d._checkThreatPrivilegeEscalation()
    d._checkThreatEnumeration()
    d._checkThreatLlmJacking()
    assert len(d.results) == 3
    assert CANARY not in json.dumps(d.results)


def test_helper_reads_only_user_identity():
    """Source guard: the sampler never names content fields."""
    src = open(threat.__file__).read()
    for field in ('requestParameters', 'responseElements', 'additionalEventData', "'Resources'"):
        assert field not in src
