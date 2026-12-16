"""Scan-wide time budget for the CloudTrail threat sample (integration decision):
all Regions of one account scan share GLOBAL_BUDGET_SECONDS; once it is spent,
later Regions make no LookupEvents call and report INFO 'Skipped: time budget'."""
import datetime
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.cloudtrail.drivers import CloudtrailThreatHelper as threat  # noqa: E402
from services.cloudtrail.drivers.CloudtrailAccount import CloudtrailAccount  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCT = '111122223333'
NOW = datetime.datetime(2026, 12, 16, tzinfo=datetime.timezone.utc)


@pytest.fixture(autouse=True)
def _cfg():
    Config.init()
    Config.set('stsInfo', {'Account': ACCT, 'Arn': f'arn:aws:sts::{ACCT}:assumed-role/Scanner/s'})
    yield
    Config.init()


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


class Busy:
    """Every page is full and has a NextToken; each call takes 1 s."""
    def __init__(self, clock):
        self.clock, self.calls = clock, 0

    def lookup_events(self, **kw):
        self.calls += 1
        self.clock.t += 1.0
        body = {'userIdentity': {'type': 'IAMUser', 'arn': f'arn:aws:iam::{ACCT}:user/u'}}
        return {'Events': [{'EventId': f'e{self.calls}-{i}', 'EventName': 'ListUsers',
                            'CloudTrailEvent': json.dumps(body)} for i in range(threat.PAGE_SIZE)],
                'NextToken': 'more'}


def test_spent_budget_makes_no_call_and_reports_info():
    clock = Clock()
    client = Busy(clock)
    s = threat.sampleEvents(client, NOW, sleep=clock.sleep, clock=clock, budget=0)
    assert client.calls == 0 and s['stopped'] == threat.BUDGET_STOP
    for name in ('privesc', 'enumeration', 'llm'):
        status, msg = threat.evaluateThreat(s, name)
        assert status == 0 and msg.startswith('Skipped: time budget')


def test_small_budget_cuts_region_short():
    clock = Clock()
    client = Busy(clock)
    s = threat.sampleEvents(client, NOW, sleep=clock.sleep, clock=clock, budget=2.5)
    assert s['stopped'] == threat.BUDGET_STOP
    assert s['elapsed'] <= 2.5 + 1.0 + threat.PAGE_INTERVAL_SECONDS
    assert client.calls >= 1


def test_no_budget_keeps_per_region_deadline():
    clock = Clock()
    s = threat.sampleEvents(Busy(clock), NOW, sleep=clock.sleep, clock=clock, budget=None)
    assert s['stopped'] in (None, 'deadline')


def test_budget_is_shared_across_regions(monkeypatch):
    """17 busy Regions in a row: total sampling stays within the global budget
    (plus one call), and the later Regions are skipped as INFO."""
    clock = Clock()
    monkeypatch.setattr(threat.time, 'monotonic', clock)
    monkeypatch.setattr(threat.time, 'sleep', clock.sleep)
    ## sampleEvents binds clock/sleep at import, so pass them through the driver path.
    real = threat.sampleEvents
    monkeypatch.setattr(threat, 'sampleEvents',
                        lambda c, now, budget=None: real(c, now, sleep=clock.sleep, clock=clock, budget=budget))
    Config.set('CloudTrail_threatSpent', 0.0)
    skipped = 0
    for _ in range(17):
        d = CloudtrailAccount(None, 1, lookupClient=Busy(clock))
        d._checkThreatEnumeration()
        status, msg = d.results['cloudtrailThreatEnumeration']
        if msg.startswith('Skipped: time budget'):
            assert status == 0
            skipped += 1
    assert clock.t <= threat.GLOBAL_BUDGET_SECONDS + 1.0 + threat.PAGE_INTERVAL_SECONDS
    assert skipped >= 17 - int(threat.GLOBAL_BUDGET_SECONDS // threat.DEADLINE_SECONDS) - 1
    assert Config.get('CloudTrail_threatSpent') >= threat.GLOBAL_BUDGET_SECONDS


def test_advise_resets_budget_for_a_new_account():
    from services.cloudtrail.Cloudtrail import Cloudtrail
    Config.set('CloudTrail_scanAccount', 'other-account')
    Config.set('CloudTrail_threatSpent', 999.0)
    svc = Cloudtrail.__new__(Cloudtrail)
    svc.getTrails = lambda: []
    svc.ctClient = svc.snsClient = svc.s3Client = svc.bConfig = None
    svc.chartData = {}

    class Stop(Exception):
        pass

    def boom(*a, **k):
        raise Stop()
    svc.ssBoto = type('B', (), {'client': staticmethod(boom)})()
    with pytest.raises(Stop):
        svc.advise()
    assert Config.get('CloudTrail_threatSpent') == 0.0
