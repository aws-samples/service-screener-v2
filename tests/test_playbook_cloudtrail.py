"""Stub tests for trailBucketObjectLockWeak (CloudtrailCommon) and
trailWOMAKeyPolicy (CloudwatchTrails).

Why Stubber and not the emulator: Object Lock retention modes and a bucket of
another account need set-ups the single-account emulator cannot give for every
branch. Real boto3 clients (real API shapes) are wrapped by Stubber; nothing is
sent over the network.
"""
import os
import sys
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.cloudtrail.drivers.CloudtrailCommon import CloudtrailCommon  # noqa: E402
from services.cloudwatch.drivers.CloudwatchTrails import CloudwatchTrails  # noqa: E402

ACCT = '111122223333'
REGION = 'us-east-1'
KEY = 'trailBucketObjectLockWeak'
ALL_MGMT = {'EventSelectors': [{'ReadWriteType': 'All', 'IncludeManagementEvents': True}]}


@pytest.fixture(autouse=True)
def _cfg():
    Config.init()
    Config.set('stsInfo', {'Account': ACCT, 'Arn': f'arn:aws:iam::{ACCT}:user/x'})
    yield
    Config.init()


def _client(svc):
    c = boto3.session.Session().client(svc, region_name=REGION, aws_access_key_id='testing',
                                       aws_secret_access_key='testing', endpoint_url='https://127.0.0.1:1')
    st = Stubber(c)
    st.activate()
    return c, st


def _trail(name, bucket):
    t = {'Name': name, 'TrailARN': f'arn:aws:cloudtrail:{REGION}:{ACCT}:trail/{name}', 'HomeRegion': REGION,
         'IsMultiRegionTrail': True}
    if bucket:
        t['S3BucketName'] = bucket
    return t


def _common(bucket='logs', owned=('logs',), lock=None, lockError=None, name='main'):
    """CloudtrailCommon for one trail; runs only the Object Lock check."""
    ct, ctSt = _client('cloudtrail')
    s3, s3St = _client('s3')
    t = _trail(name, bucket)
    ctSt.add_response('describe_trails', {'trailList': [t]}, {'trailNameList': [t['TrailARN']]})
    ctSt.add_response('get_event_selectors', dict(TrailARN=t['TrailARN'], **ALL_MGMT), {'TrailName': t['TrailARN']})
    if bucket and owned is not None:
        s3St.add_response('list_buckets', {'Buckets': [{'Name': b} for b in owned]}, {})
    elif bucket:
        s3St.add_client_error('list_buckets', 'AccessDenied', http_status_code=403)
    if bucket and owned is not None and bucket in owned:
        if lockError:
            s3St.add_client_error('get_object_lock_configuration', lockError, http_status_code=404,
                                  expected_params={'Bucket': bucket})
        else:
            s3St.add_response('get_object_lock_configuration', {'ObjectLockConfiguration': lock},
                              {'Bucket': bucket})
    d = CloudtrailCommon(t, ct, None, s3)
    d._checkTrailBucketObjectLock()
    ctSt.assert_no_pending_responses()
    s3St.assert_no_pending_responses()
    return d.results.get(KEY)


def _lock(mode=None, days=None, years=None, enabled='Enabled'):
    cfg = {'ObjectLockEnabled': enabled}
    if mode:
        ret = {'Mode': mode}
        if days is not None:
            ret['Days'] = days
        if years is not None:
            ret['Years'] = years
        cfg['Rule'] = {'DefaultRetention': ret}
    return cfg


# ------------------------------------------------- trailBucketObjectLockWeak

def test_compliance_3_years_passes():
    assert _common(lock=_lock('COMPLIANCE', years=3)) == [1, 'Bucket logs: COMPLIANCE mode, 3 year(s)']


def test_compliance_1095_days_passes():
    assert _common(lock=_lock('COMPLIANCE', days=1095))[0] == 1


def test_object_lock_off_flagged():
    r = _common(lockError='ObjectLockConfigurationNotFoundError')
    assert r == [-1, 'Bucket logs: Object Lock is off']


def test_object_lock_not_enabled_flagged():
    assert _common(lock={'ObjectLockEnabled': 'Disabled'}) == [-1, 'Bucket logs: Object Lock is off']


def test_no_default_retention_flagged():
    r = _common(lock=_lock())
    assert r[0] == -1 and 'no default retention' in r[1]


def test_governance_mode_flagged():
    r = _common(lock=_lock('GOVERNANCE', years=5))
    assert r[0] == -1 and 'GOVERNANCE' in r[1] and 'under 3 years' not in r[1]


def test_short_retention_flagged():
    r = _common(lock=_lock('COMPLIANCE', days=365))
    assert r[0] == -1 and '365 day(s) is under 3 years' in r[1] and 'mode' not in r[1]


def test_governance_and_short_both_listed():
    r = _common(lock=_lock('GOVERNANCE', years=1))
    assert r[0] == -1 and 'GOVERNANCE' in r[1] and '1 year(s) is under 3 years' in r[1]


def test_cross_account_bucket_is_info_and_not_read():
    r = _common(bucket='central-logs', owned=('logs',))
    assert r[0] == 0 and 'another account' in r[1]


def test_access_denied_is_info():
    r = _common(lockError='AccessDenied')
    assert r == [0, 'Unable to evaluate bucket logs (AccessDenied)']


def test_list_buckets_denied_is_info():
    r = _common(owned=None)
    assert r == [0, 'Unable to evaluate bucket logs (AccessDenied)']


def test_trail_without_bucket_skipped():
    assert _common(bucket=None) is None


def test_two_trails_one_bucket_read_once():
    """Bucket ownership and the lock configuration are read once per scan."""
    ct, ctSt = _client('cloudtrail')
    s3, s3St = _client('s3')
    s3St.add_response('list_buckets', {'Buckets': [{'Name': 'logs'}]}, {})
    s3St.add_response('get_object_lock_configuration',
                      {'ObjectLockConfiguration': _lock('COMPLIANCE', years=7)}, {'Bucket': 'logs'})
    out = []
    for n in ('a', 'b'):
        t = _trail(n, 'logs')
        ctSt.add_response('describe_trails', {'trailList': [t]}, {'trailNameList': [t['TrailARN']]})
        ctSt.add_response('get_event_selectors', dict(TrailARN=t['TrailARN'], **ALL_MGMT), {'TrailName': t['TrailARN']})
        d = CloudtrailCommon(t, ct, None, s3)
        d._checkTrailBucketObjectLock()
        out.append(d.results[KEY][0])
    assert out == [1, 1]
    s3St.assert_no_pending_responses()


# ------------------------------------------------------- trailWOMAKeyPolicy

CIS47 = '{($.eventSource=kms.amazonaws.com) && (($.eventName=DisableKey) || ($.eventName=ScheduleKeyDeletion))}'


def _filter(i, pattern):
    return {'filterName': f'f{i}', 'filterPattern': pattern,
            'metricTransformations': [{'metricName': f'm{i}', 'metricNamespace': 'CIS', 'metricValue': '1'}]}


def trails(patterns, alarmed=None):
    logs = MagicMock()
    logs.describe_log_groups.return_value = {'logGroups': [{'logGroupName': 'ct', 'metricFilterCount': len(patterns)}]}
    logs.describe_metric_filters.return_value = {'metricFilters': [_filter(i, p) for i, p in enumerate(patterns)]}
    if alarmed is None:
        alarmed = {('CIS', f'm{i}') for i in range(len(patterns))}
    d = CloudwatchTrails(('trail', 'arn:aws:logs:us-east-1:1:log-group:ct:*', 'ct'), 'ct', logs, alarmed)
    d._checkHasLogMetrics()
    return d.results


def test_cis_47_only_flags_key_policy_but_keeps_cmk7_pass():
    r = trails([CIS47])
    assert 'trailWOMACMK7' not in r
    assert r['trailWOMAKeyPolicy'] == [-1, None]


@pytest.mark.parametrize('pattern', [
    '{($.eventSource=kms.amazonaws.com) && ($.eventName=PutKeyPolicy)}',
    '{ ($.eventSource = "kms.amazonaws.com") && ($.eventName = "PutKeyPolicy") }',
    '{ $.eventName = PutKeyPolicy }',
    '{ ($.eventSource = kms.amazonaws.com) }',                  # every KMS event
    '{ ($.eventSource = kms.amazonaws.com) && ($.eventName = Put*) }',
    '{($.eventSource=kms.amazonaws.com) && (($.eventName=DisableKey) || ($.eventName=ScheduleKeyDeletion) '
    '|| ($.eventName=PutKeyPolicy))}',                          # broader kms filter
])
def test_filters_that_catch_put_key_policy_pass(pattern):
    r = trails([CIS47, pattern])
    assert 'trailWOMAKeyPolicy' not in r and 'trailWOMACMK7' not in r


@pytest.mark.parametrize('pattern', [
    '{ ($.eventSource = kms.amazonaws.com) && ($.eventName != PutKeyPolicy) }',
    '{ ($.eventSource = kms.amazonaws.com) && ($.eventName = PutKeyPolicyX) }',
    '{ ($.eventSource = iam.amazonaws.com) }',
    '{ ($.eventName = CreateKey) }',
])
def test_filters_that_miss_put_key_policy_flag(pattern):
    assert trails([CIS47, pattern])['trailWOMAKeyPolicy'] == [-1, None]


def test_key_policy_filter_without_alarm_flagged():
    r = trails([CIS47, '{ $.eventName = PutKeyPolicy }'], alarmed={('CIS', 'm0')})
    assert r['trailWOMAKeyPolicy'][0] == -1 and 'no CloudWatch alarm' in r['trailWOMAKeyPolicy'][1]


def test_message_never_suggests_changing_the_cis_filter():
    import json
    d = json.load(open(os.path.join(ROOT, 'services/cloudwatch/cloudwatch.reporter.json')))
    desc = d['trailWOMAKeyPolicy']['^description']
    assert 'second metric filter' in desc and 'exactly as it is' in desc
    assert d['trailWOMAKeyPolicy']['category'] == 'S' and d['trailWOMAKeyPolicy']['criticality'] == 'L'
