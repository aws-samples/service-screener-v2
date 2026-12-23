"""Flag -> fix -> re-run tests on the local AWS Emulator for
cloudtrail.trailBucketObjectLockWeak and cloudwatch.trailWOMAKeyPolicy."""
from tests.emulator.conftest import assertFlagFixCycle, runCheck
from tests.emulator.test_emu_cloudtrail import _dropBucket, _dropTrail, _trailBucket
from tests.emulator.test_emu_cloudwatch import _quiet, _trailWithLogGroup

CIS47 = '{($.eventSource=kms.amazonaws.com) && (($.eventName=DisableKey) || ($.eventName=ScheduleKeyDeletion))}'


def test_trail_bucket_object_lock_weak(emu, uid):
    bucket, trail = f'ss-ol-{uid}', f'ss-ol-{uid}'
    s3 = emu.client('s3')
    _trailBucket(emu, bucket, objectLock=True)
    try:
        # No start_logging: no log files land in a bucket that is locked later.
        emu.client('cloudtrail').create_trail(Name=trail, S3BucketName=bucket, IsMultiRegionTrail=True)

        def lock(mode, **ret):
            s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration={
                'ObjectLockEnabled': 'Enabled', 'Rule': {'DefaultRetention': dict(Mode=mode, **ret)}})

        assertFlagFixCycle(emu, 'cloudtrail', 'trailBucketObjectLockWeak', f'Cloudtrail::{trail}',
                           lambda: lock('GOVERNANCE', Days=1), lambda: lock('COMPLIANCE', Years=3))
    finally:
        _dropTrail(emu, trail)
        _dropBucket(emu, bucket)


def test_trail_bucket_object_lock_off(emu, uid):
    bucket, trail = f'ss-nol-{uid}', f'ss-nol-{uid}'
    _trailBucket(emu, bucket)
    try:
        emu.client('cloudtrail').create_trail(Name=trail, S3BucketName=bucket, IsMultiRegionTrail=True)
        r = runCheck(emu, 'cloudtrail', 'trailBucketObjectLockWeak', f'Cloudtrail::{trail}')
        assert set(r.statuses().values()) == {-1}, r.results
    finally:
        _dropTrail(emu, trail)
        _dropBucket(emu, bucket)


def test_key_policy_filter_second_filter_clears(emu, uid):
    logs, cw, sns = emu.client('logs'), emu.client('cloudwatch'), emu.client('sns')
    lg = f'/ss/trail-kp/{uid}'
    logs.create_log_group(logGroupName=lg)
    cleanupTrail = _trailWithLogGroup(emu, uid, lg)
    topic = sns.create_topic(Name=f'ss-kp-{uid}')['TopicArn']
    alarms = [f'ss-cmk7-{uid}', f'ss-kp-{uid}']

    def filterWithAlarm(name, pattern, metric, alarm):
        logs.put_metric_filter(logGroupName=lg, filterName=name, filterPattern=pattern,
                               metricTransformations=[{'metricName': metric, 'metricNamespace': 'CISBenchmark',
                                                       'metricValue': '1'}])
        cw.put_metric_alarm(AlarmName=alarm, Namespace='CISBenchmark', MetricName=metric, Statistic='Sum',
                            Period=300, EvaluationPeriods=1, Threshold=1,
                            ComparisonOperator='GreaterThanOrEqualToThreshold', AlarmActions=[topic])

    def results():
        return runCheck(emu, 'cloudwatch', 'trailWOMAKeyPolicy', f'trail/ss-trail-{uid}').results

    try:
        filterWithAlarm(f'ss-cmk7-{uid}', CIS47, f'CMK7{uid}', alarms[0])
        before = results()
        assert before and all(r.get('trailWOMAKeyPolicy', [None])[0] == -1 for r in before.values()), before
        filterWithAlarm(f'ss-kp-{uid}', '{($.eventSource=kms.amazonaws.com) && ($.eventName=PutKeyPolicy)}',
                        f'KeyPolicy{uid}', alarms[1])
        after = results()
        assert after and all('trailWOMAKeyPolicy' not in r for r in after.values()), after
        # The CIS 4.7 filter stays exact and still passes trailWOMACMK7.
        cmk = runCheck(emu, 'cloudwatch', 'trailWOMACMK7', f'trail/ss-trail-{uid}').results
        assert cmk and all('trailWOMACMK7' not in r for r in cmk.values()), cmk
    finally:
        _quiet(cw.delete_alarms, AlarmNames=alarms)
        for n in (f'ss-cmk7-{uid}', f'ss-kp-{uid}'):
            _quiet(logs.delete_metric_filter, logGroupName=lg, filterName=n)
        _quiet(sns.delete_topic, TopicArn=topic)
        cleanupTrail()
        _quiet(logs.delete_log_group, logGroupName=lg)
