"""Scheduler use case: resultProcesser and configUpdater Lambda logic, with stub AWS clients.

No AWS calls and no CDK. Needs openpyxl and python-dateutil (requirements.txt).
"""
import importlib.util
import os

import pytest

openpyxl = pytest.importorskip('openpyxl')

LAMBDA = os.path.join(os.path.dirname(__file__), '..', 'usecases', 'scheduler', 'src', 'lambda')
REGION = 'us-east-1'
BUCKET = 'results'
HEADER = ['Region', 'Check', 'Resource', 'Detail', 'Criticality', 'Link']


def _load(monkeypatch, name, rel, env):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location(name, os.path.join(LAMBDA, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def rp(monkeypatch):
    return _load(monkeypatch, 'resultProcesser_under_test', 'ssv2_resultProcesser/resultProcesser.py',
                 {'SSV2_SNSARN_PREFIX': 'Screener'})


@pytest.fixture
def cu(monkeypatch):
    return _load(monkeypatch, 'configUpdater_under_test', 'ssv2_configUpdater/configUpdater.py', {
        'SSV2_REGION': REGION, 'SSV2_S3_BUCKET': BUCKET, 'SSV2_SNSARN_PREFIX': 'Screener',
        'SSV2_EVENTBRIDGE_ROLES_ARN': 'arn:aws:iam::111122223333:role/eb', 'SSV2_JOB_DEF': 'jd',
        'SSV2_JOB_QUEUE': 'q', 'SSV2_SCHEDULER_NAME': 'g'})


def _xlsx(path, sheets):
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    for name, rows in sheets.items():
        ws = wb.create_sheet(name)
        ws.append(['title'])
        ws.append(HEADER)
        for r in rows:
            ws.append(list(r) + ['https://example'])
    wb.save(path)


class _S3:
    """Bucket of workItem.xlsx files: {key: {sheet: [rows]}}."""

    def __init__(self, tmp_path, files):
        self.tmp, self.files = tmp_path, files

    def list_objects_v2(self, Bucket, Prefix):
        keys = sorted(k for k in self.files if k.startswith(Prefix))
        return {'Contents': [{'Key': k} for k in keys]} if keys else {}

    def download_file(self, bucket, key, dest):
        _xlsx(dest, self.files[key])


class _SNS:
    def __init__(self, pages):
        self.pages, self.published, self.deleted = pages, [], []

    def get_paginator(self, op):
        assert op == 'list_topics'
        sns = self

        class _P:
            def paginate(self):
                for p in sns.pages:
                    yield {'Topics': [{'TopicArn': a} for a in p]}
        return _P()

    def list_topics(self, NextToken=None):
        i = int(NextToken or 0)
        out = {'Topics': [{'TopicArn': a} for a in self.pages[i]]}
        if i + 1 < len(self.pages):
            out['NextToken'] = str(i + 1)
        return out

    def publish(self, TopicArn, Message, Subject):
        self.published.append((TopicArn, Message))

    def delete_topic(self, TopicArn):
        self.deleted.append(TopicArn)


def _arn(name):
    return 'arn:aws:sns:%s:111122223333:%s' % (REGION, name)


def _event(config, date):
    return {'region': REGION, 'detail': {'bucket': {'name': BUCKET},
            'object': {'key': '%s/%s/%s.output.zip' % (config, date, date)}}}


def _run(monkeypatch, rp, s3, sns, event):
    monkeypatch.setattr(rp.boto3, 'client', lambda svc, region_name=None: {'s3': s3, 'sns': sns}[svc])
    return rp.lambda_handler(event, None)


def test_warm_lambda_does_not_mix_runs(monkeypatch, tmp_path, rp):
    # Two invocations on the same (warm) module: the second email must not carry
    # the first run's account or sheets.
    s3 = _S3(tmp_path, {
        'cfgA/20261207/111111111111/workItem.xlsx': {'S3': [('us-east-1', 'BucketA', 'b1', 'x', 'High')]},
        'cfgB/20261207/222222222222/workItem.xlsx': {'IAM': [('GLOBAL', 'RoleB', 'r1', 'x', 'Low')]},
    })
    sns = _SNS([[_arn('Screener-cfgA'), _arn('Screener-cfgB')]])
    assert _run(monkeypatch, rp, s3, sns, _event('cfgA', '20261207'))['statusCode'] == 200
    assert _run(monkeypatch, rp, s3, sns, _event('cfgB', '20261207'))['statusCode'] == 200
    (arn_a, msg_a), (arn_b, msg_b) = sns.published
    assert arn_a == _arn('Screener-cfgA') and arn_b == _arn('Screener-cfgB')
    assert '111111111111' in msg_a and 'S3: HIGH=1 | TOTAL=1' in msg_a
    assert '111111111111' not in msg_b and 'S3:' not in msg_b
    assert '222222222222' in msg_b and 'IAM: HIGH=0 | TOTAL=1' in msg_b


def test_compares_with_previous_run(monkeypatch, tmp_path, rp):
    s3 = _S3(tmp_path, {
        'cfg/20261101/111111111111/workItem.xlsx': {'S3': [('us-east-1', 'Old', 'b0', 'x', 'High')]},
        'cfg/20261207/111111111111/workItem.xlsx': {
            'S3': [('us-east-1', 'New', 'b1', 'x', 'High')],
            'Lambda': [('us-east-1', 'Fn', 'f1', 'x', 'Low')],  # not in the previous run
        },
    })
    sns = _SNS([[_arn('Screener-cfg')]])
    assert _run(monkeypatch, rp, s3, sns, _event('cfg', '20261207'))['statusCode'] == 200
    msg = sns.published[0][1]
    assert 'S3: HIGH=1 | TOTAL=1 | DIFFHIGH=0 | TOTALDIFF=0' in msg
    assert 'Lambda: HIGH=0 | TOTAL=1 | DIFFHIGH=0 | TOTALDIFF=1' in msg
    assert 'New Findings (2)' in msg and 'Resolved (1)' in msg


def test_topic_exact_match_across_pages(rp):
    # "Screener-ab" on page 1 must not match config "a"; the real topic is on page 2
    sns = _SNS([[_arn('Screener-ab'), _arn('Other-a')], [_arn('Screener-a')]])
    assert rp.findTopicArn(sns, 'Screener-a') == _arn('Screener-a')
    assert rp.findTopicArn(sns, 'Screener-zz') is None


def test_no_topic_returns_500(monkeypatch, tmp_path, rp):
    s3 = _S3(tmp_path, {'cfg/20261207/111111111111/workItem.xlsx': {'S3': []}})
    sns = _SNS([[_arn('Screener-cfg2')]])
    resp = _run(monkeypatch, rp, s3, sns, _event('cfg', '20261207'))
    assert resp == {'statusCode': 500, 'body': 'No SNS topic found'}
    assert sns.published == []


def test_config_delete_removes_only_its_own_topic(monkeypatch, cu):
    sns = _SNS([[_arn('Screener-ab')], [_arn('Screener-a'), _arn('Screener-a-b')]])
    monkeypatch.setattr(cu, 'sns', sns)
    assert cu.deleteSnsRecipient('a') is True
    assert sns.deleted == [_arn('Screener-a')]
