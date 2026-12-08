"""Scheduler use case: comma lists in deploy.sh and configUpdater, and idempotent config delete.

deploy.sh runs against a stub `aws` on PATH; configUpdater runs with stub clients.
No AWS calls.
"""
import importlib.util
import json
import os
import shutil
import subprocess

import botocore.exceptions
import pytest

SCHED = os.path.join(os.path.dirname(__file__), '..', 'usecases', 'scheduler', 'src')
DEPLOY = os.path.join(SCHED, 'infra', 'deploy.sh')
REGION = 'us-east-1'

# Answers the calls deploy.sh makes (service-quotas is kept for older tests; deploy.sh no
# longer calls it); put-item writes its --item to $PUT_ITEM_OUT
STUB_AWS = r'''#!/bin/bash
case "$1 $2" in
  "service-quotas list-services") printf 'ec2\trds\n' ;;
  "ec2 describe-regions") printf 'us-east-1\tap-southeast-1\n' ;;
  "cloudformation describe-stacks") echo tbl ;;
  "dynamodb put-item")
    while [ $# -gt 0 ]; do
      if [ "$1" = "--item" ]; then printf '%s' "$2" > "$PUT_ITEM_OUT"; fi
      shift
    done ;;
  *) echo "unexpected: $*" >&2; exit 3 ;;
esac
'''


def _deploy(tmp_path, **env):
    if shutil.which('bash') is None:
        pytest.skip('needs bash')
    stub = tmp_path / 'aws'
    stub.write_text(STUB_AWS)
    stub.chmod(0o755)
    out = tmp_path / 'item.json'
    run_env = {'PATH': '%s:%s' % (tmp_path, os.environ['PATH']), 'PUT_ITEM_OUT': str(out),
               'NAME': 'cfg', 'FREQUENCY': 'cron(1 9 * * ? *)', 'CROSSACCOUNTS': ''}
    run_env.update(env)
    proc = subprocess.run(['bash', DEPLOY], env=run_env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(out.read_text())


def test_deploy_trims_list_entries(tmp_path):
    item = _deploy(tmp_path, REGIONS='ap-southeast-1, us-east-1', SERVICES=' ec2 ,rds,',
                   EMAIL_LIST='a@example.com, b@example.com')
    assert item['regions'] == {'SS': ['ap-southeast-1', 'us-east-1']}
    assert item['services'] == {'SS': ['ec2', 'rds']}
    assert item['emails'] == {'SS': ['a@example.com', 'b@example.com']}


def test_deploy_empty_lists_keep_all_marker(tmp_path):
    # configUpdater reads [""] as "all regions" / "all services"
    item = _deploy(tmp_path, REGIONS=' ', SERVICES='', EMAIL_LIST='a@example.com')
    assert item['regions'] == {'SS': ['']}
    assert item['services'] == {'SS': ['']}


@pytest.fixture
def cu(monkeypatch):
    env = {'SSV2_REGION': REGION, 'SSV2_S3_BUCKET': 'results', 'SSV2_SNSARN_PREFIX': 'Screener',
           'SSV2_EVENTBRIDGE_ROLES_ARN': 'arn:aws:iam::111122223333:role/eb', 'SSV2_JOB_DEF': 'jd',
           'SSV2_JOB_QUEUE': 'q', 'SSV2_SCHEDULER_NAME': 'g'}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    path = os.path.join(SCHED, 'lambda', 'ssv2_configUpdater', 'configUpdater.py')
    spec = importlib.util.spec_from_file_location('configUpdater_lists_under_test', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ddb_record(event_name, name, image=None):
    rec = {'eventName': event_name, 'dynamodb': {'Keys': {'name': {'S': name}}}}
    if image:
        rec['dynamodb']['NewImage'] = image
    return {'Records': [rec]}


def test_stored_spaces_do_not_reach_job_params(cu):
    # An item stored by the old deploy.sh, or typed into DynamoDB by hand
    image = {'name': {'S': 'cfg'}, 'regions': {'SS': ['ap-southeast-1', ' us-east-1']},
             'services': {'SS': ['ec2', ' rds', ' ']}, 'emails': {'SS': [' a@example.com']},
             'frequency': {'S': 'cron(1 9 * * ? *)'}, 'crossAccounts': {'S': ''}}
    [item] = cu.sanitizeEvent(_ddb_record('INSERT', 'cfg', image), 'INSERT')
    assert item['ssparams'] == '--regions ap-southeast-1,us-east-1 --services ec2,rds'
    assert item['emails'] == ['a@example.com']


def test_blank_stored_lists_mean_all(cu):
    image = {'name': {'S': 'cfg'}, 'regions': {'SS': [' ']}, 'services': {'SS': ['']},
             'emails': {'SS': ['a@example.com']}, 'frequency': {'S': 'cron(1 9 * * ? *)'},
             'crossAccounts': {'S': ''}}
    [item] = cu.sanitizeEvent(_ddb_record('INSERT', 'cfg', image), 'INSERT')
    assert item['ssparams'] == '--regions ALL'


def _arn(name):
    return 'arn:aws:sns:%s:111122223333:%s' % (REGION, name)


class _SNS:
    def __init__(self, pages):
        self.pages, self.deleted = pages, []

    def list_topics(self, NextToken=None):
        i = int(NextToken or 0)
        out = {'Topics': [{'TopicArn': a} for a in self.pages[i]]}
        if i + 1 < len(self.pages):
            out['NextToken'] = str(i + 1)
        return out

    def delete_topic(self, TopicArn):
        self.deleted.append(TopicArn)


class _Scheduler:
    def __init__(self, code=None):
        self.code = code

    def delete_schedule(self, GroupName, Name):
        if self.code:
            raise botocore.exceptions.ClientError(
                {'Error': {'Code': self.code, 'Message': 'Schedule %s does not exist.' % Name}}, 'DeleteSchedule')


def test_delete_with_schedule_already_gone_removes_topic(monkeypatch, cu):
    sns = _SNS([[_arn('Screener-ab')], [_arn('Screener-a')]])
    monkeypatch.setattr(cu, 'sns', sns)
    monkeypatch.setattr(cu, 'scheduler', _Scheduler('ResourceNotFoundException'))
    assert cu.lambda_handler(_ddb_record('REMOVE', 'a'), None)['statusCode'] == 200
    assert sns.deleted == [_arn('Screener-a')]


def test_delete_twice_is_ok(monkeypatch, cu):
    sns = _SNS([[_arn('Screener-ab')]])
    monkeypatch.setattr(cu, 'sns', sns)
    monkeypatch.setattr(cu, 'scheduler', _Scheduler('ResourceNotFoundException'))
    assert cu.lambda_handler(_ddb_record('REMOVE', 'a'), None)['statusCode'] == 200
    assert sns.deleted == []


def test_delete_other_schedule_error_still_removes_topic_but_fails(monkeypatch, cu):
    sns = _SNS([[_arn('Screener-a')]])
    monkeypatch.setattr(cu, 'sns', sns)
    monkeypatch.setattr(cu, 'scheduler', _Scheduler('AccessDeniedException'))
    assert cu.lambda_handler(_ddb_record('REMOVE', 'a'), None)['statusCode'] == 500
    assert sns.deleted == [_arn('Screener-a')]
