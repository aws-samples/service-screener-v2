"""Tester edge cases for the scheduler comma-list and config-delete fix.

Adds inputs the builder's tests in test_scheduler_config_lists.py do not cover:
single entry, trailing/leading/double commas, tabs, ALL, unset EMAIL_LIST, a space
inside an entry, the job's shell word split, and an empty or duplicated email.
No AWS calls.
"""
import os
import shlex
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_scheduler_config_lists import _ddb_record, _deploy, cu  # noqa: E402,F401


@pytest.mark.parametrize('raw, want', [
    ('us-east-1', ['us-east-1']),
    ('us-east-1,', ['us-east-1']),
    (',us-east-1 ,, ap-southeast-1 ,', ['us-east-1', 'ap-southeast-1']),
    ('\tus-east-1\t,\tap-southeast-1', ['us-east-1', 'ap-southeast-1']),
    ('ALL', ['ALL']),
    (' , ,', ['']),
])
def test_deploy_region_inputs(tmp_path, raw, want):
    item = _deploy(tmp_path, REGIONS=raw, SERVICES='ec2', EMAIL_LIST='a@example.com')
    assert item['regions'] == {'SS': want}


def test_deploy_unset_email_list(tmp_path):
    item = _deploy(tmp_path, REGIONS='us-east-1', SERVICES='')
    assert item['emails'] == {'SS': ['']}


def test_deploy_space_inside_entry_is_rejected(tmp_path):
    # Trimming must not glue "us east-1" into a valid name; validation still rejects it
    with pytest.raises(AssertionError, match='invalid'):
        _deploy(tmp_path, REGIONS='us east-1', SERVICES='')


def _image(regions, services, emails):
    return {'name': {'S': 'cfg'}, 'regions': {'SS': regions}, 'services': {'SS': services},
            'emails': {'SS': emails}, 'frequency': {'S': 'cron(1 9 * * ? *)'},
            'crossAccounts': {'S': ''}}


def test_job_shell_split_keeps_one_word_per_flag(cu):
    # docker-entrypoint.sh runs `python3 main.py $PARAMS` unquoted
    image = _image(['ap-southeast-1', ' us-east-1 '], ['\trds', 'ec2 '], ['a@example.com'])
    [item] = cu.sanitizeEvent(_ddb_record('INSERT', 'cfg', image), 'INSERT')
    assert shlex.split(item['ssparams']) == ['--regions', 'ap-southeast-1,us-east-1',
                                             '--services', 'ec2,rds']


class _InsertSNS:
    def __init__(self):
        self.subscribed = []

    def create_topic(self, Name):
        return {'TopicArn': 'arn:aws:sns:us-east-1:111122223333:' + Name}

    def list_subscriptions_by_topic(self, **kw):
        return {'Subscriptions': []}

    def subscribe(self, TopicArn, Protocol, Endpoint):
        self.subscribed.append(Endpoint)


class _InsertScheduler:
    def create_schedule(self, **kw):
        return {}


def test_insert_with_blank_and_duplicate_emails(monkeypatch, cu):
    # [""] is what deploy.sh stores for an unset EMAIL_LIST; " a" and "a" are one address
    sns = _InsertSNS()
    monkeypatch.setattr(cu, 'sns', sns)
    monkeypatch.setattr(cu, 'scheduler', _InsertScheduler())
    image = _image(['us-east-1'], [''], ['', ' a@example.com', 'a@example.com'])
    assert cu.lambda_handler(_ddb_record('INSERT', 'cfg', image), None)['statusCode'] == 200
    assert sns.subscribed == ['a@example.com']
