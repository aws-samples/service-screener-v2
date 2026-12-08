"""Scheduler deploy.sh: exact-match list validation and de-duplicated lists.

deploy.sh runs against the stub `aws` from test_scheduler_config_lists.py. No AWS calls.
"""
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_scheduler_config_lists import DEPLOY, STUB_AWS, _ddb_record, _deploy, cu  # noqa: E402,F401


def _run(tmp_path, **env):
    if shutil.which('bash') is None:
        pytest.skip('needs bash')
    stub = tmp_path / 'aws'
    stub.write_text(STUB_AWS)
    stub.chmod(0o755)
    out = tmp_path / 'item.json'
    run_env = {'PATH': '%s:%s' % (tmp_path, os.environ['PATH']), 'PUT_ITEM_OUT': str(out),
               'NAME': 'cfg', 'FREQUENCY': 'cron(1 9 * * ? *)', 'CROSSACCOUNTS': '',
               'EMAIL_LIST': 'a@example.com'}
    run_env.update(env)
    proc = subprocess.run(['bash', DEPLOY], env=run_env, capture_output=True, text=True,
                          timeout=60, cwd=tmp_path)
    return proc, out


@pytest.mark.parametrize('regions', [
    'us-east-1.*',
    '.*',
    'us-.*-1',
    'us-east-1|ap-southeast-1',
    'us-east-[0-9]',
    '*',
    'us-east-1,ap-.*',
])
def test_region_patterns_are_refused(tmp_path, regions):
    proc, out = _run(tmp_path, REGIONS=regions, SERVICES='')
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert 'regions are invalid' in proc.stdout
    assert not out.exists()


@pytest.mark.parametrize('services', ['e.2', 'ec2.*', '.*', 'ec2|rds', 'rd[s]'])
def test_service_patterns_are_refused(tmp_path, services):
    proc, out = _run(tmp_path, REGIONS='us-east-1', SERVICES=services)
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert 'services are invalid' in proc.stdout
    assert not out.exists()


def test_region_glob_does_not_expand_to_files(tmp_path):
    # "*" must be compared as text, not expanded to file names in the working dir
    (tmp_path / 'us-east-1').write_text('')
    proc, out = _run(tmp_path, REGIONS='*', SERVICES='')
    assert proc.returncode != 0
    assert not out.exists()


def test_exact_names_still_pass(tmp_path):
    item = _deploy(tmp_path, REGIONS='us-east-1,ap-southeast-1', SERVICES='ec2,rds',
                   EMAIL_LIST='a@example.com')
    assert item['regions'] == {'SS': ['us-east-1', 'ap-southeast-1']}
    assert item['services'] == {'SS': ['ec2', 'rds']}


def test_deploy_dedupes_lists_keeping_order(tmp_path):
    item = _deploy(tmp_path, REGIONS='us-east-1, ap-southeast-1,us-east-1 , ap-southeast-1',
                   SERVICES='rds,ec2, rds', EMAIL_LIST='b@example.com,a@example.com, b@example.com')
    assert item['regions'] == {'SS': ['us-east-1', 'ap-southeast-1']}
    assert item['services'] == {'SS': ['rds', 'ec2']}
    assert item['emails'] == {'SS': ['b@example.com', 'a@example.com']}


def test_deploy_single_repeated_region(tmp_path):
    item = _deploy(tmp_path, REGIONS='us-east-1,us-east-1', SERVICES='', EMAIL_LIST='a@example.com')
    assert item['regions'] == {'SS': ['us-east-1']}


def test_deploy_repeated_all(tmp_path):
    item = _deploy(tmp_path, REGIONS='ALL,ALL', SERVICES='', EMAIL_LIST='a@example.com')
    assert item['regions'] == {'SS': ['ALL']}


def test_config_updater_dedupes_stored_lists(cu):
    # Items typed into DynamoDB by hand can hold " us-east-1" next to "us-east-1"
    image = {'name': {'S': 'cfg'}, 'regions': {'SS': ['us-east-1', ' us-east-1']},
             'services': {'SS': ['ec2', 'ec2 ']}, 'emails': {'SS': ['a@example.com', ' a@example.com']},
             'frequency': {'S': 'cron(1 9 * * ? *)'}, 'crossAccounts': {'S': ''}}
    [item] = cu.sanitizeEvent(_ddb_record('INSERT', 'cfg', image), 'INSERT')
    assert item['ssparams'] == '--regions us-east-1 --services ec2'
    assert item['emails'] == ['a@example.com']
