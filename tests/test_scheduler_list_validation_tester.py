"""Tester edge cases for scheduler deploy.sh list validation (separate tester, it_3fde0974).

Runs deploy.sh against a stub `aws` that returns real Service Quotas codes. No AWS calls.
"""
import json
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_scheduler_config_lists import DEPLOY, STUB_AWS  # noqa: E402

# Real Service Quotas codes for the screener's cognito and emr: there is no bare
# "cognito" or "emr" code, only these.
REAL_CODES = r"printf 'ec2\trds\tlambda\tcognito-idp\tcognito-identity\telasticmapreduce\temr-serverless\n'"
STUB = STUB_AWS.replace(r"printf 'ec2\trds\n'", REAL_CODES)


def _run(tmp_path, **env):
    if shutil.which('bash') is None:
        pytest.skip('needs bash')
    assert STUB != STUB_AWS, 'stub list-services line changed; update REAL_CODES'
    stub = tmp_path / 'aws'
    stub.write_text(STUB)
    stub.chmod(0o755)
    out = tmp_path / 'item.json'
    run_env = {'PATH': '%s:%s' % (tmp_path, os.environ['PATH']), 'PUT_ITEM_OUT': str(out),
               'NAME': 'cfg', 'FREQUENCY': 'cron(1 9 * * ? *)', 'CROSSACCOUNTS': '',
               'REGIONS': 'us-east-1', 'EMAIL_LIST': 'a@example.com'}
    run_env.update(env)
    proc = subprocess.run(['bash', DEPLOY], env=run_env, capture_output=True, text=True,
                          timeout=60, cwd=tmp_path)
    return proc, out


@pytest.mark.parametrize('services', ['cognito', 'emr', 'cognito,emr,ec2'])
def test_screener_service_names_without_a_quota_code_still_pass(tmp_path, services):
    # Main accepts these (grep -w matched cognito-idp / emr-serverless); the screener
    # scans them (utils/ArguParser.py default list), so deploy.sh must not refuse them.
    proc, out = _run(tmp_path, SERVICES=services)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(out.read_text())['services'] == {'SS': services.split(',')}


@pytest.mark.parametrize('services', ['cognito-.*', 'emr.*', 'cogn'])
def test_partial_or_pattern_service_names_are_refused(tmp_path, services):
    proc, out = _run(tmp_path, SERVICES=services)
    assert proc.returncode != 0
    assert 'services are invalid' in proc.stdout
    assert not out.exists()


def test_values_are_not_run_as_commands(tmp_path):
    marker = tmp_path / 'pwned'
    proc, out = _run(tmp_path, REGIONS='us-east-1,$(touch %s)' % marker,
                     SERVICES='ec2,`touch %s`' % marker)
    assert proc.returncode != 0
    assert not marker.exists()
    assert not out.exists()


def test_mixed_case_and_inner_space_are_refused(tmp_path):
    proc, out = _run(tmp_path, REGIONS='US-EAST-1,us-east-1 ap-southeast-1', SERVICES='')
    assert proc.returncode != 0
    assert 'US-EAST-1 us-east-1 ap-southeast-1' in proc.stdout
    assert not out.exists()
