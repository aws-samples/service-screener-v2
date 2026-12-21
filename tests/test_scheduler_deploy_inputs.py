"""Scheduler deploy.sh round 2: SERVICES checked against the screener's own list,
EMAIL_LIST checked and quoted, JSON built safely, list-call failures named.

deploy.sh runs against the stub `aws` from test_scheduler_config_lists.py. No AWS calls.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_scheduler_config_lists import DEPLOY, STUB_AWS  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), '..')


def _screener_services():
    spec = importlib.util.spec_from_file_location(
        'arguparser_under_test', os.path.join(ROOT, 'utils', 'ArguParser.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.ArguParser.CLI_ARGUMENT_RULES['services']['default'].split(',')


def _run(tmp_path, stub=STUB_AWS, **env):
    if shutil.which('bash') is None:
        pytest.skip('needs bash')
    (tmp_path / 'aws').write_text(stub)
    (tmp_path / 'aws').chmod(0o755)
    out = tmp_path / 'item.json'
    run_env = {'PATH': '%s:%s' % (tmp_path, os.environ['PATH']), 'PUT_ITEM_OUT': str(out),
               'NAME': 'cfg', 'FREQUENCY': 'cron(1 9 * * ? *)', 'CROSSACCOUNTS': '',
               'REGIONS': 'us-east-1', 'SERVICES': 'ec2', 'EMAIL_LIST': 'a@example.com'}
    run_env.update(env)
    proc = subprocess.run(['bash', DEPLOY], env=run_env, capture_output=True, text=True,
                          timeout=60, cwd=tmp_path)
    return proc, out


def _ok(proc, out):
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(out.read_text())


# --- SERVICES: the screener's --services default, not Service Quotas codes ---

@pytest.mark.parametrize('service', ['accessanalyzer', 'arc', 'efs', 'eventbridge',
                                     'networkfirewall', 'stepfunctions', 'vpclattice',
                                     'cognito', 'emr'])
def test_screener_names_without_a_matching_quota_code_pass(tmp_path, service):
    item = _ok(*_run(tmp_path, SERVICES=service))
    assert item['services'] == {'SS': [service]}


def test_every_screener_default_service_passes(tmp_path):
    services = _screener_services()
    assert len(services) > 50
    item = _ok(*_run(tmp_path, SERVICES=','.join(services)))
    assert item['services'] == {'SS': services}


@pytest.mark.parametrize('service', ['cognito-idp', 'elasticmapreduce', 'states', 'events',
                                     'notaservice', 'EC2'])
def test_names_outside_the_screener_list_are_refused(tmp_path, service):
    proc, out = _run(tmp_path, SERVICES=service)
    assert proc.returncode != 0
    assert 'services are invalid: %s' % service in proc.stdout
    assert not out.exists()


def test_service_quotas_is_not_called(tmp_path):
    # A role without servicequotas:ListServices must still deploy
    stub = STUB_AWS.replace(r"printf 'ec2\trds\n' ;;",
                            "echo 'AccessDeniedException' >&2; exit 254 ;;")
    assert stub != STUB_AWS
    item = _ok(*_run(tmp_path, stub=stub, SERVICES='ec2,cognito'))
    assert item['services'] == {'SS': ['ec2', 'cognito']}


def test_failed_region_list_is_named_not_called_invalid(tmp_path):
    stub = STUB_AWS.replace(r"printf 'us-east-1\tap-southeast-1\n' ;;",
                            "echo 'UnauthorizedOperation' >&2; exit 254 ;;")
    assert stub != STUB_AWS
    proc, out = _run(tmp_path, stub=stub, REGIONS='us-east-1')
    assert proc.returncode != 0
    assert 'Could not list regions' in proc.stdout
    assert 'regions are invalid' not in proc.stdout
    assert not out.exists()


# --- EMAIL_LIST: checked, never glob-expanded ---

@pytest.mark.parametrize('emails', ['*', 'nope', 'a@b', 'a"b@example.com', 'a b@example.com',
                                    'a@example.com,*', '$(id)@example.com', 'a@example.com;b'])
def test_bad_emails_are_refused(tmp_path, emails):
    (tmp_path / 'ec2').write_text('')  # '*' must not expand to this file name
    proc, out = _run(tmp_path, EMAIL_LIST=emails)
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert 'emails are invalid' in proc.stdout
    assert not out.exists()


@pytest.mark.parametrize('emails, want', [
    ('ops@example.com', ['ops@example.com']),
    ('first.last+tag@mail.example.co.uk, a_b-c@x-y.io', ['first.last+tag@mail.example.co.uk',
                                                         'a_b-c@x-y.io']),
    ('', ['']),
])
def test_good_emails_pass(tmp_path, emails, want):
    item = _ok(*_run(tmp_path, EMAIL_LIST=emails))
    assert item['emails'] == {'SS': want}


# --- The --item JSON is built safely ---

def test_quotes_and_backslashes_are_stored_as_typed(tmp_path):
    name = 'cfg "x" \\ y'
    cross = '{"general": {"IncludeThisAccount": true}, "note": "a\\\\b"}'
    item = _ok(*_run(tmp_path, NAME=name, CROSSACCOUNTS=cross))
    assert item['name'] == {'S': name}
    assert item['crossAccounts'] == {'S': cross}


def test_shell_scripts_have_no_shellcheck_warnings():
    # One test for deploy.sh and the install scripts, so a host without shellcheck skips once
    shellcheck = shutil.which('shellcheck')
    if shellcheck is None:
        pytest.skip('needs shellcheck')
    install = os.path.join(ROOT, 'scripts', 'install.sh')
    asset = os.path.join(ROOT, 'scripts', 'build-ui-asset.sh')
    proc = subprocess.run([shellcheck, '-S', 'warning', DEPLOY, install, asset], capture_output=True,
                          text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout
