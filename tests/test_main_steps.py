"""The steps main() is built from, each run on its own."""
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils import AccountTargets, RunOptions, RunWorkspace, ScanRunner  # noqa: E402
from utils.Config import Config  # noqa: E402


@pytest.fixture(autouse=True)
def _restoreConfig():
    cache = Config.retrieveAllCache()
    saved = dict(cache)
    yield
    cache.clear()
    cache.update(saved)


def _cli(**over):
    cli = {'debug': False, 'ztestmode': False, 'tags': False, 'crossAccounts': False,
           'workerCounts': 4, 'suppress_file': None, 'sequential': False,
           'disable_custom_pages': False, 'disable_content_enrichment': False,
           'resume': None}
    cli.update(over)
    return cli


def test_parse_options_normalises_flags():
    cli = _cli(debug='1', ztestmode='true', crossAccounts='yes', disable_custom_pages='1',
               disable_content_enrichment='1', resume='0', skip_role_check='1')
    opts = RunOptions.parseOptions(cli)
    assert opts['debug'] is True and opts['testmode'] is True
    assert opts['crossAccounts'] is True and cli['crossAccounts'] is True
    assert opts['disable_custom_pages'] is True and opts['disable_enrichment'] is True
    assert opts['resume'] is False
    assert opts['skip_role_check'] is True


def test_parse_options_keeps_resume_unset():
    opts = RunOptions.parseOptions(_cli())
    assert opts['resume'] is None
    assert opts['skip_role_check'] is False
    assert opts['crossAccounts'] is False


def test_scan_inputs_put_iam_first_and_s3_last():
    inputs = ScanRunner.buildScanInputs(['s3', 'ec2', 'iam', 'rds'], ['r1'], False)
    assert inputs == [('iam', ['r1'], False), ('ec2', ['r1'], False),
                      ('rds', ['r1'], False), ('s3', ['r1'], False)]


def test_single_account_by_default():
    assert AccountTargets.resolveAccounts({'regions': 'us-east-1'}, False) == {'default': {}}


@pytest.mark.parametrize('others,want', [
    (None, None), ('{}', None), ('{"mpe": {}}', None), ('{"mpe": {"id": "x1"}}', 'x1')])
def test_read_mpe_id(others, want):
    assert AccountTargets.readMpeId({'others': others}) == want


def test_bad_others_json_exits(capsys):
    with pytest.raises(SystemExit) as e:
        AccountTargets.readMpeId({'others': '{bad'})
    assert e.value.code is None
    assert 'invalid JSON format provided' in capsys.readouterr().out


@pytest.mark.parametrize('mpeid,desc', [(None, None), ('m1', ' --mpeid:m1')])
def test_audit_marker_inits_then_creates_the_stack(mpeid, desc):
    calls = []

    class Cfn:
        def boto3init(self, d):
            calls.append(('boto3init', d))

        def createStack(self):
            calls.append(('createStack',))
    AccountTargets.createAuditMarker(Cfn(), mpeid)
    assert calls == [('boto3init', desc), ('createStack',)]


def test_prepare_fork_dir_clears_json_and_csv(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    fork = tmp_path / '__fork'
    fork.mkdir()
    for name in ('a.json', 'a.stat.json', 'all.csv', 'error.txt'):
        (fork / name).write_text('x')
    RunWorkspace.prepareForkDir()
    assert sorted(os.listdir(fork)) == ['error.txt', 'tail.txt']
    assert (fork / 'tail.txt').read_text() == ''


def test_account_list_puts_this_account_first():
    AccountTargets.setAccountList('default', {'Account': '1'}, {'default': {}, '2': {}, '3': {}})
    assert Config.get('ListOfAccounts') == ['1', '2', '3']
    AccountTargets.setAccountList('2', {'Account': '2'}, {'2': {}, '3': {}})
    assert Config.get('ListOfAccounts') == ['2', '3']


def test_session_for_default_and_assumed_role(monkeypatch):
    monkeypatch.setattr(AccountTargets.boto3.session, 'Session', lambda **k: ('sess', k))
    AccountTargets.useAccountSession('default', {}, 'defaultSess', {'region_name': 'us-east-1'})
    assert Config.get('ssBoto') == 'defaultSess'
    AccountTargets.useAccountSession('2', {'aws_access_key_id': 'k'}, 'defaultSess', {})
    want = {'aws_access_key_id': 'k', 'region_name': 'us-east-1'}
    assert Config.get('ssBoto') == ('sess', want)
    assert Config.get('ssBotoKwargs') == want


def test_parse_frameworks():
    assert ScanRunner.parseFrameworks({'frameworks': ''}) == []
    assert ScanRunner.parseFrameworks({'frameworks': 'MSR,CIS'}) == ['MSR', 'CIS']
