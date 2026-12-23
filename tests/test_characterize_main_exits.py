"""Characterization tests: main() stops on three validation failures and the
process exit status is 0 for each one TODAY (bare exit() raises SystemExit(None)).

PR 9 will change these to sys.exit(1) on purpose; update these tests there.
Every AWS touch point is stubbed; the scan itself is never reached.
"""
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import constants as _C  # noqa: E402
import main  # noqa: E402
from utils import AccountTargets, RunWorkspace, ScanRunner  # noqa: E402
from utils.Config import Config  # noqa: E402

ACCOUNT = '111122223333'


@pytest.fixture(autouse=True)
def _restoreConfig():
    cache = Config.retrieveAllCache()
    saved = dict(cache)
    yield
    cache.clear()
    cache.update(saved)


class _NoScan:
    """Anything past the validation failure under test must not run."""
    def __init__(self, *a, **k):
        raise AssertionError('main() went past the exit under test')


@pytest.fixture
def env(tmp_path, monkeypatch):
    adminlte = tmp_path / 'adminlte' / 'aws'
    adminlte.mkdir(parents=True)
    (adminlte / '999999999999').mkdir()  # main() deletes numeric folders here
    monkeypatch.setattr(_C, 'ADMINLTE_DIR', str(adminlte))
    monkeypatch.setattr(_C, 'FORK_DIR', str(tmp_path / '__fork'))
    monkeypatch.chdir(tmp_path)
    # setup_logging swaps sys.stdout for a tee into logs/; keep pytest's capture.
    monkeypatch.setattr(RunWorkspace, 'setup_logging', lambda: str(tmp_path / 'logs' / 'ssv2.log'))
    monkeypatch.setattr(AccountTargets.boto3, 'Session', lambda **k: ('session', k))
    monkeypatch.setattr(ScanRunner.Checkpoint, 'prepareForRun', staticmethod(lambda *a, **k: None))
    monkeypatch.setattr(ScanRunner, 'Pool', _NoScan)
    monkeypatch.setattr(ScanRunner, 'CustomPage', _NoScan)

    def fakeAccountInfo(cfg):
        Config.set('stsInfo', {'Account': ACCOUNT, 'Arn': 'arn', 'UserId': 'u'})
        Config.set('HTML_ACCOUNT_FOLDER_FULLPATH', str(adminlte / ACCOUNT))
        Config.set('HTML_ACCOUNT_FOLDER_PATH', str(adminlte / ACCOUNT))
    monkeypatch.setattr(main.Config, 'setAccountInfo', staticmethod(fakeAccountInfo))
    return adminlte


def _run(monkeypatch, *args):
    monkeypatch.setattr(sys, 'argv', ['main.py', *args])
    with pytest.raises(SystemExit) as e:
        main.main()
    return e.value.code


def test_cross_accounts_validation_failure_exits_0(env, monkeypatch, capsys):
    class FailingValidator:
        def checkIfNonDefaultRegionsInParams(self, regions): pass
        def setIamGlobalEndpointTokenVersion(self): pass
        def runValidation(self): pass
        def resetIamGlobalEndpointTokenVersion(self): pass
        def isValidated(self): return False
    monkeypatch.setattr(AccountTargets, 'CrossAccountsValidator', FailingValidator)

    code = _run(monkeypatch, '--crossAccounts', '1', '--regions', 'us-east-1', '--services', 's3')

    assert code is None  # exit status 0; PR 9: 1
    assert 'CrossAccountsFlag=True but failed to validate, exit...' in capsys.readouterr().out
    # It exits before the old account folders are cleared.
    assert (env / '999999999999').exists()


def test_no_region_selected_exits_0(env, monkeypatch, capsys):
    monkeypatch.setattr(ScanRunner.AwsRegionSelector, 'prompt_for_region', staticmethod(lambda: ''))

    code = _run(monkeypatch, '--services', 's3')

    assert code is None  # exit status 0; PR 9: 1
    assert 'No valid region(s) selected. Exiting.' in capsys.readouterr().out
    assert not (env / '999999999999').exists()


def test_invalid_others_json_exits_0(env, monkeypatch, capsys):
    code = _run(monkeypatch, '--regions', 'us-east-1', '--services', 's3',
                '--skip-role-check', '1', '--others', '{not json')

    assert code is None  # exit status 0; PR 9: 1
    out = capsys.readouterr().out
    assert 'Unable to read --others parameters, invalid JSON format provided' in out
    assert 'Processing the following account id: ' + ACCOUNT in out
