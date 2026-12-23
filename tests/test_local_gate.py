"""scripts/local-gate.sh: --dry-run lists the steps for each flag set and runs nothing;
bad flags exit 2; the script has no shellcheck warnings."""
import os
import shutil
import subprocess

import pytest

ROOT = os.path.join(os.path.dirname(__file__), '..')
GATE = os.path.join(ROOT, 'scripts', 'local-gate.sh')


def _run(*args, **kw):
    return subprocess.run(['bash', GATE, *args], capture_output=True, text=True,
                          timeout=60, **kw)


def _steps(out):
    # "1. venv       make or reuse ..." -> "venv"
    return [line.split()[1] for line in out.splitlines() if line[:1].isdigit()]


@pytest.mark.parametrize('flags, steps', [
    ([], ['venv', 'pytest', 'bandit', 'vitest', 'validators', 'rulecount']),
    (['--quick'], ['venv', 'pytest', 'bandit']),
    (['--e2e'], ['venv', 'pytest', 'bandit', 'vitest', 'validators', 'rulecount', 'e2e']),
])
def test_dry_run_lists_steps(flags, steps):
    proc = _run('--dry-run', *flags)
    assert proc.returncode == 0, proc.stderr
    assert _steps(proc.stdout) == steps
    assert 'Dry run: nothing was run.' in proc.stdout


def test_dry_run_creates_nothing(tmp_path):
    venv = tmp_path / 'venv'
    out = tmp_path / 'results.md'
    proc = _run('--dry-run', '--e2e', '--out', str(out),
                env={**os.environ, 'SSV2_GATE_VENV': str(venv)})
    assert proc.returncode == 0, proc.stderr
    assert str(venv) in proc.stdout
    assert 'never 9797' in proc.stdout
    assert not venv.exists()
    assert not out.exists()


def test_dry_run_snapshot_goes_to_the_e2e_step(tmp_path):
    snap = tmp_path / 'snap.json'
    proc = _run('--dry-run', '--e2e', '--snapshot', str(snap))
    assert proc.returncode == 0, proc.stderr
    e2e = [line for line in proc.stdout.splitlines() if line.startswith('7. e2e')]
    assert e2e and 'report snapshot to {}'.format(snap) in e2e[0]
    assert '--disable-content-enrichment 1' in e2e[0]
    assert not snap.exists()


@pytest.mark.parametrize('flags', [['--bogus'], ['--quick', '--e2e'], ['--out'],
                                   ['--snapshot', 'x.json'], ['--e2e', '--snapshot']])
def test_bad_flags_exit_2(flags):
    proc = _run('--dry-run', *flags)
    assert proc.returncode == 2
    assert 'Dry run' not in proc.stdout


def test_local_gate_has_no_shellcheck_warnings():
    shellcheck = shutil.which('shellcheck')
    if shellcheck is None:
        pytest.skip('needs shellcheck')
    proc = subprocess.run([shellcheck, '-S', 'warning', GATE], capture_output=True,
                          text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout
