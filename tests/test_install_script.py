"""scripts/install.sh: --help, --dry-run prints the steps and changes nothing.

The real install runs in a clean amazonlinux:2023 container (see the PR);
shellcheck runs in tests/test_scheduler_deploy_inputs.py.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL = os.path.join(ROOT, 'scripts', 'install.sh')


def _run(tmp_path, *args):
    home = tmp_path / 'home'
    home.mkdir(exist_ok=True)
    env = {k: v for k, v in os.environ.items() if k != 'NVM_DIR'}
    env['HOME'] = str(home)
    proc = subprocess.run(['bash', INSTALL, *args], capture_output=True, text=True,
                          env=env, timeout=60)
    return proc, home


def test_help_lists_the_options(tmp_path):
    proc, _ = _run(tmp_path, '--help')
    assert proc.returncode == 0, proc.stderr
    for opt in ('--no-ui', '--build-ui', '--ui-release-url', '--venv', '--python', '--dry-run', '--help'):
        assert opt in proc.stdout


def test_unknown_option_fails(tmp_path):
    proc, _ = _run(tmp_path, '--nope')
    assert proc.returncode != 0
    assert 'unknown option: --nope' in proc.stderr


def test_dry_run_prints_every_step_and_changes_nothing(tmp_path):
    venv = tmp_path / 'venv'
    proc, home = _run(tmp_path, '--dry-run', '--python', sys.executable, '--venv', str(venv))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = proc.stdout
    steps = [
        f'+ {sys.executable} -m venv {venv}',
        f'+ {venv}/bin/python -m pip install --upgrade pip',
        f'{venv}/bin/python -m pip install -r requirements.txt',
        '/releases/latest/download/cloudscape-ui-dist.tar.gz',
        'otherwise builds the UI',
        'npm ci',
        'npm run build',
        'screener --regions ap-southeast-1',
        'eval "$(aws configure export-credentials --format env)"',
    ]
    for step in steps:
        assert step in out, step
    # Steps come in order
    assert [out.index(s) for s in steps] == sorted(out.index(s) for s in steps)
    assert not venv.exists()
    assert list(home.iterdir()) == []


def test_dry_run_no_ui_skips_node(tmp_path):
    proc, _ = _run(tmp_path, '--dry-run', '--no-ui', '--python', sys.executable,
                   '--venv', str(tmp_path / 'venv'))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert 'npm' not in proc.stdout
    assert 'nvm' not in proc.stdout
    assert 'AdminLTE' in proc.stdout


def test_screener_runs_from_the_clone_and_bashrc_line_is_added_once(tmp_path):
    # A stub venv python: -m pip / -c version checks pass, a scan prints its folder.
    venv = tmp_path / 'venv'
    (venv / 'bin').mkdir(parents=True)
    stub = venv / 'bin' / 'python'
    stub.write_text('#!/bin/sh\ncase "$1" in -m|-c) exit 0 ;; esac\npwd\n')
    stub.chmod(0o755)
    for _ in range(2):
        proc, home = _run(tmp_path, '--no-ui', '--venv', str(venv))
        assert proc.returncode == 0, proc.stdout + proc.stderr
    bashrc = (home / '.bashrc').read_text()
    assert bashrc.count('# service-screener-v2: add ~/.local/bin to PATH') == 1
    # CloudShell starts in the home folder; main.py needs the clone as its folder.
    scan = subprocess.run([str(home / '.local' / 'bin' / 'screener')], cwd=str(home),
                          capture_output=True, text=True, timeout=30)
    assert scan.returncode == 0, scan.stderr
    assert os.path.realpath(scan.stdout.strip()) == os.path.realpath(ROOT)


def test_rejects_python_older_than_313(tmp_path):
    # A stub python that is 3.12: the version check exits 1, the version is 3.12.9.
    old = tmp_path / 'python3.12'
    old.write_text('#!/bin/sh\ncase "$2" in *platform*) echo 3.12.9 ;; *) exit 1 ;; esac\n')
    old.chmod(0o755)
    for extra in (('--dry-run',), ()):
        proc, _ = _run(tmp_path, *extra, '--no-ui', '--python', str(old),
                       '--venv', str(tmp_path / 'venv'))
        assert proc.returncode != 0
        assert 'is Python 3.12.9. Service Screener needs Python 3.13 or newer' in proc.stderr
        assert not (tmp_path / 'venv').exists()


def test_dry_run_rejects_a_missing_python(tmp_path):
    proc, _ = _run(tmp_path, '--dry-run', '--python', str(tmp_path / 'no-python'),
                   '--venv', str(tmp_path / 'venv'))
    assert proc.returncode != 0
    assert 'not found' in proc.stderr
