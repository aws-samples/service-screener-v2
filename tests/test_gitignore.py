"""New test files must not be hidden by the `test*` scratch rule in .gitignore."""
import os
import shutil
import subprocess

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def _ignored(path):
    r = subprocess.run(['git', 'check-ignore', '--no-index', '-q', path], cwd=ROOT)
    return r.returncode == 0


@pytest.mark.skipif(not shutil.which('git') or not os.path.exists(os.path.join(ROOT, '.git')),
                    reason='needs a git checkout')
def test_new_test_files_are_not_ignored():
    for path in ('tests/test_new_check.py', 'tests/emulator/test_emu_new.py',
                 'utils/ContentEnrichment/tests/test_new.py'):
        assert not _ignored(path), path
    assert _ignored('testscratch.txt')
    assert _ignored('tests/__pycache__/x.pyc')
