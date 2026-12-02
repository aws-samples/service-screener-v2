"""main.py must be importable without running a scan, and must use fork on Linux.

Python 3.14 made forkserver the Linux default. Without the __main__ guard and the
fork context, Pool() in main.py crashed before any scan ran.
"""
import os
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_import_main_does_not_run_the_scan():
    # Importing must only define names; a scan would parse argv and exit.
    proc = subprocess.run(
        [sys.executable, '-c', 'import main; assert callable(main.main); print("ok")'],
        cwd=REPO, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().endswith('ok')


@pytest.mark.skipif(sys.platform != 'linux', reason='fork context is Linux-only here')
def test_pool_uses_fork_context_on_linux():
    sys.path.insert(0, REPO)
    import main  # noqa: E402
    # get_context(...).Pool is a bound method; check the context it is bound to.
    assert main.Pool.__self__.get_start_method() == 'fork'
