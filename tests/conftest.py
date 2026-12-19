"""Keep the test run out of the repo's __fork/ folder.

Drivers that tests build write __fork/error.txt from Evaluator.__del__ (and
Service writes all.csv) whenever that folder exists. main.py moves an old
error.txt into the next report, so a test run must not leave one behind.
Tests that need a fork folder still monkeypatch FORK_DIR to their own tmp_path.
"""
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import constants as _C  # noqa: E402


@pytest.fixture(scope='session', autouse=True)
def _forkDirOutsideRepo(tmp_path_factory):
    _C.FORK_DIR = str(tmp_path_factory.mktemp('fork'))
    # Not restored on purpose: Evaluator.__del__ also runs when the interpreter
    # exits, after every fixture is torn down.
    yield
