"""services/Reporter.py reads <svc>.stat.json from __fork/ through utils/ForkResults."""
import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import constants as _C  # noqa: E402
from services.Reporter import Reporter  # noqa: E402

STAT = {'resources': 3, 'rules': 10, 'exceptions': 1, 'timespent': 1.5}


@pytest.fixture
def fork(tmp_path, monkeypatch):
    d = tmp_path / '__fork'
    d.mkdir()
    monkeypatch.setattr(_C, 'FORK_DIR', str(d))
    return d


def _reporter(service):
    # Skip __init__: it also loads the service's reporter.json.
    r = Reporter.__new__(Reporter)
    r.service = service
    return r


def test_stat_file_read_and_checks_count_added(fork):
    (fork / 's3.stat.json').write_text(json.dumps(STAT))
    with open(os.path.join(_C.ROOT_DIR, 'info.json')) as f:
        expected = json.load(f)['s3']
    r = _reporter('s3')
    r.acquireStatInfo()
    assert r.stats == {**STAT, 'checksCount': expected}


def test_service_not_in_info_json_gets_zero_checks(fork):
    (fork / 'nosuchsvc.stat.json').write_text(json.dumps(STAT))
    r = _reporter('nosuchsvc')
    r.acquireStatInfo()
    assert r.stats['checksCount'] == 0


def test_missing_stat_file_raises(fork):
    with pytest.raises(FileNotFoundError):
        _reporter('s3').acquireStatInfo()


@pytest.mark.parametrize('body', ['', '{"resources": 3'])
def test_empty_or_corrupt_stat_file_raises(fork, body):
    (fork / 's3.stat.json').write_text(body)
    with pytest.raises(json.JSONDecodeError):
        _reporter('s3').acquireStatInfo()
