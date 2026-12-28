"""utils/ForkResults.py: the one writer/reader of the __fork/ per-service files."""
import gc
import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import constants as _C  # noqa: E402
from utils import ForkResults  # noqa: E402

STAT = {'resources': 3, 'rules': 10, 'exceptions': 1, 'timespent': 1.5}


@pytest.fixture
def fork(tmp_path, monkeypatch):
    d = tmp_path / '__fork'
    d.mkdir()
    # Evaluator.__del__ writes error.txt to FORK_DIR: flush other tests' leftovers first
    gc.collect()
    monkeypatch.setattr(_C, 'FORK_DIR', str(d))
    return d


def test_write_then_read_round_trip(fork):
    results = {'us-east-1': {'Bucket::a': {'R1': [-1, 'x']}}}
    charts = {'us-east-1': {'c': 1}}
    ForkResults.write('s3', results, STAT, charts)

    assert sorted(os.listdir(fork)) == ['s3.charts.json', 's3.json', 's3.stat.json']
    # Same bytes as the old writer: json.dump with default separators.
    assert (fork / 's3.stat.json').read_text() == json.dumps(STAT)
    assert (fork / 's3.json').read_text() == json.dumps(results)
    assert ForkResults.read() == [('s3', {'results': results, 'stat': STAT, 'charts': charts})]


def test_explicit_fork_dir_wins_over_constant(tmp_path, fork):
    other = tmp_path / 'other'
    other.mkdir()
    ForkResults.write('ec2', {}, STAT, {}, forkDir=other)
    assert os.listdir(fork) == []
    assert ForkResults.completedServices(other) == ['ec2']
    assert ForkResults.read(str(other))[0][0] == 'ec2'


def test_read_is_sorted_whatever_listdir_returns(fork, monkeypatch):
    for svc in ('s3', 'ec2', 'iam', 'rds'):
        ForkResults.write(svc, {}, STAT, {})
    real = os.listdir
    monkeypatch.setattr(os, 'listdir', lambda p: sorted(real(p), reverse=True))
    assert [s for s, _ in ForkResults.read()] == ['ec2', 'iam', 'rds', 's3']
    assert ForkResults.completedServices() == ['ec2', 'iam', 'rds', 's3']


def test_stray_files_and_error_txt_are_ignored(fork):
    ForkResults.write('s3', {}, STAT, {})
    for name in ('error.txt', 'tail.txt', 'empty.txt', 'all.csv', _C.SESSUID_FILENAME,
                 'notes.txt', '.hidden.json', 'a.b.json', 'x.other.json', 'api.json',
                 'CustomPage.TA.s3.json', 'CustomPage.json'):
        (fork / name).write_text('not json')
    (fork / 'checkpoint').mkdir()
    (fork / 'dir.json').mkdir()

    assert [s for s, _ in ForkResults.read()] == ['s3']
    assert ForkResults.completedServices() == ['s3']


def test_missing_stat_or_charts_file_is_left_out(fork):
    (fork / 'lambda.json').write_text(json.dumps({'r': 1}))
    (fork / 'kms.stat.json').write_text(json.dumps(STAT))
    assert ForkResults.read() == [('kms', {'stat': STAT}), ('lambda', {'results': {'r': 1}})]


def test_completed_services_needs_the_results_file(fork):
    (fork / 'kms.stat.json').write_text(json.dumps(STAT))
    (fork / 'kms.charts.json').write_text('{}')
    (fork / 'sqs.json').write_text('{}')
    assert ForkResults.completedServices() == ['sqs']


def test_missing_fork_dir_reads_empty(tmp_path):
    missing = tmp_path / 'nope'
    assert ForkResults.read(missing) == []
    assert ForkResults.completedServices(missing) == []


def test_load_reads_one_service_file(fork):
    ForkResults.write('s3', {'r': 1}, STAT, {'c': 2})
    assert ForkResults.load('s3', 'stat') == STAT
    assert ForkResults.load('s3', 'results') == {'r': 1}
    assert ForkResults.load('s3', 'charts') == {'c': 2}


def test_load_missing_file_raises(fork):
    with pytest.raises(FileNotFoundError):
        ForkResults.load('s3', 'stat')


@pytest.mark.parametrize('body', ['', '{not json'])
def test_load_empty_or_corrupt_file_raises(fork, body):
    (fork / 's3.stat.json').write_text(body)
    with pytest.raises(json.JSONDecodeError):
        ForkResults.load('s3', 'stat')
