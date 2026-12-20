"""scripts/report-snapshot.py: the normaliser makes two runs of the same scan
compare equal, and --compare reports a real difference with exit 1."""
import importlib.util
import json
import os
import subprocess
import sys
import zipfile

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
SCRIPT = os.path.join(ROOT, 'scripts', 'report-snapshot.py')
_spec = importlib.util.spec_from_file_location('report_snapshot', SCRIPT)
rs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rs)

ACCT = '123456789012'


def _run(*args):
    return subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize('raw, want', [
    ('2026-12-19T03:41:10.123+00:00', '{TIME}'),
    ('at 2026-12-19 03:41:10', 'at {TIME}'),
    ('Bucket::ss-test-s3-no-logging-1797651836', 'Bucket::ss-test-s3-no-logging-{EPOCH}'),
    ('rds-sim-events-20261219-034838', 'rds-sim-events-{DATE}'),
    ('ss-test-sns-fifo-20261219', 'ss-test-sns-fifo-{DATE}'),
    ('stack ssv2-1a2b3c4d5e', 'stack ssv2-{RANDOM}'),
    ('Bucket::eks-sim-fl-1797651836-15390', 'Bucket::eks-sim-fl-{EPOCH}-{RANDOM}'),
    ('ssTestMemory_20261219_052008', 'ssTestMemory_{DATE}'),
    ('(ssv2-pg-os-7254.auth.<region>.amazoncognito.com)', '(ssv2-pg-os-{RANDOM}.auth.<region>.amazoncognito.com)'),
    ("Parameter 'CFN-TestParameter-iPghJkm1e0YT'", "Parameter 'CFN-TestParameter-{CFNID}'"),
    ('Log::/aws/bedrock-agentcore/runtimes/ssv2_pg_bad_jwt_rt-s6ed2x9unq-DEFAULT',
     'Log::/aws/bedrock-agentcore/runtimes/ssv2_pg_bad_jwt_rt-{RTID}-DEFAULT'),
    ('EC2::i-01ac4e436676281c6', 'EC2::i-{ID}'),
    ('key mrk-4fa0aa8ca351484b8860b5c3c3049dc6', 'key mrk-{ID}'),
    ('Cloudfront::E60DF9NUDH2WV2', 'Cloudfront::{CFID}'),
    ('Bucket::ss-test-s3-ty9py5p9g8r4zmnzmy5vbkzswtgoj4xr', 'Bucket::ss-test-s3-{RANDOM}'),
    ('key/3bc7faee-d463-45be-ae27-8a9fd0fa791c', 'key/{UUID}'),
    ('sha ' + 'ab' * 32, 'sha {SHA256}'),
    ('https://127.0.0.1:36349/x', 'https://127.0.0.1:{PORT}/x'),
    ('Port 34793', 'Port {PORT}'),
    ('arn:aws:iam::' + ACCT + ':role/r', 'arn:aws:iam::{ACCOUNT0}:role/r'),
])
def test_scrubs_volatile_text(raw, want):
    assert rs.normalise(raw, [ACCT]) == want


@pytest.mark.parametrize('stable', [
    'Port 3306', 'Port 5432', 'ENCRYPTIONTYPES', 'Update topic policies to Version 2012-10-17',
    'standard support ended 2026-07-31', 'us-east-1', 'Bucket::my-logs',
])
def test_keeps_stable_text(stable):
    assert rs.normalise(stable, [ACCT]) == stable


def test_volatile_keys_and_number_series():
    doc = {'s3': {'stats': {'resources': 3, 'timespent': 1.234}, 'chart': [3, 1, 2]}}
    assert rs.normalise(doc) == {'s3': {'stats': {'resources': 3, 'timespent': '{VOLATILE}'},
                                        'chart': [3, 1, 2]}}


def test_message_worked_out_from_a_random_name_keeps_status_only():
    raw = {'UnpredictableBucketNames': [-1, 'Predictable: sequential numbers, common word: test']}
    full = {'UnpredictableBucketNames': {'criticality': 'I', 'value': 'Predictable: common word: test'}}
    assert rs.normalise(raw) == {'UnpredictableBucketNames': [-1, 'Predictable: {FROM-NAME}']}
    assert rs.normalise(full) == {'UnpredictableBucketNames': {'criticality': 'I', 'value': 'Predictable: {FROM-NAME}'}}
    # A pass, and every other check, keep their message.
    assert rs.normalise({'UnpredictableBucketNames': [1, 'Unpredictable']}) == {'UnpredictableBucketNames': [1, 'Unpredictable']}
    assert rs.normalise({'Other': [-1, 'Predictable: x']}) == {'Other': [-1, 'Predictable: x']}


def test_status_pairs_keep_order_and_name_lists_are_sorted():
    assert rs.normalise({'R1': [-1, 'off']}) == {'R1': [-1, 'off']}
    assert rs.normalise(['b', 'a']) == ['a', 'b']
    assert rs.normalise([{'id': 2}, {'id': 1}]) == [{'id': 1}, {'id': 2}]


def test_colliding_keys_are_kept_and_ordered_by_content():
    a = {'EC2::i-01ac4e436676281c6': {'R': [1, 'ok']}, 'EC2::i-01ac4e140a61b4715': {'R': [-1, 'no']}}
    b = {'EC2::i-0ffffffffffffffff': {'R': [1, 'ok']}, 'EC2::i-00000000000000000': {'R': [-1, 'no']}}
    na, nb = rs.normalise(a), rs.normalise(b)
    assert na == nb
    assert set(na) == {'EC2::i-{ID}', 'EC2::i-{ID}#2'}


def test_lists_inside_strings():
    one = 'Fail</b>Bucket::x-1797651836, Bucket::a-1797651836</li>'
    two = 'Fail</b>Bucket::a-1797652362, Bucket::x-1797652362</li>'
    assert rs.normalise(one) == rs.normalise(two) == 'Fail</b>Bucket::a-{EPOCH}, Bucket::x-{EPOCH}</li>'
    # No placeholder: the text is left as it is.
    assert rs.normalise('missing: MFA, IP restriction') == 'missing: MFA, IP restriction'
    # A list cut short keeps only its size; the text before it stays.
    assert rs.normalise('3 of 9: t-1797651836, s-1797651836, r-1797651836 ...') == '3 of 9: {3 ITEMS} ...'
    # So a change in the real count still shows.
    assert rs.normalise('3 of 10: t-1797651836, s-1797651836, r-1797651836 ...') == '3 of 10: {3 ITEMS} ...'
    # The "(+N more)" form is a cut list too.
    assert rs.normalise('6 of 6 pool(s) unprotected: p-20261219, q-20261219 (+4 more)') == \
        '6 of 6 pool(s) unprotected: {2 ITEMS} (+4 more)'
    # The text before a list does not sort in with the names.
    assert rs.normalise('Fail: b-1797651836, a-1797651836') == 'Fail: a-{EPOCH}, b-{EPOCH}'


def _report(tmp_path, name, acct, raw, full, extra=()):
    z = tmp_path / name
    with zipfile.ZipFile(z, 'w') as f:
        f.writestr(f'aws/{acct}/api-raw.json', json.dumps(raw))
        f.writestr(f'aws/{acct}/api-full.json', json.dumps(full))
        f.writestr(f'aws/{acct}/index.html', '<html></html>')
        for e in extra:
            f.writestr(e, 'x')
    return z


def test_snapshot_of_zip_and_folder(tmp_path):
    raw = {'s3': {'results': {'us-east-1': {'Bucket::b-1797651836': {'R': [1, 'ok']}}}}}
    full = {'__metadata': {'accountId': ACCT}, 's3': {'stats': {'timespent': 2}}}
    z = _report(tmp_path, 'output.zip', ACCT, raw, full, ['aws/res/app.js'])
    snap = rs.snapshot(str(z))
    assert snap['files'] == ['aws/res/app.js', 'aws/{ACCOUNT0}/api-full.json',
                             'aws/{ACCOUNT0}/api-raw.json', 'aws/{ACCOUNT0}/index.html']
    assert snap['reports']['aws/{ACCOUNT0}/api-full.json'] == {
        '__metadata': {'accountId': '{ACCOUNT0}'}, 's3': {'stats': {'timespent': '{VOLATILE}'}}}
    assert list(snap['reports']['aws/{ACCOUNT0}/api-raw.json']['s3']['results']['us-east-1']) == ['Bucket::b-{EPOCH}']

    folder = tmp_path / 'adminlte'
    zipfile.ZipFile(z).extractall(folder)
    assert rs.snapshot(str(folder)) == snap


def test_cli_two_runs_equal_then_a_real_change_differs(tmp_path):
    a = _report(tmp_path, 'a.zip', ACCT, {'s3': {'Bucket::b-1797651836': [1, 'ok']}}, {'t': {'timespent': 1}})
    b = _report(tmp_path, 'b.zip', '210987654321', {'s3': {'Bucket::b-1797652362': [1, 'ok']}}, {'t': {'timespent': 9}})
    c = _report(tmp_path, 'c.zip', ACCT, {'s3': {'Bucket::b-1797651836': [-1, 'off']}}, {'t': {'timespent': 1}})
    for src in ('a', 'b', 'c'):
        proc = _run(str(tmp_path / f'{src}.zip'), '--out', str(tmp_path / f'{src}.json'))
        assert proc.returncode == 0, proc.stderr

    same = _run('--compare', str(tmp_path / 'a.json'), str(tmp_path / 'b.json'))
    assert same.returncode == 0
    assert 'Snapshots are equal.' in same.stdout

    diff = _run('--compare', str(tmp_path / 'a.json'), str(tmp_path / 'c.json'))
    assert diff.returncode == 1
    assert '\n-     "ok"\n' in diff.stdout and '\n+     "off"\n' in diff.stdout
    assert 'Snapshots differ: 4 changed line(s).' in diff.stdout


@pytest.mark.parametrize('args', [[], ['--compare', 'a'], ['x.zip', '--compare', 'a', 'b']])
def test_cli_usage_errors_exit_2(args):
    assert _run(*args).returncode == 2


def test_cli_bad_source_exits_2(tmp_path):
    (tmp_path / 'empty').mkdir()
    for src in (tmp_path / 'missing.zip', tmp_path / 'empty'):
        proc = _run(str(src))
        assert proc.returncode == 2
        assert proc.stderr.startswith('report-snapshot: ')


@pytest.mark.parametrize('key', ['cloudtrailThreatPrivilegeEscalation', 'cloudtrailThreatEnumeration',
                                 'cloudtrailThreatLlmJacking'])
def test_cloudtrail_threat_sample_count_is_normalised_status_kept(key):
    # The sample is cut by a time budget: 400 events in one run, 450 in the next.
    a = {key: [0, 'None flagged in the 400 most recent event(s) of the last 24h (sample only)']}
    b = {key: [0, 'None flagged in the 450 most recent event(s) of the last 24h (sample only)']}
    want = {key: [0, 'None flagged in the {SAMPLED} most recent event(s) of the last 24h (sample only)']}
    assert rs.normalise(a) == rs.normalise(b) == want
    full = {key: {'criticality': 'I', 'value': 'Sampling stopped early (throttled) after 37 event(s); none flagged in the sample'}}
    assert rs.normalise(full) == {key: {'criticality': 'I', 'value':
                                        'Sampling stopped early (throttled) after {SAMPLED} event(s); none flagged in the sample'}}
    # The status still shows: a pass and a sample-only result differ.
    assert rs.normalise({key: [1, 'None flagged in 12 event(s) of the last 24h']}) == \
        {key: [1, 'None flagged in {SAMPLED} event(s) of the last 24h']}
    # Other checks keep their counts.
    assert rs.normalise({'Other': [0, 'None flagged in 400 event(s)']}) == {'Other': [0, 'None flagged in 400 event(s)']}
