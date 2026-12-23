"""Characterization tests: pin what ScanRunner.collect_fork_results and
Screener.scanByService do TODAY, odd parts included, so the refactor PRs
(docs: research plan, PRs 3-9) can prove they changed nothing by accident.

A test here that fails after a refactor means behaviour changed. If the change
is on purpose (PR 3 sorts the __fork read, PR 9 catches all exceptions), update
the test in that PR and say so. No network, no AWS: the service class and the
CloudWatch client are stubs.
"""
import json
import os
import sys

import botocore.exceptions
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import constants as _C  # noqa: E402
from utils import ScanRunner  # noqa: E402
import Screener as screener_mod  # noqa: E402
from Screener import Screener  # noqa: E402
from utils.Config import Config  # noqa: E402


@pytest.fixture(autouse=True)
def _restoreConfig():
    cache = Config.retrieveAllCache()
    saved = dict(cache)
    yield
    cache.clear()
    cache.update(saved)


@pytest.fixture
def fork(tmp_path, monkeypatch):
    d = tmp_path / '__fork'
    d.mkdir()
    monkeypatch.setattr(_C, 'FORK_DIR', str(d))
    return d


def _write(path, obj):
    path.write_text(json.dumps(obj))


# ---------------------------------------------------------------- collect_fork_results

def _forkFixture(fork):
    _write(fork / 's3.json', {'us-east-1': {'Bucket::a': {'R1': [-1, 'x']}}})
    _write(fork / 's3.stat.json', {'resources': 3, 'rules': 10, 'exceptions': 1, 'timespent': 1.5})
    _write(fork / 's3.charts.json', {'us-east-1': {'c': 1}})
    _write(fork / 'iam.json', {'GLOBAL': {'User::u': {'R2': [1, 'ok']}}})
    _write(fork / 'iam.stat.json', {'resources': 2, 'rules': 5, 'exceptions': 0, 'timespent': 0.5})
    _write(fork / 'iam.charts.json', {})
    # Everything below is skipped by name, by prefix, as hidden, or as a folder.
    for name in ('tail.txt', 'error.txt', 'empty.txt', 'all.csv', _C.SESSUID_FILENAME, '.hidden'):
        (fork / name).write_text('not json')
    (fork / 'CustomPage.TA.s3.json').write_text('not json')
    (fork / 'checkpoint').mkdir()


def test_collect_fork_results_builds_contexts_stats_and_totals(fork):
    _forkFixture(fork)
    contexts, serviceStat = {}, {}
    scanned = {'resources': 0, 'rules': 0, 'exceptions': 0, 'timespent': 0}

    hasGlobal = ScanRunner.collect_fork_results(contexts, serviceStat, scanned)

    assert hasGlobal is True  # iam is in Config.GLOBAL_SERVICES
    assert contexts == {
        's3': {'results': {'us-east-1': {'Bucket::a': {'R1': [-1, 'x']}}},
               'charts': {'us-east-1': {'c': 1}}},
        'iam': {'results': {'GLOBAL': {'User::u': {'R2': [1, 'ok']}}}, 'charts': {}},
    }
    assert serviceStat == {'s3': 3, 'iam': 2}
    assert scanned == {'resources': 5, 'rules': 15, 'exceptions': 1, 'timespent': 2.0}


def test_collect_fork_results_no_global_service(fork):
    _write(fork / 's3.json', {})
    _write(fork / 's3.stat.json', {'resources': 0, 'rules': 0, 'exceptions': 0, 'timespent': 0})
    scanned = {'resources': 0, 'rules': 0, 'exceptions': 0, 'timespent': 0}
    assert ScanRunner.collect_fork_results({}, {}, scanned) is False


def test_collect_fork_results_reads_stat_values_by_key(fork):
    # PR 3 (was: by position, so key order won). ForkResults writes the keys in
    # this order anyway, so real scans give the same values as before.
    _write(fork / 's3.stat.json', {'timespent': 9, 'exceptions': 7, 'rules': 5, 'resources': 3})
    serviceStat = {}
    scanned = {'resources': 0, 'rules': 0, 'exceptions': 0, 'timespent': 0}
    ScanRunner.collect_fork_results({}, serviceStat, scanned)
    assert serviceStat == {'s3': 3}
    assert scanned == {'resources': 3, 'rules': 5, 'exceptions': 7, 'timespent': 9}


def test_collect_fork_results_ignores_other_files(fork):
    # PR 3 (was: any "<x>.<y>" file not on the skip list was read as a service
    # result, and a non-JSON one raised). Only the 3 service file kinds are read.
    _write(fork / 'notes.txt', {'a': 1})
    (fork / 'other.txt').write_text('not json')
    (fork / 'a.b.json').write_text('not json')
    contexts, serviceStat = {}, {}
    ScanRunner.collect_fork_results(contexts, serviceStat, {'resources': 0, 'rules': 0, 'exceptions': 0, 'timespent': 0})
    assert contexts == {} and serviceStat == {}


def test_collect_fork_results_order_is_sorted(fork, monkeypatch):
    # PR 3 (was: os.listdir order). Sorted by service whatever listdir returns.
    _forkFixture(fork)
    real = os.listdir
    monkeypatch.setattr(os, 'listdir', lambda p: sorted(real(p), reverse=True))
    contexts, serviceStat = {}, {}
    ScanRunner.collect_fork_results(contexts, serviceStat, {'resources': 0, 'rules': 0, 'exceptions': 0, 'timespent': 0})
    assert list(contexts) == ['iam', 's3']
    assert list(serviceStat) == ['iam', 's3']


# ---------------------------------------------------------------- scanByService

class _StubCloudwatch:
    def __init__(self, region):
        self.region = region

    def getClient(self):
        return 'cw-client-' + self.region


def _stubService(behaviour):
    """A service class whose advise() follows behaviour[region]: a dict of
    results, or an exception instance to raise."""
    calls = []

    class StubService:
        def __init__(self, region):
            self.region = region
            calls.append(('init', region))

        def setTags(self, tags):
            calls.append(('setTags', tags))

        def setRules(self, rules):
            calls.append(('setRules', rules))

        def advise(self):
            calls.append(('advise', self.region, Config.get('CWClient')))
            b = behaviour[self.region]
            if isinstance(b, Exception):
                raise b
            return b

        def getChart(self):
            return {'chart': self.region}

    return StubService, calls


@pytest.fixture
def scanEnv(fork, monkeypatch):
    monkeypatch.setattr(screener_mod, 'Cloudwatch', _StubCloudwatch)
    Config.retrieveAllCache().pop('ssBotoKwargs', None)
    Config.set('_SS_PARAMS', {'crossAccounts': False})
    # No CustomPage.<page>.<svc>.json files; this test pins the 3 service files.
    Config.set('disable_custom_pages', True)

    def install(behaviour):
        cls, calls = _stubService(behaviour)
        monkeypatch.setattr(Screener, 'getServiceModuleDynamically', staticmethod(lambda s: cls))
        return calls
    return install


def _resp(identifier, results):
    return {identifier: {'results': results, 'info': {'id': identifier}}}


def _read(fork, name):
    return json.loads((fork / name).read_text())


def test_scanByService_writes_results_stat_and_charts(fork, scanEnv):
    calls = scanEnv({
        'us-east-1': _resp('Bucket::a', {'R1': [-1, 'x']}),
        'ap-southeast-1': _resp('Bucket::b', {'R1': [1, 'ok']}),
    })

    Screener.scanByService('s3', ['us-east-1', 'ap-southeast-1'], [])

    assert sorted(os.listdir(fork)) == ['s3.charts.json', 's3.json', 's3.stat.json']
    assert _read(fork, 's3.json') == {
        'us-east-1': {'Bucket::a': {'R1': [-1, 'x']}},
        'ap-southeast-1': {'Bucket::b': {'R1': [1, 'ok']}},
    }
    assert _read(fork, 's3.charts.json') == {
        'us-east-1': {'chart': 'us-east-1'},
        'ap-southeast-1': {'chart': 'ap-southeast-1'},
    }
    stat = _read(fork, 's3.stat.json')
    # Key order kept byte-compatible for users of the file (read by key since PR 3).
    assert list(stat) == ['resources', 'rules', 'exceptions', 'timespent']
    # The counts come from drivers via Config('scanned_s3'); the stub adds none.
    assert {k: stat[k] for k in ('resources', 'rules', 'exceptions')} == {'resources': 0, 'rules': 0, 'exceptions': 0}
    assert stat['timespent'] >= 0
    # Empty filters: setTags not called. A CloudWatch client per region.
    assert ('advise', 'us-east-1', 'cw-client-us-east-1') in calls
    assert not any(c[0] in ('setTags', 'setRules') for c in calls)
    # The per-driver region key is cleared after each region.
    assert Config.get('regionInfo::s3') is None


def test_scanByService_global_service_scans_once_as_GLOBAL_in_us_east_1(fork, scanEnv):
    calls = scanEnv({'us-east-1': _resp('User::u', {'R2': [1, 'ok']})})
    Screener.scanByService('iam', ['ap-southeast-1', 'eu-west-1'], [])
    assert _read(fork, 'iam.json') == {'GLOBAL': {'User::u': {'R2': [1, 'ok']}}}
    assert _read(fork, 'iam.charts.json') == {'GLOBAL': {'chart': 'us-east-1'}}
    assert [c for c in calls if c[0] == 'init'] == [('init', 'us-east-1')]


def test_scanByService_passes_filters_and_rules(fork, scanEnv):
    calls = scanEnv({'us-east-1': {}})
    Screener.scanByService('s3::R1,R2', ['us-east-1'], [{'Name': 'tag:env'}])
    assert ('setTags', [{'Name': 'tag:env'}]) in calls
    assert ('setRules', 'R1,R2') in calls
    # The rules part is dropped from the file name.
    assert (fork / 's3.json').exists()


def test_scanByService_client_error_gives_empty_region_and_continues(fork, scanEnv, capsys):
    err = botocore.exceptions.ClientError(
        {'Error': {'Code': 'AccessDenied', 'Message': 'nope'}}, 'ListBuckets')
    scanEnv({'us-east-1': err, 'ap-southeast-1': _resp('Bucket::b', {'R1': [1, 'ok']})})

    Screener.scanByService('s3', ['us-east-1', 'ap-southeast-1'], [])

    assert _read(fork, 's3.json') == {'us-east-1': {}, 'ap-southeast-1': {'Bucket::b': {'R1': [1, 'ok']}}}
    # No chart for the failed region.
    assert _read(fork, 's3.charts.json') == {'ap-southeast-1': {'chart': 'ap-southeast-1'}}
    out = capsys.readouterr().out
    assert 'Screener.py error: AccessDenied, nope' in out
    assert 'Screener.py isCrossAccounts: False' in out


def test_scanByService_endpoint_error_gives_empty_region(fork, scanEnv):
    err = botocore.exceptions.EndpointConnectionError(endpoint_url='https://x')
    scanEnv({'us-east-1': err})
    Screener.scanByService('s3', ['us-east-1'], [])
    assert _read(fork, 's3.json') == {'us-east-1': {}}
    assert _read(fork, 's3.charts.json') == {}


def test_scanByService_other_exception_propagates_and_writes_nothing(fork, scanEnv):
    # Today: only ClientError and EndpointConnectionError are caught. Any other
    # error leaves the worker, so pool.starmap in main() raises and the whole
    # scan stops. PR 9 will catch it and write error.txt instead.
    scanEnv({'us-east-1': _resp('Bucket::a', {'R1': [1, 'ok']}), 'ap-southeast-1': ValueError('boom')})
    with pytest.raises(ValueError, match='boom'):
        Screener.scanByService('s3', ['us-east-1', 'ap-southeast-1'], [])
    assert os.listdir(fork) == []


def test_scanByService_empty_rules_part_still_calls_setRules(fork, scanEnv):
    # 's3::' splits to ['s3', '']; '' != [] so setRules('') runs today.
    calls = scanEnv({'us-east-1': {}})
    Screener.scanByService('s3::', ['us-east-1'], [])
    assert ('setRules', '') in calls
