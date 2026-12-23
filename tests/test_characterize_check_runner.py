"""Characterization tests: pin what CheckRunner.run does TODAY, so PR 5 (CheckRunner
reuses Screener's per-region scan step) can prove it changed nothing.

Callers of CheckRunner.run: run_check.py, tests/emulator/conftest.py,
tests/emulator/test_perf_budget.py. No network, no AWS: the boto session, the
CloudWatch client and the service module are stubs.
"""
import os
import sys
import types

import botocore.exceptions
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import constants as _C  # noqa: E402
from utils.CheckRunner import CheckRunner  # noqa: E402
from utils.Config import Config  # noqa: E402


@pytest.fixture(autouse=True)
def _restoreConfig():
    cache = Config.retrieveAllCache()
    saved = dict(cache)
    yield
    cache.clear()
    cache.update(saved)


class _StubClient:
    def __init__(self, name, region):
        self.name, self.region = name, region
        self.meta = types.SimpleNamespace(endpoint_url='https://127.0.0.1:1')

    def get_caller_identity(self):
        return {'Account': '123456789012'}


class _StubSession:
    def client(self, name, config=None):
        return _StubClient(name, getattr(config, 'region_name', None))


def _install(monkeypatch, service, behaviour):
    """Put a fake services.<service>.<Service> module in sys.modules. Its service
    class records calls; advise() follows behaviour: a dict, None, an exception,
    or a callable run inside advise()."""
    modname = 'services.{0}.{1}'.format(service, service.title())
    mod = types.ModuleType(modname)
    calls = []

    class Driver:
        def _checkFoo(self):
            pass

    class Svc:
        def __init__(self, region):
            calls.append(('init', region))

        def setTags(self, tags):
            calls.append(('setTags', tags))

        def setRules(self, rules):
            calls.append(('setRules', rules))

        def advise(self):
            cw = Config.get('CWClient')
            calls.append(('advise', {
                'cw': (cw.name, cw.region),
                'regionInfo': Config.get(Config.getDriversClassPrefix(service)),
                'regions': Config.get('REGIONS_SELECTED'),
                'sts': Config.get('stsInfo'),
                'crossAccounts': Config.get('_SS_PARAMS')['crossAccounts'],
                'scanned': Config.get('scanned_' + service),
                'forkDir': _C.FORK_DIR,
            }))
            b = behaviour
            if isinstance(b, Exception):
                raise b
            if callable(b):
                return b()
            return b

        def getChart(self):
            return {}

    for cls in (Driver, Svc):
        cls.__module__ = modname
    Svc.__name__ = service.title()
    mod.Driver, mod.Svc = Driver, Svc
    setattr(mod, service.title(), Svc)
    monkeypatch.setitem(sys.modules, modname, mod)
    return calls


def _resp():
    return {
        'Bucket::a': {'results': {'KeyA': [-1, 'bad'], 'KeyB': [1, 'ok']}, 'info': {}},
        'Bucket::b': {'results': {'KeyB': [-1, 'bad']}, 'info': {}},
    }


def _run(service, **kw):
    return CheckRunner.run(service, session=_StubSession(), **kw)


def _advise(calls):
    return [c[1] for c in calls if c[0] == 'advise'][0]


def test_result_key_runs_every_check_and_keeps_only_that_key(monkeypatch):
    calls = _install(monkeypatch, 'zzstub', _resp())
    res = _run('ZZSTUB', check='KeyA', region='eu-west-1')
    assert [c for c in calls if c[0] != 'advise'] == [('init', 'eu-west-1')]
    assert res.results == {'Bucket::a': {'KeyA': [-1, 'bad']}, 'Bucket::b': {}}
    assert (res.service, res.region, res.check, res.errors) == ('zzstub', 'eu-west-1', 'KeyA', [])
    assert res.flagged() == ['Bucket::a']


def test_method_name_sets_rules_and_keeps_every_key_it_returned(monkeypatch):
    calls = _install(monkeypatch, 'zzstub', _resp())
    res = _run('zzstub', check='Foo')
    assert ('setRules', 'Foo') in calls
    assert res.results == {k: v['results'] for k, v in _resp().items()}


def test_no_check_returns_all_results(monkeypatch):
    calls = _install(monkeypatch, 'zzstub', _resp())
    res = _run('zzstub')
    assert not any(c[0] in ('setRules', 'setTags') for c in calls)
    assert res.results == {k: v['results'] for k, v in _resp().items()}


def test_resource_filters_by_substring(monkeypatch):
    _install(monkeypatch, 'zzstub', _resp())
    assert list(_run('zzstub', resource='::b').results) == ['Bucket::b']


def test_config_seen_by_advise(monkeypatch):
    calls = _install(monkeypatch, 'zzstub', {})
    _run('zzstub', region='ap-southeast-1')
    seen = _advise(calls)
    assert seen['cw'] == ('cloudwatch', 'ap-southeast-1')
    assert seen['regionInfo'] == 'ap-southeast-1'
    assert seen['regions'] == ['ap-southeast-1']
    assert seen['sts'] == {'Account': '123456789012'}
    assert seen['crossAccounts'] is False
    assert seen['scanned'] == {'resources': 0, 'rules': 0, 'exceptions': 0, 'timespent': 0}
    assert seen['forkDir'] != _C.FORK_DIR and 'ss-check-' in seen['forkDir']


def test_global_service_runs_in_us_east_1(monkeypatch):
    calls = _install(monkeypatch, 'iam', {})
    res = _run('iam', region='ap-southeast-1')
    assert ('init', 'us-east-1') in calls
    assert _advise(calls)['cw'] == ('cloudwatch', 'us-east-1')
    assert _advise(calls)['regionInfo'] == 'us-east-1'
    # REGIONS_SELECTED keeps the asked region; the result reports the scan region.
    assert _advise(calls)['regions'] == ['ap-southeast-1']
    assert res.region == 'us-east-1'


def test_advise_none_or_odd_values_give_empty_results(monkeypatch):
    _install(monkeypatch, 'zzstub', None)
    assert _run('zzstub').results == {}
    _install(monkeypatch, 'zzstub', {'x': 'not-a-dict'})
    assert _run('zzstub').results == {'x': {}}


def test_errors_come_from_error_txt_and_fork_dir_is_removed(monkeypatch):
    seen = {}

    def advise():
        seen['dir'] = _C.FORK_DIR
        with open(os.path.join(_C.FORK_DIR, 'error.txt'), 'w') as f:
            f.write('first\n\nsecond\n\n')
        return {}

    _install(monkeypatch, 'zzstub', advise)
    before = _C.FORK_DIR
    res = _run('zzstub')
    assert res.errors == ['first', 'second']
    assert _C.FORK_DIR == before
    assert not os.path.exists(seen['dir'])


def test_client_error_propagates_and_state_is_restored(monkeypatch):
    from utils.Checkpoint import Checkpoint
    err = botocore.exceptions.ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'no'}}, 'List')
    _install(monkeypatch, 'zzstub', err)
    before = (_C.FORK_DIR, _C.API_JSON, Checkpoint.CHECKPOINT_DIR, Checkpoint.MANIFEST_PATH)
    with pytest.raises(botocore.exceptions.ClientError):
        _run('zzstub')
    assert (_C.FORK_DIR, _C.API_JSON, Checkpoint.CHECKPOINT_DIR, Checkpoint.MANIFEST_PATH) == before


def test_unknown_check_sets_no_rules_and_gives_empty_results(monkeypatch):
    calls = _install(monkeypatch, 'zzstub', _resp())
    res = _run('zzstub', check='NoSuchKey')
    assert not any(c[0] == 'setRules' for c in calls)
    assert res.results == {'Bucket::a': {}, 'Bucket::b': {}}


def test_method_name_match_is_case_insensitive(monkeypatch):
    calls = _install(monkeypatch, 'zzstub', _resp())
    _run('zzstub', check='fOO')
    assert ('setRules', 'fOO') in calls


def test_unknown_service_raises_module_not_found():
    with pytest.raises(ModuleNotFoundError):
        _run('nosuchservicezz')


def test_service_constructor_error_propagates(monkeypatch):
    _install(monkeypatch, 'zzstub', {})
    mod = sys.modules['services.zzstub.Zzstub']

    class Broken(mod.Zzstub):
        def __init__(self, region):
            raise RuntimeError('ctor')

    Broken.__module__ = mod.__name__
    monkeypatch.setattr(mod, 'Zzstub', Broken)
    with pytest.raises(RuntimeError, match='ctor'):
        _run('zzstub')


def test_check_runner_uses_the_full_scan_setup(monkeypatch):
    # PR 5: CheckRunner builds the service with Screener.prepareServiceRegion,
    # the same step Screener.scanByService runs per region.
    from Screener import Screener
    _install(monkeypatch, 'iam', {})
    seen = []
    real = Screener.prepareServiceRegion
    monkeypatch.setattr(Screener, 'prepareServiceRegion',
                        staticmethod(lambda *a: seen.append(a) or real(*a)))
    _run('iam', check='Foo', region='eu-west-1')
    assert seen == [('iam', 'GLOBAL', [], 'Foo')]
