"""Characterization tests: the two api-full.json builders as they are TODAY.

OutputGenerator._generate_legacy is the normal path. Screener.generateScreenerOutput
is the fallback main() calls when OutputGenerator.generate raises. They have
drifted; these tests pin the difference so PR 8 (one builder) changes it on
purpose only. Everything is written under tmp_path; no network, no AWS
(Trusted Advisor data is stubbed out).
"""
import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import constants as _C  # noqa: E402
from Screener import Screener  # noqa: E402
from utils.Config import Config  # noqa: E402
from utils.OutputGenerator import OutputGenerator  # noqa: E402

ACCOUNT = '111122223333'
CONTEXTS = {
    's3': {
        'results': {'us-east-1': {'Bucket::demo': {'ServerSideEncrypted': [-1, 'off'],
                                                   'PublicAccessBlock': [1, 'on']}}},
        'charts': {},
    },
}
STAT = {'resources': 1, 'rules': 2, 'exceptions': 0, 'timespent': 0.25}
CUSTOM_PAGE_KEYS = {'customPage_findings', 'customPage_ta', 'customPage_coh', 'customPage_modernize'}
FALLBACK_CUSTOM_KEYS = {'customPage_findings', 'customPage_modernize'}


@pytest.fixture(autouse=True)
def _restoreConfig():
    cache = Config.retrieveAllCache()
    saved = dict(cache)
    yield
    cache.clear()
    cache.update(saved)


@pytest.fixture
def env(tmp_path, monkeypatch):
    out = tmp_path / 'adminlte' / 'aws' / ACCOUNT
    out.mkdir(parents=True)
    fork = tmp_path / '__fork'
    fork.mkdir()
    (fork / 's3.stat.json').write_text(json.dumps(STAT))
    monkeypatch.setattr(_C, 'FORK_DIR', str(fork))
    Config.set('HTML_ACCOUNT_FOLDER_FULLPATH', str(out))
    Config.set('HTML_ACCOUNT_FOLDER_PATH', str(out))
    Config.set('stsInfo', {'Account': ACCOUNT, 'Arn': 'arn:aws:iam::{}:user/t'.format(ACCOUNT), 'UserId': 'u'})
    # ztestmode '1' makes the fallback skip CustomPage.buildPage (TA/COH calls).
    Config.set('_SS_PARAMS', {'regions': 'us-east-1', 'services': 's3', 'ztestmode': '1',
                              'suppress_file': None, 'scan_groups': None})
    Config.set('SCREENER-SUMMARY', {'resources': 1, 'rules': 2, 'exceptions': 0, 'timespent': 0.25})
    Config.set('ListOfAccounts', [ACCOUNT])
    # main() sets these before output: serviceStat and the region list.
    Config.set('cli_services', {'s3': 1})
    Config.set('cli_regions', ['us-east-1'])
    Config.set('cli_frameworks', [])
    Config.set('disable_custom_pages', False)
    Config.set('custom_page_data', {})
    ta = []
    monkeypatch.setattr(Screener, 'generateTAData', staticmethod(lambda folder: ta.append(folder)))
    return out, ta


def _legacy(regions):
    gen = OutputGenerator()
    gen.contexts = CONTEXTS
    gen.regions = regions
    gen.account_id = ACCOUNT
    gen.html_folder = Config.get('HTML_ACCOUNT_FOLDER_FULLPATH')
    gen._generate_legacy()


def test_generate_legacy_api_full_keys(env):
    out, ta = env
    _legacy(['us-east-1'])

    api = json.loads((out / 'api-full.json').read_text())
    assert set(api) == {'s3', '__metadata'} | CUSTOM_PAGE_KEYS
    assert set(api['s3']) == {'summary', 'detail', 'stats'}
    # stats is the stat file plus 'suppressed'; no 'checksCount' on this path.
    assert api['s3']['stats'] == {**STAT, 'suppressed': 0}
    assert api['__metadata'] == {
        'accountId': ACCOUNT, 'regions': ['us-east-1'], 'scanGroups': [],
        'suppressions': {'serviceLevelSuppressions': [], 'resourceSuppressions': []},
    }
    assert set(api['s3']['summary']) == {'ServerSideEncrypted'}
    assert ta == [str(out)]
    for f in ('s3.html', 'index.html', 'workItem.xlsx'):
        assert (out / f).exists(), f


def test_generate_legacy_without_stat_file_uses_zero_stats(env, monkeypatch):
    out, _ta = env
    # Reporter itself needs the stat file, so hide it from the exists() check only.
    statPath = os.path.join(_C.FORK_DIR, 's3.stat.json')
    realExists = os.path.exists
    monkeypatch.setattr(os.path, 'exists', lambda p: False if p == statPath else realExists(p))
    _legacy(['us-east-1'])
    api = json.loads((out / 'api-full.json').read_text())
    assert api['s3']['stats'] == {'resources': 0, 'rules': 0, 'exceptions': 0, 'timespent': 0, 'suppressed': 0}


def test_generate_legacy_disabled_custom_pages_keys(env):
    out, ta = env
    Config.set('disable_custom_pages', True)
    _legacy(['us-east-1'])
    api = json.loads((out / 'api-full.json').read_text())
    assert set(api) == {'s3', '__metadata'} | CUSTOM_PAGE_KEYS
    assert api['customPage_ta'] == {'error': 'CustomPage processing disabled', 'pillars': {}}
    assert ta == []  # TA data skipped


def test_fallback_generateScreenerOutput_api_full_keys(env):
    out, ta = env
    regions = ['us-east-1']

    Screener.generateScreenerOutput(CONTEXTS, True, regions, False)

    api = json.loads((out / 'api-full.json').read_text())
    # Known drift from _generate_legacy: no '__metadata', no 'framework_*'.
    assert '__metadata' not in api
    assert not any(k.startswith('framework_') for k in api)
    assert 's3' in api
    assert set(api['s3']) == {'summary', 'detail', 'stats'}
    # Known drift: the fallback adds 'checksCount' (from info.json) to stats.
    assert set(api['s3']['stats']) == set(STAT) | {'suppressed', 'checksCount'}
    assert api['s3']['stats']['checksCount'] > 0
    # The other top-level keys come from Screener.generateBasicCustomPageData,
    # not from OutputGenerator._add_custompage_data.
    assert set(api) == {'s3'} | FALLBACK_CUSTOM_KEYS
    # hasGlobal=True appends 'GLOBAL' to the caller's regions list in place.
    assert regions == ['us-east-1', 'GLOBAL']
    assert ta == [str(out)]
    assert json.loads((out / 'api-raw.json').read_text()) == CONTEXTS


def test_fallback_and_legacy_service_entries_match_except_stats(env):
    out, _ta = env
    _legacy(['us-east-1'])
    legacy = json.loads((out / 'api-full.json').read_text())
    Screener.generateScreenerOutput(CONTEXTS, False, ['us-east-1'], False)
    fallback = json.loads((out / 'api-full.json').read_text())
    assert legacy['s3']['summary'] == fallback['s3']['summary']
    assert legacy['s3']['detail'] == fallback['s3']['detail']
    fb = dict(fallback['s3']['stats'])
    fb.pop('checksCount')
    assert fb == legacy['s3']['stats']


def test_framework_data_only_on_the_legacy_path(env):
    out, _ta = env
    Config.set('cli_frameworks', ['MSR'])
    gen = OutputGenerator()
    gen.contexts, gen.regions, gen.account_id = CONTEXTS, ['us-east-1'], ACCOUNT
    gen.html_folder = str(out)
    gen.frameworks = ['MSR']
    gen._generate_legacy()
    legacy = json.loads((out / 'api-full.json').read_text())
    # No `details`: its HTML rows are only for the AdminLTE page (MSR.html).
    assert set(legacy['framework_MSR']) == {'metadata', 'summary', 'controls'}
    with open(os.path.join(os.path.dirname(__file__), '..', 'frameworks', 'MSR', 'map.json')) as f:
        msr_map = json.load(f)['mapping']
    assert len(legacy['framework_MSR']['controls']) == sum(len(s) for s in msr_map.values())
    assert (out / 'MSR.html').exists()

    Screener.generateScreenerOutput(CONTEXTS, False, ['us-east-1'], False)
    fallback = json.loads((out / 'api-full.json').read_text())
    # The fallback still builds the MSR page but puts no framework data in the JSON.
    assert 'framework_MSR' not in fallback


@pytest.mark.parametrize('ztestmode, built', [
    ('1', False), ('yes', False), ('true', False), (True, False), (1, False),
    (False, True), (None, True), ('0', True),
])
def test_fallback_ztestmode_skips_custom_page_build(env, monkeypatch, ztestmode, built):
    # PR 4: the fallback used `== '1'`, so --ztestmode yes/true still built the page.
    from utils.CustomPage.CustomPage import CustomPage
    calls = []
    monkeypatch.setattr(CustomPage, 'buildPage', lambda self: calls.append(1))
    Config.get('_SS_PARAMS')['ztestmode'] = ztestmode
    Screener.generateScreenerOutput(CONTEXTS, False, ['us-east-1'], False)
    assert bool(calls) is built
