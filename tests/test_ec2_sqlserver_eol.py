"""SQLServerEOL / WindowsOS* type-safety regression tests (found by the Modernize e2e).

On main the SQL EOL threshold was either the int 2012 (endoflife.date down)
or a version string such as '13.0' (endoflife.date up, cycle field), while the
AMI-derived version is a str such as '2016'. int >= str raised TypeError and
'13.0' >= '2016' compared as text, so the check never fired.
"""
import os
import sys
from datetime import date
from unittest.mock import MagicMock, patch

import pytest
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import utils.Config as ConfigMod  # noqa: E402
from utils.Config import Config  # noqa: E402
from services.ec2.drivers.Ec2Instance import Ec2Instance  # noqa: E402
from services.ec2 import Ec2 as Ec2Mod  # noqa: E402

TODAY = date(2026, 12, 17)

# Trimmed copy of https://endoflife.date/api/mssqlserver.json (2026-12): the
# 'cycle' field is the engine version, the year is only in 'releaseLabel'.
SQL_API = [
    {"cycle": "17.0", "releaseLabel": "2025", "eol": "2036-01-06"},
    {"cycle": "16.0", "releaseLabel": "2022 '__CODENAME__'", "eol": "2033-01-11"},
    {"cycle": "13.0-sp3", "releaseLabel": "2016 SP3", "eol": "2026-07-14"},
    {"cycle": "15.0", "releaseLabel": "2019 '__CODENAME__'", "eol": "2030-01-08"},
    {"cycle": "12.0-sp3", "releaseLabel": "2014 '__CODENAME__' SP3", "eol": "2024-07-09"},
    {"cycle": "13.0-sp2", "releaseLabel": "2016 SP2", "eol": "2022-10-11"},
    {"cycle": "14.0", "releaseLabel": "2017 '__CODENAME__'", "eol": "2027-10-12"},
]

WIN_API = [
    {"cycle": "2025", "eol": "2034-11-14", "lts": True},
    {"cycle": "23h2-ac", "eol": "2036-05-12", "lts": False},
    {"cycle": "2022", "eol": "2031-10-14", "lts": True},
    {"cycle": "2016", "eol": "2027-01-12", "lts": True},
    {"cycle": "2012", "eol": "2023-10-10", "lts": True},
]


@pytest.fixture(autouse=True)
def _clean_config():
    keys = ('SQLEolVersion', 'WindowsEolVersion')
    saved = {k: ConfigMod.cache[k] for k in keys if k in ConfigMod.cache}
    for k in keys:
        ConfigMod.cache.pop(k, None)
    yield
    for k in keys:
        ConfigMod.cache.pop(k, None)
    ConfigMod.cache.update(saved)


def _inst(name, platform='Windows with SQL Server Standard'):
    d = Ec2Instance.__new__(Ec2Instance)
    d.results = {}
    d.InventoryInfo = {}
    d.ec2ImageInfo = {'Name': name, 'PlatformDetails': platform, 'Platform': 'windows'}
    return d


AMI_2014 = 'Windows_Server-2012-R2_RTM-English-64Bit-SQL_2014_SP3_Standard-2024.01.10'
AMI_2016 = 'Windows_Server-2016-English-Full-SQL_2016_SP3_Standard-2024.01.10'
AMI_2019 = 'Windows_Server-2019-English-Full-SQL_2019_Standard-2024.01.10'


# --- driver: _checkSQLServerEdition --------------------------------------

@pytest.mark.parametrize('threshold', [2016, '2016', '2016 SP3'])
def test_sql_past_eol_flagged_int_and_str_threshold(threshold):
    Config.set('SQLEolVersion', threshold)
    for ami in (AMI_2014, AMI_2016):
        d = _inst(ami)
        d._checkSQLServerEdition()
        assert d.results.get('SQLServerEOL') == [-1, ami]


@pytest.mark.parametrize('threshold', [2016, '2016'])
def test_sql_supported_not_flagged(threshold):
    Config.set('SQLEolVersion', threshold)
    d = _inst(AMI_2019)
    d._checkSQLServerEdition()
    assert 'SQLServerEOL' not in d.results
    assert d.InventoryInfo['SQLServer'] == '2019'


def test_sql_default_int_threshold_does_not_crash():
    """Config unset -> int default; main raised TypeError (int >= str)."""
    d = _inst(AMI_2014)
    d._checkSQLServerEdition()
    assert 'SQLServerEOL' not in d.results  # 2014 > default 2012
    ami2012 = 'Windows_Server-2012-RTM-English-64Bit-SQL_2012_SP4_Standard-2023.01.11'
    d = _inst(ami2012)
    d._checkSQLServerEdition()
    assert d.results['SQLServerEOL'] == [-1, ami2012]


@pytest.mark.parametrize('threshold', ['13.0', None, 'abc', '', True])
def test_sql_unparseable_threshold_skips(threshold):
    Config.set('SQLEolVersion', threshold)
    d = _inst(AMI_2014)
    d._checkSQLServerEdition()
    assert 'SQLServerEOL' not in d.results


@pytest.mark.parametrize('name', ['Windows_Server-2019-English-Full-SQL_Custom-x',
                                  'my-golden-image-sql', 'SQLServerImage'])
def test_sql_unparseable_ami_name_skips(name):
    Config.set('SQLEolVersion', 2016)
    d = _inst(name)
    d._checkSQLServerEdition()
    assert 'SQLServerEOL' not in d.results


def test_sql_missing_name_or_platform_skips():
    Config.set('SQLEolVersion', 2016)
    d = _inst(AMI_2014)
    d.ec2ImageInfo = {'PlatformDetails': 'Windows with SQL Server Standard'}
    d._checkSQLServerEdition()
    d.ec2ImageInfo = {'Name': AMI_2014}
    d._checkSQLServerEdition()
    d.ec2ImageInfo = None
    d._checkSQLServerEdition()
    assert d.results == {}


# --- service: SQL EOL threshold -------------------------------------------

def test_sql_eol_year_from_api_shape():
    assert Ec2Mod.sqlEolYear(SQL_API, TODAY) == 2016
    assert Ec2Mod.sqlEolYear(SQL_API, date(2026, 7, 1)) == 2014  # 2016 SP3 still supported


def test_sql_eol_year_fallback_table_is_current():
    t = Ec2Mod.SQL_SERVER_EOL
    assert t[2012] == date(2022, 7, 12) and t[2014] == date(2024, 7, 9)
    assert t[2016] == date(2026, 7, 14) and t[2017] == date(2027, 10, 12)
    assert t[2019] == date(2030, 1, 8) and t[2022] == date(2033, 1, 11)
    assert Ec2Mod.sqlEolYear(None, TODAY) == 2016
    assert Ec2Mod.sqlEolYear(None, date(2028, 1, 1)) == 2017


@pytest.mark.parametrize('payload', [[{'eol': True, 'releaseLabel': '2016'}], [{'x': 1}], 'garbage', []])
def test_sql_eol_year_bad_payload_uses_fallback(payload):
    assert Ec2Mod.sqlEolYear(payload, TODAY) == 2016


def _svc():
    return Ec2Mod.Ec2.__new__(Ec2Mod.Ec2)


def test_getOutdateSQLVersion_api_down_sets_int():
    with patch.object(Ec2Mod.requests, 'get', side_effect=requests.exceptions.ConnectionError()):
        _svc().getOutdateSQLVersion()
    v = Config.get('SQLEolVersion', None)
    assert isinstance(v, int) and v >= 2016


def test_getOutdateSQLVersion_bad_json_does_not_crash():
    resp = MagicMock()
    resp.json.side_effect = ValueError('not json')
    with patch.object(Ec2Mod.requests, 'get', return_value=resp):
        _svc().getOutdateSQLVersion()
    assert isinstance(Config.get('SQLEolVersion', None), int)


def test_end_to_end_api_shape_flags_2014():
    """main: threshold '13.0' made '13.0' >= '2014' False, so nothing flagged."""
    resp = MagicMock()
    resp.json.return_value = SQL_API
    with patch.object(Ec2Mod.requests, 'get', return_value=resp):
        _svc().getOutdateSQLVersion()
    d = _inst(AMI_2014)
    d._checkSQLServerEdition()
    assert 'SQLServerEOL' in d.results
    d = _inst(AMI_2019)
    d._checkSQLServerEdition()
    assert 'SQLServerEOL' not in d.results


# --- Windows siblings ------------------------------------------------------

def test_windows_lookup_unset_does_not_crash():
    """Driver default was int 2012 -> "'2019' in 2012" TypeError."""
    d = _inst('Windows_Server-2019-English-Full-Base-2024.01.10', 'Windows')
    d._checkWindowsServerEdition()
    assert d.results == {}


def test_windows_lts_bool_skips_non_lts():
    """endoflife.date sends lts as a bool; main compared it to the text 'false'."""
    resp = MagicMock()
    resp.json.return_value = WIN_API
    with patch.object(Ec2Mod.requests, 'get', return_value=resp), \
            patch.object(Ec2Mod, 'date', MagicMock(today=MagicMock(return_value=TODAY))):
        _svc().getWindowsVersion()
    arr = Config.get('WindowsEolVersion', None)
    assert '23h2-ac' not in arr
    assert arr['2025']['isLatest'] is True
    assert arr['2012']['isOutdate'] is True and arr['2016']['isOutdate'] is False

    for ver, rule in (('2012', 'WindowsOSOutdated'), ('2016', 'WindowsOSNotLatest')):
        d = _inst('Windows_Server-%s-English-Full-Base-2024.01.10' % ver, 'Windows')
        d._checkWindowsServerEdition()
        assert d.results == {rule: [-1, ver]}
    d = _inst('Windows_Server-2025-English-Full-Base-2024.01.10', 'Windows')
    d._checkWindowsServerEdition()
    assert d.results == {}


def test_windows_api_down_uses_builtin_table():
    """Offline, main kept a bogus '2023' entry, so 2016-2022 AMIs were never checked."""
    with patch.object(Ec2Mod.requests, 'get', side_effect=requests.exceptions.ConnectionError()), \
            patch.object(Ec2Mod, 'date', MagicMock(today=MagicMock(return_value=TODAY))):
        _svc().getWindowsVersion()
    for ver, want in (('2012', {'WindowsOSOutdated': [-1, '2012']}),
                      ('2016', {'WindowsOSNotLatest': [-1, '2016']}),
                      ('2025', {})):
        d = _inst('Windows_Server-%s-English-Full-Base-2024.01.10' % ver, 'Windows')
        d._checkWindowsServerEdition()
        assert d.results == want


def test_eol_lookups_use_a_timeout():
    with patch.object(Ec2Mod.requests, 'get', side_effect=requests.exceptions.Timeout()) as g:
        _svc().getOutdateSQLVersion()
        _svc().getWindowsVersion()
    assert g.call_count == 2
    assert all(c.kwargs.get('timeout') for c in g.call_args_list)


def test_windows_bad_json_does_not_crash():
    resp = MagicMock()
    resp.json.side_effect = ValueError('not json')
    with patch.object(Ec2Mod.requests, 'get', return_value=resp):
        _svc().getWindowsVersion()
    assert isinstance(Config.get('WindowsEolVersion', None), dict)
