"""RdsMssql max server memory: the parameter formula is parsed, never eval'd."""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.rds.drivers.RdsMssql import RdsMssql, _evalArithmetic  # noqa: E402


@pytest.fixture(autouse=True)
def _config():
    Config.init()


def _driver(maxMemory, memGiB=64):
    d = object.__new__(RdsMssql)
    d.init()
    d.isCustom = False
    d.instInfo = {'specification': {'memoryInGiB': memGiB}}
    d.dbParams = {'max server memory (mb)': maxMemory}
    return d


@pytest.mark.parametrize('expr,want', [
    ('2147483648', 2147483648),
    ('100*3/4', 75.0),
    ('100*3//4', 75),
    (' 10 - 2 + 1 ', 9),
    ('-4*2', -8),
])
def test_eval_arithmetic_normal(expr, want):
    assert _evalArithmetic(expr) == want


@pytest.mark.parametrize('expr', [
    "__import__('os').system('id')",
    "().__class__.__bases__[0].__subclasses__()",
    'open("/etc/passwd").read()',
    '2**1000000',
    'x*3',
    '[1]*3',
    '"a"*3',
    'True+1',
    '1/0',
    'lambda: 1',
    '1;2',
    '',
    '9' * 300,
    None,
])
def test_eval_arithmetic_hostile_returns_none(expr):
    assert _evalArithmetic(expr) is None


def test_max_memory_formula_is_evaluated():
    d = _driver('{DBInstanceClassMemory*3/4}')
    d._checkParamMaxServerMemory()
    # 64 GiB as KiB * 3/4 is far above the recommendation: flagged too high.
    assert d.results['MSSQL__ParamMaxMemoryTooHigh'][0] == -1


def test_max_memory_hostile_formula_skips_without_running(tmp_path):
    marker = tmp_path / 'pwned'
    d = _driver("{DBInstanceClassMemory+__import__('pathlib').Path(%r).touch()}" % str(marker))
    d._checkParamMaxServerMemory()
    assert not marker.exists()
    assert d.results == {}


def test_no_eval_or_nosec_left():
    src = open(os.path.join(os.path.dirname(__file__), '..', 'services', 'rds', 'drivers', 'RdsMssql.py')).read()
    assert 'eval(' not in src.replace('_evalArithmetic(', '').replace('literal_eval(', '')
    assert 'nosec' not in src
