"""RdsMssql._checkParamMaxServerMemory: a plain number value must not raise.

RDS returns "max server memory (mb)" either as a formula with
DBInstanceClassMemory or as a plain number in MB. The plain number used to
reach arithmetic as a str and raise TypeError, so the check never gave a result.
"""
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.rds.drivers.RdsMssql import RdsMssql  # noqa: E402

HIGH = 'MSSQL__ParamMaxMemoryTooHigh'
LOW = 'MSSQL__ParamMaxMemoryTooLow'


def _run(value, memGiB=32, missing=False):
    d = object.__new__(RdsMssql)
    d.init()
    d._resourceName = 'db1'
    d.isCustom = False
    d.instInfo = {'specification': {'memoryInGiB': memGiB}}
    d.dbParams = {} if missing else {'max server memory (mb)': value}
    d._checkParamMaxServerMemory()
    return d.results


# 32 GiB: recommend 32 - (1 + 4 + 2) = 25 GiB = 25600 MB
@pytest.mark.parametrize('value', ['25600', 25600, 25600.0, ' 25600 ', '2.56e4'])
def test_plain_number_in_range_gives_no_finding(value):
    assert _run(value) == {}


@pytest.mark.parametrize('value', ['2147483647', 2147483647, 2147483647.0])
def test_plain_number_unlimited_is_too_high(value):
    res = _run(value)
    assert HIGH in res and LOW not in res


@pytest.mark.parametrize('value', ['4096', 4096, 4096.0])
def test_plain_number_small_is_too_low(value):
    res = _run(value)
    assert LOW in res and HIGH not in res


@pytest.mark.parametrize('value', ['', 'abc', 'nan', 'inf', '-inf', None, True, False, '0', 0, 0.0, '-5', [], {}])
def test_unusable_value_gives_no_result_and_no_exception(value):
    assert _run(value) == {}


def test_missing_parameter_gives_no_result():
    assert _run(None, missing=True) == {}


def test_formula_still_evaluated():
    # DBInstanceClassMemory/1048576 is the full RAM in MB; 32 GiB > 25 GiB recommended
    assert HIGH in _run('{DBInstanceClassMemory/1048576}')
    # Quarter of RAM in MB = 8 GiB, well under 25 GiB
    assert LOW in _run('{DBInstanceClassMemory/1048576/4}')


def test_formula_zero_gives_no_result():
    assert _run('{DBInstanceClassMemory*0}') == {}


@pytest.mark.parametrize('value, expected', [
    ('12', 12.0), (7, 7), (1.5, 1.5), (' 3 ', 3.0),
    ('x', None), (None, None), (True, None), ('nan', None), (float('inf'), None),
])
def test_param_to_number(value, expected):
    assert RdsMssql._paramToNumber(value) == expected
