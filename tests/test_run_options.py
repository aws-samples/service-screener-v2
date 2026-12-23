"""utils/RunOptions.isTrue: the one CLI flag check used by main.py and Screener.py."""
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import constants as _C  # noqa: E402
from utils.RunOptions import isTrue  # noqa: E402

TRUE_VALUES = list(_C.CLI_TRUE_KEYWORD_ARRAY) + [True]
FALSE_VALUES = [False, None, '', '0', 0, 'no', 'n', 'false', 'False', 'off',
                # exact, case-sensitive match, the same as the code it replaced
                'True', 'YES', 'Y', ' 1', '1 ', 2, [], {}]


@pytest.mark.parametrize('value', TRUE_VALUES, ids=repr)
def test_true_values(value):
    assert isTrue(value) is True


@pytest.mark.parametrize('value', FALSE_VALUES, ids=repr)
def test_false_values(value):
    assert isTrue(value) is False


@pytest.mark.parametrize('value', TRUE_VALUES + FALSE_VALUES, ids=repr)
def test_same_as_old_main_check(value):
    old = True if value in _C.CLI_TRUE_KEYWORD_ARRAY or value is True else False
    assert isTrue(value) is old


def test_keyword_list_unchanged():
    assert _C.CLI_TRUE_KEYWORD_ARRAY == ['yes', 'y', 'true', '1', 1]


def test_one_and_true_both_on():
    assert isTrue(1) and isTrue('1') and isTrue(True)
