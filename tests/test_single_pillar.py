"""Each rule has exactly one Well-Architected pillar.

reporter.json `category` used to allow several letters ('RS', 'PCS'), but
Reporter.py only ever used the first one. The validator now rejects more than
one letter, and every shipped rule carries a single letter.
"""
import glob
import json
import os
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import validate_reporter  # noqa: E402


@pytest.mark.parametrize('value', ['S', 'R', 'O', 'P', 'C', 'T'])
def test_one_valid_letter_is_accepted(value):
    ok, message = validate_reporter.is_valid_category(value)
    assert ok, message


@pytest.mark.parametrize('value', ['RS', 'PCS', 'SS', 'OSRPC', 'CP'])
def test_two_or_more_letters_are_rejected(value):
    ok, message = validate_reporter.is_valid_category(value)
    assert not ok
    assert 'exactly one letter' in message


@pytest.mark.parametrize('value', ['', 'X', '1', ' ', 's', 'r', 't', None, 1])
def test_empty_unknown_or_lower_case_is_rejected(value):
    ok, _ = validate_reporter.is_valid_category(value)
    assert not ok


def test_structure_check_names_the_rule_with_multi_letter_category():
    content = json.dumps({'Foo': {'category': 'RS', '^description': 'd',
                                  'shortDesc': 's', 'criticality': 'H',
                                  'remediation': None, 'remediation_risk': None,
                                  'remediation_doc': None}})
    ok, message = validate_reporter.validate_reporter_structure(content)
    assert not ok
    assert "'RS'" in message and "'Foo'" in message and 'exactly one letter' in message


def test_every_shipped_rule_has_one_pillar():
    bad = []
    paths = glob.glob(os.path.join(REPO, 'services', '**', '*.reporter.json'), recursive=True)
    assert len(paths) > 50
    for path in paths:
        with open(path, encoding='utf-8') as f:
            for name, check in json.load(f).items():
                if isinstance(check, dict) and 'category' in check:
                    if not validate_reporter.is_valid_category(check['category'])[0]:
                        bad.append((os.path.basename(path), name, check['category']))
    assert bad == []


def test_reporter_no_longer_writes_category_sub():
    with open(os.path.join(REPO, 'services', 'Reporter.py'), encoding='utf-8') as f:
        assert '__categorySub' not in f.read()
