"""docs/reporter.md documents every key that *.reporter.json files use.

It left out remediation, remediation_risk and remediation_doc, which
scripts/validate_reporter.py requires on every check, so its Example and
Template blocks failed the validator.
"""
import glob
import json
import os
import re
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import validate_reporter  # noqa: E402

with open(os.path.join(REPO, 'docs', 'reporter.md'), encoding='utf-8') as _f:
    DOC = _f.read()

HEADINGS = set(re.findall(r'^### (\S+)\s*$', DOC, flags=re.M))


def _used_keys():
    keys = set()
    for path in glob.glob(os.path.join(REPO, 'services', '*', '*.reporter.json')):
        with open(path, encoding='utf-8') as f:
            for check in json.load(f).values():
                if isinstance(check, dict):
                    keys.update(check)
    return keys


def _json_block_after(heading):
    section = DOC.split('\n' + heading + '\n', 1)[1]
    return json.loads(re.search(r'```json\n(.*?)\n```', section, flags=re.S).group(1))


def test_every_used_key_has_a_section():
    assert _used_keys() - HEADINGS == set()


def test_remediation_keys_have_sections():
    assert set(validate_reporter.REMEDIATION_FIELDS) <= HEADINGS


@pytest.mark.parametrize('heading', ['## Example', '## Template'])
def test_doc_samples_pass_the_validator(heading):
    for name, check in _json_block_after(heading).items():
        ok, message = validate_reporter.validate_remediation(name, check)
        assert ok, message
        ok, message = validate_reporter.is_valid_category(check['category'])
        assert ok, message
