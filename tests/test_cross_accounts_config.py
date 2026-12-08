"""crossAccounts.json: the sample is valid, and RoleName may be left out.

The sample used ExternalId "abc123" and "zzz", shorter than the 16 characters
usecases/crossAccounts/crossAccountRoleCF.yml requires (STS alone accepts
2 or more characters, so both passed STS but fit no role from the template). With no RoleName in "general" or the account,
validateRoles() raised KeyError and the whole scan stopped.
"""
import json
import os
import re
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from utils import CrossAccountsValidator as cav_mod  # noqa: E402

SAMPLE = os.path.join(REPO, 'docs', 'crossAccounts.sample.json')
# sts:AssumeRole ExternalId: 2-1224 chars of [\w+=,.@:/-]
STS_EXTERNAL_ID = re.compile(r'^[\w+=,.@:/-]{2,1224}$')
# crossAccountRoleCF.yml: MinLength 16, AllowedPattern [a-zA-Z0-9]+
TEMPLATE_EXTERNAL_ID = re.compile(r'^[a-zA-Z0-9]{16,}$')


def _sample():
    with open(SAMPLE) as f:
        return json.load(f)


def test_sample_external_ids_are_valid():
    data = _sample()
    entries = [data['general']] + list(data['accountLists'].values())
    ids = [e['ExternalId'] for e in entries if e.get('ExternalId')]
    assert ids
    for ext in ids:
        assert STS_EXTERNAL_ID.match(ext), ext
        assert TEMPLATE_EXTERNAL_ID.match(ext), ext


def test_sample_account_ids_have_12_digits():
    for acct in _sample()['accountLists']:
        assert re.fullmatch(r'\d{12}', acct), acct


class _FakeSts:
    def __init__(self):
        self.calls = []

    def assume_role(self, **kwargs):
        self.calls.append(kwargs)
        return {'Credentials': {'AccessKeyId': 'AKIDEXAMPLE', 'SecretAccessKey': 'x',
                                'SessionToken': 'y' * 800}}


@pytest.fixture
def validator(monkeypatch):
    sts = _FakeSts()
    monkeypatch.setattr(cav_mod.boto3, 'client', lambda *a, **k: sts)
    v = cav_mod.CrossAccountsValidator()
    v.ROLEINFO = {}  # the class-level dict is shared; keep this test's own
    v.sts = sts
    return v


def test_missing_role_name_uses_the_template_default(validator):
    validator.crossAccountsDict = {
        'general': {'ExternalId': '0123456789abcdef'},
        'accountLists': {'111122223333': {}, '222233334444': {'RoleName': ''}},
    }
    assert validator.validateRoles() is True
    arns = [c['RoleArn'] for c in validator.sts.calls]
    assert arns == ['arn:aws:iam::111122223333:role/ServiceScreenerAssumeRole',
                    'arn:aws:iam::222233334444:role/ServiceScreenerAssumeRole']
    assert all('RoleName' not in c for c in validator.sts.calls)


def test_role_name_in_account_overrides_general(validator):
    validator.crossAccountsDict = {
        'general': {'RoleName': 'GeneralRole'},
        'accountLists': {'111122223333': {'RoleName': 'MyReadOnlyRole'}},
    }
    assert validator.validateRoles() is True
    assert validator.sts.calls[0]['RoleArn'] == 'arn:aws:iam::111122223333:role/MyReadOnlyRole'


def test_default_role_name_matches_the_template():
    with open(os.path.join(REPO, 'usecases', 'crossAccounts', 'crossAccountRoleCF.yml')) as f:
        template = f.read()
    m = re.search(r'RoleName:\s*\n\s*Type: String\s*\n\s*Default:\s*(\S+)', template)
    assert m and m.group(1) == cav_mod.CrossAccountsValidator.DEFAULT_ROLENAME
