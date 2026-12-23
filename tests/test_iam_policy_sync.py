"""The recommended scan role (SecurityAudit + ViewOnlyAccess + docs/iam/ServiceScreenerExtraRead.json)
allows every AWS call the scanner makes, and the role templates use exactly that policy.

When a check adds a new boto3 call, test_every_scanner_call_is_allowed fails. Run
`python3 scripts/iam_policy_sync.py --refresh-map` (needs internet) and add any action
it still reports to docs/iam/ServiceScreenerExtraRead.json and to
usecases/crossAccounts/crossAccountRoleCF.yml. Never add a data read (see DATA_READS).
"""
import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scripts'))

import iam_policy_sync as ips  # noqa: E402

if os.environ.get('SSV2_REQUIRE_IAC_TESTS'):
    import yaml
else:
    yaml = pytest.importorskip('yaml')

CF = os.path.join(ROOT, 'usecases', 'crossAccounts', 'crossAccountRoleCF.yml')
MANAGED_ARNS = ['arn:aws:iam::aws:policy/SecurityAudit', 'arn:aws:iam::aws:policy/job-function/ViewOnlyAccess']


@pytest.fixture(scope='module')
def found():
    return ips.findCalls()


def test_every_scanner_call_is_allowed(found):
    problems, rows = ips.check(found)
    assert problems == []
    # Sanity: the scan really was found (hundreds of calls across services)
    assert len(rows) > 500


def test_known_calls_are_found(found):
    pairs = {(s, m) for s, m, _, _ in found}
    for pair in [('ec2', 'describe_instances'), ('s3', 'get_bucket_encryption'),
                 ('iam', 'get_account_authorization_details'), ('wafv2', 'get_rule_group'),
                 ('accessanalyzer', 'list_findings_v2'), ('cloudtrail', 'lookup_events')]:
        assert pair in pairs, pair


def test_new_unmapped_call_fails():
    problems, _ = ips.check([('s3', 'get_object', 'services/s3/x.py', 'same folder')])
    assert any('not in docs/iam/action-map.json' in p for p in problems), problems


def test_uncovered_action_fails(monkeypatch):
    amap = ips.load(ips.MAP_FILE)
    amap['map'].setdefault('ec2', {})['made_up_call'] = ['ec2:MadeUpCall']
    monkeypatch.setattr(ips, 'load', lambda p: amap if p == ips.MAP_FILE else json.load(open(p)))
    problems, _ = ips.check([('ec2', 'made_up_call', 'services/ec2/x.py', 'same folder')])
    assert any(p.startswith('ec2:MadeUpCall ') for p in problems), problems


def test_inline_policy_has_no_data_reads():
    assert ips.dataReadProblems() == []
    for act in ips.extraActions():
        assert not ips.matches(act, ips.DATA_READS) or act in ips.SCOPED_READS, act
        assert act not in ips.HELD_BACK, act
        assert '*' not in act, act


def test_public_parameters_only():
    # ssm:GetParameter(s) is granted for AWS public parameters, never customer ones
    sts = [st for st in ips.load(ips.EXTRA_FILE)['Statement']
           if set(st['Action']) & {'ssm:GetParameter', 'ssm:GetParametersByPath'}]
    assert len(sts) == 1
    assert sts[0]['Resource'] == 'arn:aws:ssm:*::parameter/aws/service/*'


def _withExtraStatement(monkeypatch, st):
    real = ips.load

    def load(path):
        doc = real(path)
        if path == ips.EXTRA_FILE:
            doc['Statement'].append(st)
        return doc
    monkeypatch.setattr(ips, 'load', load)


def test_data_read_in_inline_policy_fails(monkeypatch):
    _withExtraStatement(monkeypatch, {'Effect': 'Allow', 'Action': ['secretsmanager:GetSecretValue'], 'Resource': '*'})
    problems, _ = ips.check([])
    assert any('secretsmanager:GetSecretValue reads customer data' in p for p in problems), problems


def test_customer_parameter_read_fails(monkeypatch):
    _withExtraStatement(monkeypatch, {'Effect': 'Allow', 'Action': 'ssm:GetParameter', 'Resource': '*'})
    problems, _ = ips.check([])
    assert any(p.startswith('ssm:GetParameter reads customer data') for p in problems), problems


def test_optional_data_read_file_is_not_attached():
    # Opt-in only: it lists exactly the held-back reads, and no template attaches it
    assert set(ips.extraActions(ips.OPTIONAL_DATA_FILE)) == set(ips.HELD_BACK)
    with open(CF) as f:
        cf = f.read()
    for act in ips.HELD_BACK:
        assert act not in cf, act
    stack = os.path.join(ROOT, 'usecases', 'scheduler', 'src', 'infra', 'service_screener_automation',
                         'service_screener_automation_stack.py')
    with open(stack) as f:
        assert 'OptionalDataRead' not in f.read()


def test_managed_snapshot_is_dated():
    snap = ips.load(ips.MANAGED_FILE)
    assert re.fullmatch(r'\d{4}-\d{2}-\d{2}', snap['retrieved'])
    for name in ips.MANAGED:
        assert re.fullmatch(r'v\d+', snap[name]['version'])
        assert len(snap[name]['actions']) > 500


class _CfnLoader(yaml.SafeLoader):
    pass


_CfnLoader.add_multi_constructor('!', lambda loader, suffix, node: loader.construct_scalar(node))


def _cf():
    with open(CF) as f:
        loader = _CfnLoader(f)
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()


def test_cross_account_role_uses_least_privilege_policies():
    res = _cf()['Resources']
    assert res['SSRoleExternalID']['Properties']['ManagedPolicyArns'] == MANAGED_ARNS
    pol = res['SSExtraReadPolicy']
    assert pol['Type'] == 'AWS::IAM::ManagedPolicy'
    assert pol['Properties']['Roles'] == ['SSRoleExternalID']
    want = ips.load(ips.EXTRA_FILE)['Statement']
    assert pol['Properties']['PolicyDocument']['Statement'] == want


def test_extra_policy_fits_managed_policy_limit():
    # Customer managed policies allow 6,144 characters, whitespace not counted
    doc = json.dumps(ips.load(ips.EXTRA_FILE), separators=(',', ':'))
    assert len(doc) < 6144


def test_matches_compiles_each_pattern_once():
    # SecurityAudit has ~1,500 patterns; fnmatch's own cache holds 256 on Python 3.10,
    # where recompiling them made the scan-role check run out of time.
    pats = ips.load(ips.MANAGED_FILE)['SecurityAudit']['actions']
    assert len(pats) > 256
    assert ips.matches('S3:GetBucketPolicy', ['s3:get*'])
    assert not ips.matches('s3:GetObject', ['s3:getbucket*'])
    ips._pattern.cache_clear()
    for _ in range(2):
        ips.matches('zzz:none', pats)
    assert ips._pattern.cache_info().misses == len(set(pats))
