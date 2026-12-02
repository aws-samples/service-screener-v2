"""
Regression tests: the SNS, Secrets Manager, ECR and EventBridge resource-policy
checks judge public access with utils/PolicyPrincipal, the same as other services.

- NotPrincipal, negated / IfExists operators and wildcard-only values do not
  scope a wildcard principal, so these statements FAIL.
- secretsmanager:ResourceTag describes the secret, not the caller, so it does
  not scope.
- Condition keys match case-insensitively (SNS's default topic policy writes
  'AWS:SourceOwner').
- Genuinely scoped statements still PASS (ECR: INFO for review).
"""
import json
import os
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils import PolicyPrincipal as pp  # noqa: E402
from services.sns.drivers.SnsCommon import SnsCommon  # noqa: E402
from services.secretsmanager.drivers.SecretsmanagerCommon import SecretsmanagerCommon  # noqa: E402
from services.ecr.drivers.EcrCommon import EcrCommon  # noqa: E402
from services.eventbridge.drivers.EventbridgeBus import EventbridgeBus  # noqa: E402

# Evaluator.__del__ writes to __fork/error.txt, which only exists in a full scan run.
pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCT = '111111111111'
OTHER = '222222222222'
ORG = 'o-abcdefghij'

OPEN_CASES = [
    {'Sid': 'NP', 'Effect': 'Allow',
     'NotPrincipal': {'AWS': f'arn:aws:iam::{ACCT}:root'}, 'Action': '*', 'Resource': '*'},
    {'Sid': 'NEG', 'Effect': 'Allow', 'Principal': '*', 'Action': '*', 'Resource': '*',
     'Condition': {'StringNotEquals': {'aws:SourceAccount': ACCT}}},
    {'Sid': 'IFX', 'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': '*', 'Resource': '*',
     'Condition': {'StringEqualsIfExists': {'aws:SourceAccount': ACCT}}},
    {'Sid': 'WV', 'Effect': 'Allow', 'Principal': {'AWS': ['*']}, 'Action': '*', 'Resource': '*',
     'Condition': {'StringLike': {'aws:PrincipalOrgID': 'o-*'}}},
]

SCOPED_CASES = [
    {'Sid': 'ACCT', 'Effect': 'Allow', 'Principal': '*', 'Action': '*', 'Resource': '*',
     'Condition': {'StringEquals': {'aws:SourceAccount': ACCT}}},
    {'Sid': 'ORG', 'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': '*', 'Resource': '*',
     'Condition': {'StringEquals': {'aws:PrincipalOrgID': ORG}}},
    {'Sid': 'ORGCASE', 'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': '*', 'Resource': '*',
     'Condition': {'StringEquals': {'AWS:PrincipalOrgID': ORG}}},
    {'Sid': 'SRCARN', 'Effect': 'Allow', 'Principal': {'Service': 's3.amazonaws.com'},
     'Action': '*', 'Resource': '*'},  # not a wildcard principal at all
]

_ids = lambda s: s['Sid']  # noqa: E731


def _policy(*stmts):
    return json.dumps({'Version': '2012-10-17', 'Statement': list(stmts)})


def _sns(*stmts):
    d = SnsCommon({'_arn': f'arn:aws:sns:us-east-1:{ACCT}:t', '_name': 't',
                   '_attributes': {'Policy': _policy(*stmts)}}, MagicMock())
    return d


def _sm(*stmts):
    return SecretsmanagerCommon({'_arn': f'arn:aws:secretsmanager:us-east-1:{ACCT}:secret:s-abc',
                                 '_name': 's', '_currentAccount': ACCT,
                                 '_resourcePolicy': _policy(*stmts)}, MagicMock())


def _ecr(*stmts):
    return EcrCommon({'repositoryName': 'r', 'registryId': ACCT, '_ownAccount': ACCT,
                      '_repositoryPolicy': json.loads(_policy(*stmts))}, MagicMock())


def _eb(*stmts, rules=None):
    return EventbridgeBus({'_name': 'b', '_arn': f'arn:aws:events:us-east-1:{ACCT}:event-bus/b',
                           '_currentAccount': ACCT, '_rules': rules or [],
                           'Policy': _policy(*stmts)}, MagicMock())


# --- public checks: open statements FAIL ---------------------------------------

@pytest.mark.parametrize('stmt', OPEN_CASES, ids=_ids)
def test_sns_public_access_fails(stmt):
    d = _sns(stmt)
    d._checkSnsPublicAccess()
    assert d.results['snsPublicAccess'][0] == -1


@pytest.mark.parametrize('stmt', OPEN_CASES, ids=_ids)
def test_secretsmanager_public_access_fails(stmt):
    d = _sm(stmt)
    d._checkSmResourcePolicyPublicAccess()
    assert d.results['smResourcePolicyPublicAccess'][0] == -1


@pytest.mark.parametrize('stmt', OPEN_CASES, ids=_ids)
def test_ecr_public_access_fails(stmt):
    d = _ecr(stmt)
    d._checkEcrRepoPublicAccess()
    assert d.results['ecrRepoPublicAccess'][0] == -1


@pytest.mark.parametrize('stmt', OPEN_CASES, ids=_ids)
def test_eventbridge_public_policy_fails(stmt):
    d = _eb(stmt)
    d._checkEbBusPublicPolicy()
    assert d.results['ebBusPublicPolicy'][0] == -1


def test_secretsmanager_resource_tag_does_not_scope_caller():
    stmt = {'Sid': 'TAG', 'Effect': 'Allow', 'Principal': '*',
            'Action': 'secretsmanager:GetSecretValue', 'Resource': '*',
            'Condition': {'StringEquals': {'secretsmanager:ResourceTag/env': 'prod'}}}
    d = _sm(stmt)
    d._checkSmResourcePolicyPublicAccess()
    assert d.results['smResourcePolicyPublicAccess'][0] == -1


# --- public checks: scoped statements still PASS -------------------------------

@pytest.mark.parametrize('stmt', SCOPED_CASES, ids=_ids)
def test_sns_public_access_scoped_passes(stmt):
    d = _sns(stmt)
    d._checkSnsPublicAccess()
    assert d.results['snsPublicAccess'][0] == 1


def test_sns_default_topic_policy_passes():
    """SNS writes its default topic policy with 'AWS:SourceOwner'."""
    stmt = {'Sid': '__default_statement_ID', 'Effect': 'Allow', 'Principal': {'AWS': '*'},
            'Action': ['SNS:Publish', 'SNS:Subscribe'], 'Resource': '*',
            'Condition': {'StringEquals': {'AWS:SourceOwner': ACCT}}}
    d = _sns(stmt)
    d._checkSnsPublicAccess()
    assert d.results['snsPublicAccess'][0] == 1


@pytest.mark.parametrize('stmt', SCOPED_CASES, ids=_ids)
def test_secretsmanager_public_access_scoped_passes(stmt):
    d = _sm(stmt)
    d._checkSmResourcePolicyPublicAccess()
    assert d.results['smResourcePolicyPublicAccess'][0] == 1


@pytest.mark.parametrize('stmt', SCOPED_CASES[:3], ids=_ids)
def test_ecr_public_access_scoped_is_info(stmt):
    d = _ecr(stmt)
    d._checkEcrRepoPublicAccess()
    assert d.results['ecrRepoPublicAccess'][0] == 0


def test_ecr_public_access_no_wildcard_passes():
    d = _ecr(SCOPED_CASES[3])
    d._checkEcrRepoPublicAccess()
    assert d.results['ecrRepoPublicAccess'][0] == 1


@pytest.mark.parametrize('stmt', SCOPED_CASES, ids=_ids)
def test_eventbridge_public_policy_scoped_passes(stmt):
    d = _eb(stmt)
    d._checkEbBusPublicPolicy()
    assert d.results['ebBusPublicPolicy'][0] == 1


# --- cross-account checks ------------------------------------------------------

def _xacct(cond=None):
    stmt = {'Sid': 'X', 'Effect': 'Allow', 'Principal': {'AWS': f'arn:aws:iam::{OTHER}:root'},
            'Action': '*', 'Resource': '*'}
    if cond is not None:
        stmt['Condition'] = cond
    return stmt


WEAK_ORG_CONDS = [
    {'StringNotEquals': {'aws:PrincipalOrgID': ORG}},
    {'StringEqualsIfExists': {'aws:PrincipalOrgID': ORG}},
    {'StringLike': {'aws:PrincipalOrgID': 'o-*'}},
]
GOOD_ORG_CONDS = [
    {'StringEquals': {'aws:PrincipalOrgID': ORG}},
    {'StringEquals': {'AWS:PrincipalOrgID': ORG}},
]


@pytest.mark.parametrize('cond', WEAK_ORG_CONDS)
def test_sns_cross_account_weak_org_condition_fails(cond):
    d = _sns(_xacct(cond))
    d._checkSnsCrossAccountAccessNoCondition()
    assert d.results['snsCrossAccountAccessNoCondition'][0] == -1


@pytest.mark.parametrize('cond', GOOD_ORG_CONDS)
def test_sns_cross_account_org_condition_passes(cond):
    d = _sns(_xacct(cond))
    d._checkSnsCrossAccountAccessNoCondition()
    assert d.results['snsCrossAccountAccessNoCondition'][0] == 1


@pytest.mark.parametrize('cond', WEAK_ORG_CONDS)
def test_ecr_cross_account_weak_org_condition_fails(cond):
    d = _ecr(_xacct(cond))
    d._checkEcrRepoCrossAccount()
    assert d.results['ecrRepoCrossAccount'][0] == -1


@pytest.mark.parametrize('cond', GOOD_ORG_CONDS)
def test_ecr_cross_account_org_condition_passes(cond):
    d = _ecr(_xacct(cond))
    d._checkEcrRepoCrossAccount()
    assert d.results['ecrRepoCrossAccount'][0] == 1


@pytest.mark.parametrize('cond', WEAK_ORG_CONDS)
def test_secretsmanager_cross_account_weak_org_condition_fails(cond):
    d = _sm(_xacct(cond))
    d._checkSmResourcePolicyCrossAccount()
    assert d.results['smResourcePolicyCrossAccount'][0] == -1


@pytest.mark.parametrize('cond', GOOD_ORG_CONDS + [
    {'ArnLike': {'aws:PrincipalArn': f'arn:aws:iam::{OTHER}:role/app'}}])
def test_secretsmanager_cross_account_scoped_passes(cond):
    d = _sm(_xacct(cond))
    d._checkSmResourcePolicyCrossAccount()
    assert d.results['smResourcePolicyCrossAccount'][0] == 1


_XRULES = [{'Name': 'fwd', '_targets': [{'Arn': f'arn:aws:events:us-east-1:{OTHER}:event-bus/default'}]}]


@pytest.mark.parametrize('cond', WEAK_ORG_CONDS)
def test_eventbridge_cross_account_target_weak_condition_fails(cond):
    d = _eb(_xacct(cond), rules=_XRULES)
    d._checkEbRuleTargetCrossAccountNoCondition()
    assert d.results['ebRuleTargetCrossAccountNoCondition'][0] == -1


@pytest.mark.parametrize('cond', GOOD_ORG_CONDS)
def test_eventbridge_cross_account_target_scoped_passes(cond):
    d = _eb(_xacct(cond), rules=_XRULES)
    d._checkEbRuleTargetCrossAccountNoCondition()
    assert d.results['ebRuleTargetCrossAccountNoCondition'][0] == 1


# --- shared helper -------------------------------------------------------------

def test_condition_scopes_only_keys():
    cond = {'StringEquals': {'aws:SourceAccount': ACCT}}
    assert pp.conditionScopes(cond) is True
    assert pp.conditionScopes(cond, onlyKeys=['aws:PrincipalOrgID']) is False
    assert pp.conditionScopes({'StringEquals': {'AWS:PrincipalOrgID': ORG}},
                              onlyKeys=['aws:PrincipalOrgID']) is True
