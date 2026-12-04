"""
Secondary wildcard-principal checks:

- SQS WildcardPrincipalDetection: Deny statements are not FAIL; a Condition
  only lowers to INFO when it really scopes the caller (statementIsPublic);
  NotPrincipal and a single-object Statement are handled.
- S3 WildcardPrincipalsActions: NotPrincipal is a wildcard principal and a
  single-object Statement does not crash the check.
"""
import json
import os
import sys
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from services.sqs.drivers.SqsQueueDriver import SqsQueueDriver  # noqa: E402
from services.s3.drivers.S3Bucket import S3Bucket  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCOUNT = '111111111111'
ORG_SCOPE = {'StringEquals': {'aws:PrincipalOrgID': 'o-abcdefghij'}}
TLS_ONLY = {'Bool': {'aws:SecureTransport': 'true'}}


def _stmt(effect='Allow', principal='*', condition=None, action='sqs:SendMessage', **extra):
    s = {'Effect': effect, 'Action': action, 'Resource': '*'}
    if principal is not None:
        s['Principal'] = principal
    if condition:
        s['Condition'] = condition
    s.update(extra)
    return s


# --------------------------------------------------------------------------- #
# SQS
# --------------------------------------------------------------------------- #
def _sqs(policy):
    attrs = {} if policy is None else {'Policy': policy if isinstance(policy, str) else json.dumps(policy)}
    queue = {'QueueUrl': 'https://sqs.us-east-1.amazonaws.com/1/q', 'QueueName': 'q', 'Attributes': attrs}
    d = SqsQueueDriver(queue, MagicMock(), MagicMock())
    d._checkWildcardPrincipalDetection()
    return d.results['WildcardPrincipalDetection']


@pytest.mark.parametrize('principal', ['*', {'AWS': '*'}, {'AWS': ['arn:aws:iam::1:root', '*']}])
def test_sqs_allow_wildcard_fails(principal):
    assert _sqs({'Statement': [_stmt(principal=principal)]})[0] == -1


def test_sqs_deny_wildcard_is_not_fail():
    # Control: the common "deny non-TLS" statement grants nothing.
    deny = _stmt(effect='Deny', action='sqs:*', condition={'Bool': {'aws:SecureTransport': 'false'}})
    assert _sqs({'Statement': [deny]}) == [1, 'No Wildcard Principals']


def test_sqs_deny_plus_account_allow_passes():
    allow = _stmt(principal={'AWS': f'arn:aws:iam::{ACCOUNT}:root'})
    deny = _stmt(effect='Deny', action='sqs:*', condition={'Bool': {'aws:SecureTransport': 'false'}})
    assert _sqs({'Statement': [allow, deny]})[0] == 1


def test_sqs_non_scoping_condition_still_fails():
    # aws:SecureTransport does not restrict who the caller is.
    assert _sqs({'Statement': [_stmt(condition=TLS_ONLY)]})[0] == -1


def test_sqs_scoping_condition_is_info():
    # Control: an org-scoped wildcard stays INFO.
    res = _sqs({'Statement': [_stmt(condition=ORG_SCOPE)]})
    assert res[0] == 0
    assert 'with scoping conditions' in res[1]


def test_sqs_source_arn_scoped_sns_pattern_is_info():
    cond = {'ArnEquals': {'aws:SourceArn': f'arn:aws:sns:us-east-1:{ACCOUNT}:topic'}}
    assert _sqs({'Statement': [_stmt(principal={'Service': 'sns.amazonaws.com'}), _stmt(condition=cond)]})[0] == 0


def test_sqs_not_principal_fails():
    s = _stmt(principal=None, NotPrincipal={'AWS': f'arn:aws:iam::{ACCOUNT}:root'})
    res = _sqs({'Statement': [s]})
    assert res[0] == -1
    assert 'NotPrincipal' in res[1]


def test_sqs_single_object_statement():
    assert _sqs({'Statement': _stmt()})[0] == -1
    assert _sqs({'Statement': _stmt(principal={'AWS': f'arn:aws:iam::{ACCOUNT}:root'})})[0] == 1


def test_sqs_no_policy_and_invalid_json():
    assert _sqs(None)[0] == 1
    assert _sqs('{not json')[0] == -1


def test_sqs_public_and_scoped_mix_fails():
    res = _sqs({'Statement': [_stmt(condition=ORG_SCOPE), _stmt()]})
    assert res[0] == -1


# --------------------------------------------------------------------------- #
# S3
# --------------------------------------------------------------------------- #
def _s3(policy):
    client = MagicMock()
    if policy is None:
        client.get_bucket_policy.side_effect = botocore.exceptions.ClientError(
            {'Error': {'Code': 'NoSuchBucketPolicy', 'Message': 'x'}}, 'GetBucketPolicy')
    else:
        client.get_bucket_policy.return_value = {'Policy': json.dumps(policy)}
    b = S3Bucket('test-bucket', client)
    b._checkWildcardPrincipalsActions()
    return b.results['WildcardPrincipalsActions']


def test_s3_single_object_statement_does_not_crash():
    res = _s3({'Statement': _stmt(action='s3:GetObject')})
    assert res[0] == -1
    assert 'wildcard principal' in res[1]


def test_s3_single_object_account_statement_passes():
    res = _s3({'Statement': _stmt(principal={'AWS': f'arn:aws:iam::{ACCOUNT}:root'}, action='s3:GetObject')})
    assert res == [1, 'No risky wildcards']


def test_s3_not_principal_is_wildcard():
    s = _stmt(principal=None, action='s3:GetObject', NotPrincipal={'AWS': f'arn:aws:iam::{ACCOUNT}:root'})
    res = _s3({'Statement': [s]})
    assert res[0] == -1
    assert 'wildcard principal' in res[1]


def test_s3_deny_wildcard_passes():
    # Control: Deny with "*" is restrictive and stays PASS.
    deny = _stmt(effect='Deny', action='s3:*', condition={'Bool': {'aws:SecureTransport': 'false'}})
    assert _s3({'Statement': [deny]}) == [1, 'No risky wildcards']


def test_s3_no_policy_passes():
    assert _s3(None) == [1, 'No risky wildcards']
