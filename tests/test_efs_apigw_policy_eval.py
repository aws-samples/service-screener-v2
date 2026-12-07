"""EFS FileSystemPolicy and API Gateway ResourcePolicy grade the policy content:
FAIL when it grants access to anyone, PASS when it is scoped."""
import json
import os
import sys
from unittest import mock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.efs.drivers.EfsDriver import EfsDriver  # noqa: E402
from services.apigateway.drivers.ApiGatewayRest import ApiGatewayRest  # noqa: E402

ACCT = '111111111111'


def _doc(*stmts):
    return json.dumps({'Version': '2012-10-17', 'Statement': list(stmts)})


# ---------------- EFS ----------------

def _efs_result(policy):
    client = mock.MagicMock()
    client.describe_file_system_policy.return_value = {'FileSystemId': 'fs-1', 'Policy': policy}
    d = EfsDriver({'FileSystemId': 'fs-1'}, client)
    d._checkFileSystemPolicy()
    return d.results['FileSystemPolicy']


EFS_OPEN = [
    {'Effect': 'Allow', 'Principal': '*', 'Action': 'elasticfilesystem:ClientMount', 'Resource': '*'},
    {'Effect': 'Allow', 'Principal': {'AWS': ['*']}, 'Action': ['elasticfilesystem:Client*']},
    {'Effect': 'Allow', 'NotPrincipal': {'AWS': f'arn:aws:iam::{ACCT}:root'}, 'Action': '*'},
    {'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': 'elasticfilesystem:ClientWrite',
     'Condition': {'StringNotEquals': {'aws:PrincipalAccount': ACCT}}},
    {'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': 'elasticfilesystem:ClientMount',
     'Condition': {'Bool': {'elasticfilesystem:AccessedViaMountTarget': 'false'}}},
]

EFS_SCOPED = [
    {'Effect': 'Allow', 'Principal': {'AWS': f'arn:aws:iam::{ACCT}:root'}, 'Action': 'elasticfilesystem:ClientMount'},
    {'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': 'elasticfilesystem:ClientMount',
     'Condition': {'StringEquals': {'aws:PrincipalAccount': ACCT}}},
    # Console default ("prevent anonymous access"): only via a mount target
    {'Effect': 'Allow', 'Principal': {'AWS': '*'},
     'Action': ['elasticfilesystem:ClientRootAccess', 'elasticfilesystem:ClientWrite', 'elasticfilesystem:ClientMount'],
     'Condition': {'Bool': {'elasticfilesystem:AccessedViaMountTarget': 'true'}}},
    {'Effect': 'Deny', 'Principal': {'AWS': '*'}, 'Action': '*',
     'Condition': {'Bool': {'aws:SecureTransport': 'false'}}},
]


@pytest.mark.parametrize('stmt', EFS_OPEN)
def test_efs_public_policy_fails(stmt):
    assert _efs_result(_doc(stmt)) == [-1, 'Policy allows public access']


@pytest.mark.parametrize('stmt', EFS_SCOPED)
def test_efs_scoped_policy_passes(stmt):
    assert _efs_result(_doc(stmt)) == [1, 'Policy configured']


def test_efs_public_statement_among_scoped_fails():
    assert _efs_result(_doc(EFS_SCOPED[0], EFS_OPEN[0]))[0] == -1


# ---------------- API Gateway ----------------

def _apigw_results(policy):
    client = mock.MagicMock()
    client.get_rest_api.return_value = {'id': 'a1', 'policy': policy}
    d = ApiGatewayRest({'id': 'a1', 'name': 'api-one'}, client)
    d._checkResourcePolicy()
    return d.results


INVOKE = 'execute-api:Invoke'
RES = 'execute-api:/*'
APIGW_OPEN = [
    {'Effect': 'Allow', 'Principal': '*', 'Action': INVOKE, 'Resource': RES},
    {'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': 'execute-api:*', 'Resource': RES},
    {'Effect': 'Allow', 'Principal': '*', 'Action': INVOKE, 'Resource': RES,
     'Condition': {'IpAddress': {'aws:SourceIp': '0.0.0.0/0'}}},
    {'Effect': 'Allow', 'Principal': '*', 'Action': INVOKE, 'Resource': RES,
     'Condition': {'StringEqualsIfExists': {'aws:SourceVpce': 'vpce-1'}}},
]

APIGW_SCOPED = [
    [{'Effect': 'Allow', 'Principal': {'AWS': f'arn:aws:iam::{ACCT}:root'}, 'Action': INVOKE, 'Resource': RES}],
    [{'Effect': 'Allow', 'Principal': '*', 'Action': INVOKE, 'Resource': RES,
      'Condition': {'StringEquals': {'aws:SourceVpce': 'vpce-1'}}}],
    [{'Effect': 'Allow', 'Principal': '*', 'Action': INVOKE, 'Resource': RES,
      'Condition': {'IpAddress': {'aws:SourceIp': ['203.0.113.0/24']}}}],
    # Allow-all plus "Deny unless" from a known IP range / VPC endpoint
    [{'Effect': 'Allow', 'Principal': '*', 'Action': INVOKE, 'Resource': RES},
     {'Effect': 'Deny', 'Principal': '*', 'Action': INVOKE, 'Resource': RES,
      'Condition': {'NotIpAddress': {'aws:SourceIp': '203.0.113.0/24'}}}],
    [{'Effect': 'Allow', 'Principal': '*', 'Action': INVOKE, 'Resource': RES},
     {'Effect': 'Deny', 'Principal': '*', 'Action': INVOKE, 'Resource': RES,
      'Condition': {'StringNotEquals': {'aws:SourceVpce': 'vpce-1'}}}],
]


@pytest.mark.parametrize('stmt', APIGW_OPEN)
def test_apigw_public_policy_fails(stmt):
    assert _apigw_results(_doc(stmt))['ResourcePolicy'] == [-1, 'API: api-one (policy allows public access)']


def test_apigw_public_policy_with_escaped_quotes_fails():
    policy = _doc(APIGW_OPEN[0]).replace('"', '\\"')
    assert _apigw_results(policy)['ResourcePolicy'][0] == -1


def test_apigw_deny_unless_open_range_still_fails():
    assert _apigw_results(_doc(
        APIGW_OPEN[0],
        {'Effect': 'Deny', 'Principal': '*', 'Action': INVOKE, 'Resource': RES,
         'Condition': {'NotIpAddress': {'aws:SourceIp': '0.0.0.0/0'}}}))['ResourcePolicy'][0] == -1


@pytest.mark.parametrize('stmts', APIGW_SCOPED)
def test_apigw_scoped_policy_passes(stmts):
    assert 'ResourcePolicy' not in _apigw_results(_doc(*stmts))


def test_apigw_missing_policy_unchanged():
    assert _apigw_results('')['ResourcePolicy'] == [-1, 'API: api-one']
