"""Prowler gap (L7): oam_sink_not_publicly_accessible,
cloudwatch_cross_account_sharing_disabled and
cloudwatch_log_metric_filter_aws_organizations_changes."""
import json
import os
import sys
from unittest.mock import MagicMock

import botocore
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.cloudwatch.drivers.CloudwatchAccount import CloudwatchAccount  # noqa: E402
from services.cloudwatch.drivers.CloudwatchTrails import CloudwatchTrails  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCT = '111122223333'
SINK = f'arn:aws:oam:us-east-1:{ACCT}:sink/s1'


@pytest.fixture(autouse=True)
def _cfg():
    Config.init()
    Config.set('stsInfo', {'Account': ACCT})
    yield
    Config.init()


def err(code, op):
    return botocore.exceptions.ClientError({'Error': {'Code': code, 'Message': 'x'}}, op)


def account(clients, region='us-east-1'):
    return CloudwatchAccount(region, lambda svc, region=None: clients[svc], [], [], [], [])


def oamClient(policy):
    c = MagicMock()
    c.get_paginator.return_value.paginate.return_value = [{'Items': [{'Arn': SINK, 'Id': 's1', 'Name': 's1'}]}]
    if isinstance(policy, Exception):
        c.get_sink_policy.side_effect = policy
    else:
        c.get_sink_policy.return_value = {'SinkArn': SINK, 'Policy': json.dumps(policy)}
    return c


def stmt(condition=None, action=('oam:CreateLink', 'oam:UpdateLink')):
    s = {'Effect': 'Allow', 'Principal': '*', 'Action': list(action), 'Resource': '*'}
    if condition:
        s['Condition'] = condition
    return {'Version': '2012-10-17', 'Statement': [s]}


def oam(policy):
    d = account({'oam': oamClient(policy)})
    d._checkOamSinkPublic()
    return d.results.get('oamSinkPublic')


def test_oam_public_sink_flagged():
    assert oam(stmt())[0] == -1


def test_oam_org_scoped_sink_passes():
    assert oam(stmt({'ForAllValues:StringEquals': {'oam:ResourceTypes': ['AWS::CloudWatch::Metric']},
                     'StringEquals': {'aws:PrincipalOrgID': 'o-abcdefghij'}}))[0] == 1


def test_oam_public_read_only_statement_passes():
    assert oam(stmt(action=('oam:ListAttachedLinks',)))[0] == 1


def test_oam_sink_without_policy_passes_and_no_sink_not_judged():
    assert oam(err('ResourceNotFoundException', 'GetSinkPolicy'))[0] == 1
    c = MagicMock()
    c.get_paginator.return_value.paginate.return_value = [{'Items': []}]
    d = account({'oam': c})
    d._checkOamSinkPublic()
    assert 'oamSinkPublic' not in d.results


def sharing(iam, region='us-east-1'):
    Config.set('REGIONS_SELECTED', ['GLOBAL', 'us-east-1', 'eu-west-1'])
    d = account({'iam': iam}, region)
    d._checkCrossAccountSharingRole()
    return d.results.get('cwCrossAccountSharingEnabled')


def test_cross_account_sharing_role_flagged():
    iam = MagicMock()
    iam.get_role.return_value = {'Role': {'Arn': f'arn:aws:iam::{ACCT}:role/CloudWatch-CrossAccountSharingRole'}}
    assert sharing(iam)[0] == -1
    iam.get_role.assert_called_once_with(RoleName='CloudWatch-CrossAccountSharingRole')


def test_cross_account_sharing_role_absent_passes_once_per_account():
    iam = MagicMock()
    iam.get_role.side_effect = err('NoSuchEntity', 'GetRole')
    assert sharing(iam)[0] == 1
    assert sharing(iam, 'eu-west-1') is None   # IAM is global: first scanned Region only


def _filter(i, pattern):
    return {'filterName': f'f{i}', 'filterPattern': pattern,
            'metricTransformations': [{'metricName': f'm{i}', 'metricNamespace': 'CISBenchmark', 'metricValue': '1'}]}


def trails(patterns):
    logs = MagicMock()
    logs.describe_log_groups.return_value = {'logGroups': [{'logGroupName': 'ct', 'metricFilterCount': len(patterns)}]}
    logs.describe_metric_filters.return_value = {'metricFilters': [_filter(i, p) for i, p in enumerate(patterns)]}
    ## Every filter's metric has an alarm: these tests are about the pattern.
    alarmed = {('CISBenchmark', f'm{i}') for i in range(len(patterns))}
    d = CloudwatchTrails(('trail', 'arn:aws:logs:us-east-1:1:log-group:ct:*', 'ct'), 'ct', logs, alarmed)
    d._checkHasLogMetrics()
    return d.results


ORG_NAMES = ['AcceptHandshake', 'AttachPolicy', 'CancelHandshake', 'CreateAccount', 'CreateOrganization',
             'CreateOrganizationalUnit', 'CreatePolicy', 'DeclineHandshake', 'DeleteOrganization',
             'DeleteOrganizationalUnit', 'DeletePolicy', 'EnableAllFeatures', 'EnablePolicyType',
             'InviteAccountToOrganization', 'LeaveOrganization', 'DetachPolicy', 'DisablePolicyType',
             'MoveAccount', 'RemoveAccountFromOrganization', 'UpdateOrganizationalUnit', 'UpdatePolicy']
ORG_PATTERN = '{ ($.eventSource = organizations.amazonaws.com) && (' + ' || '.join(
    f'($.eventName = "{n}")' for n in ORG_NAMES) + ') }'


def test_org_metric_filter_missing_flagged():
    assert 'trailWOMAOrg15' in trails(['{ $.userIdentity.type = "Root" }'])


def test_org_metric_filter_present_passes():
    assert 'trailWOMAOrg15' not in trails([ORG_PATTERN])


def test_metric_filters_not_shared_between_log_groups():
    trails([ORG_PATTERN])
    assert 'trailWOMAOrg15' in trails(['{ $.userIdentity.type = "Root" }'])


def test_existing_cis_filters_now_match_real_patterns():
    """regexBuilder used to emit a literal backslash plus an end anchor, so
    every CIS metric filter rule fired even when the filter existed."""
    r = trails(['{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && '
                '$.eventType != "AwsServiceEvent" }',
                '{ ($.eventName = CreateTrail) || ($.eventName = UpdateTrail) || ($.eventName = DeleteTrail) || '
                '($.eventName = StartLogging) || ($.eventName = StopLogging) }'])
    assert 'trailWOMAroot1' not in r and 'trailWOMATrail5' not in r
    assert 'trailWOMAVPC14' in r
