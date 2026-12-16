"""CIS metric-filter rules (trailWOMA*) against the exact CIS AWS Foundations
filter patterns (v1.4 to v7.0 text, as quoted in prowler 5.55.0
compliance/aws/cis_*_aws.json), plus spacing / quote variants AWS accepts.

Before ba0e72c, regexBuilder emitted r"\\" + "$..." : a literal backslash then
an end anchor, so no pattern ever matched and every trailWOMA rule fired.
"""
import os
import re
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.cloudwatch.drivers.CloudwatchTrails import CloudwatchTrails  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


@pytest.fixture(autouse=True)
def _cfg():
    Config.init()
    yield
    Config.init()


def _filter(i, pattern):
    return {'filterName': f'f{i}', 'filterPattern': pattern,
            'metricTransformations': [{'metricName': f'm{i}', 'metricNamespace': 'CISBenchmark', 'metricValue': '1'}]}


def run(patterns):
    logs = MagicMock()
    logs.describe_log_groups.return_value = {'logGroups': [{'logGroupName': 'ct', 'metricFilterCount': len(patterns)}]}
    logs.describe_metric_filters.return_value = {'metricFilters': [_filter(i, p) for i, p in enumerate(patterns)]}
    ## Every filter's metric has an alarm: these tests are about the pattern.
    alarmed = {('CISBenchmark', f'm{i}') for i in range(len(patterns))}
    d = CloudwatchTrails(('trail', 'arn:aws:logs:us-east-1:1:log-group:ct:*', 'ct'), 'ct', logs, alarmed)
    d._checkHasLogMetrics()
    return d.results


ORG18 = ['AcceptHandshake', 'AttachPolicy', 'CreateAccount', 'CreateOrganizationalUnit', 'CreatePolicy',
         'DeclineHandshake', 'DeleteOrganization', 'DeleteOrganizationalUnit', 'DeletePolicy', 'DetachPolicy',
         'DisablePolicyType', 'EnablePolicyType', 'InviteAccountToOrganization', 'LeaveOrganization',
         'MoveAccount', 'RemoveAccountFromOrganization', 'UpdatePolicy', 'UpdateOrganizationalUnit']

# rule id -> exact CIS patterns (label: benchmark version + control)
CIS = {
    'trailWOMAroot1': {
        '1.4-3.0 4.3': '{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != "AwsServiceEvent" }',
        '4.0-7.0 4.3': '{ $.userIdentity.type = Root && $.userIdentity.invokedBy NOT EXISTS && $.eventType != AwsServiceEvent }',
    },
    'trailWOMAunauthAPI2': {
        '1.4-3.0 4.1': '{ ($.errorCode = "*UnauthorizedOperation") || ($.errorCode = "AccessDenied*") || ($.sourceIPAddress!="delivery.logs.amazonaws.com") || ($.eventName!="HeadBucket") }',
        '1.4 4.1 unquoted': '{ ($.errorCode = *UnauthorizedOperation) || ($.errorCode = AccessDenied*) || ($.sourceIPAddress!=delivery.logs.amazonaws.com) || ($.eventName!=HeadBucket) }',
        '4.0-7.0 4.1': '{ ($.errorCode =*UnauthorizedOperation) || ($.errorCode =AccessDenied*) && ($.sourceIPAddress!=delivery.logs.amazonaws.com) && ($.eventName!=HeadBucket) }',
    },
    'trailWOMAnoMFA3': {
        '1.4-3.0 4.2 short': '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") }',
        '1.4-3.0 4.2 long': '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") && ($.userIdentity.type = "IAMUser") && ($.responseElements.ConsoleLogin = "Success") }',
        '4.0-7.0 4.2 short': '{ ($.eventName = ConsoleLogin) && ($.additionalEventData.MFAUsed != Yes) }',
    },
    'trailWOMAalarm4': {
        '1.4-7.0 4.4': '{($.eventName=DeleteGroupPolicy)||($.eventName=DeleteRolePolicy)||($.eventName=DeleteUserPolicy)||($.eventName=PutGroupPolicy)||($.eventName=PutRolePolicy)||($.eventName=PutUserPolicy)||($.eventName=CreatePolicy)||($.eventName=DeletePolicy)||($.eventName=CreatePolicyVersion)||($.eventName=DeletePolicyVersion)||($.eventName=AttachRolePolicy)||($.eventName=DetachRolePolicy)||($.eventName=AttachUserPolicy)||($.eventName=DetachUserPolicy)||($.eventName=AttachGroupPolicy)||($.eventName=DetachGroupPolicy)}',
    },
    'trailWOMATrail5': {
        '1.4-7.0 4.5': '{ ($.eventName = CreateTrail) || ($.eventName = UpdateTrail) || ($.eventName = DeleteTrail) || ($.eventName = StartLogging) || ($.eventName = StopLogging) }',
    },
    'trailWOMAAuthFail6': {
        '1.4-3.0 4.6': '{ ($.eventName = ConsoleLogin) && ($.errorMessage = "Failed authentication") }',
    },
    'trailWOMACMK7': {
        '1.4-7.0 4.7': '{($.eventSource = kms.amazonaws.com) && (($.eventName=DisableKey)||($.eventName=ScheduleKeyDeletion)) }',
    },
    'trailWOMAS3Policy8': {
        '1.4-7.0 4.8': '{ ($.eventSource = s3.amazonaws.com) && (($.eventName = PutBucketAcl) || ($.eventName = PutBucketPolicy) || ($.eventName = PutBucketCors) || ($.eventName = PutBucketLifecycle) || ($.eventName = PutBucketReplication) || ($.eventName = DeleteBucketPolicy) || ($.eventName = DeleteBucketCors) || ($.eventName = DeleteBucketLifecycle) || ($.eventName = DeleteBucketReplication)) }',
    },
    'trailWOMAConfig9': {
        '1.4-7.0 4.9': '{ ($.eventSource = config.amazonaws.com) && (($.eventName=StopConfigurationRecorder)||($.eventName=DeleteDeliveryChannel)||($.eventName=PutDeliveryChannel)||($.eventName=PutConfigurationRecorder)) }',
    },
    'trailWOMASecGroup10': {
        '1.4-4.0 4.10': '{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupEgress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) }',
        '5.0-7.0 4.10': '{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupEgress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) || ($.eventName = ModifySecurityGroupRules) }',
    },
    'trailWOMANACL11': {
        '1.4-7.0 4.11': '{ ($.eventName = CreateNetworkAcl) || ($.eventName = CreateNetworkAclEntry) || ($.eventName = DeleteNetworkAcl) || ($.eventName = DeleteNetworkAclEntry) || ($.eventName = ReplaceNetworkAclEntry) || ($.eventName = ReplaceNetworkAclAssociation) }',
    },
    'trailWOMAGateway12': {
        '1.4-7.0 4.12': '{ ($.eventName = CreateCustomerGateway) || ($.eventName = DeleteCustomerGateway) || ($.eventName = AttachInternetGateway) || ($.eventName = CreateInternetGateway) || ($.eventName = DeleteInternetGateway) || ($.eventName = DetachInternetGateway) }',
    },
    'trailWOMARouteTable13': {
        '1.4-2.0 4.13': '{ ($.eventName = CreateRoute) || ($.eventName = CreateRouteTable) || ($.eventName = ReplaceRoute) || ($.eventName = ReplaceRouteTableAssociation) || ($.eventName = DeleteRouteTable) || ($.eventName = DeleteRoute) || ($.eventName = DisassociateRouteTable) }',
        '3.0 4.13': '{($.eventSource = ec2.amazonaws.com) && ($.eventName =CreateRoute) || ($.eventName = CreateRouteTable) || ($.eventName =ReplaceRoute) || ($.eventName = ReplaceRouteTableAssociation) || ($.eventName= DeleteRouteTable) || ($.eventName = DeleteRoute) || ($.eventName =DisassociateRouteTable) }',
        '4.0-7.0 4.13': '{($.eventSource = ec2.amazonaws.com) && ($.eventName = CreateRoute) || ($.eventName = CreateRouteTable) || ($.eventName = ReplaceRoute) || ($.eventName = ReplaceRouteTableAssociation) || ($.eventName = DeleteRouteTable) || ($.eventName = DeleteRoute) || ($.eventName = DisassociateRouteTable) }',
    },
    'trailWOMAVPC14': {
        '1.4-7.0 4.14': '{ ($.eventName = CreateVpc) || ($.eventName = DeleteVpc) || ($.eventName = ModifyVpcAttribute) || ($.eventName = AcceptVpcPeeringConnection) || ($.eventName = CreateVpcPeeringConnection) || ($.eventName = DeleteVpcPeeringConnection) || ($.eventName = RejectVpcPeeringConnection) || ($.eventName = AttachClassicLinkVpc) || ($.eventName = DetachClassicLinkVpc) || ($.eventName = DisableVpcClassicLink) || ($.eventName = EnableVpcClassicLink) }',
    },
    'trailWOMAOrg15': {
        '1.4-3.0 4.15': '{ ($.eventSource = organizations.amazonaws.com) && (' + ' || '.join(f'($.eventName = "{n}")' for n in ORG18) + ') }',
        '4.0-7.0 4.15': '{ ($.eventSource = organizations.amazonaws.com) && (' + ' || '.join(f'($.eventName = {n})' for n in ORG18) + ') }',
    },
}
CASES = [(rule, label, p) for rule, pats in CIS.items() for label, p in pats.items()]
ALL_RULES = set(CIS)


def variants(p):
    """Spacing / quoting forms AWS stores the same filter in."""
    tight = re.sub(r'\s*(!=|=)\s*', r'\1', p)
    wide = re.sub(r'\s*(!=|=)\s*', r'  \1  ', p)
    quoted = re.sub(r'(=\s*)(?!")([A-Za-z*][\w*.]*)', r'\1"\2"', p)
    multiline = p.replace('||', '||\n ').replace('&&', '&&\n ')
    return {'as-is': p, 'tight': tight, 'wide': wide, 'quoted': quoted, 'multiline': multiline}


def test_every_rule_has_a_cis_pattern():
    assert ALL_RULES == {k for m in CloudwatchTrails.CISMetricsMap for k in m}


@pytest.mark.parametrize('rule,label,pattern', CASES, ids=[f'{r}-{l}' for r, l, _ in CASES])
def test_exact_cis_pattern_passes(rule, label, pattern):
    for name, v in variants(pattern).items():
        assert rule not in run([v]), f'{rule} {label} ({name}) should pass: {v}'


def test_all_cis_filters_together_clear_every_rule():
    assert not (ALL_RULES & set(run([p for _, _, p in CASES])))


def old_regex_builder(rules):
    # verbatim copy of the pre-fix builder (main @ 4f7b12f)
    return [r"\\" + r[0] + r"\s*\\" + r[1] + r"\s*[\'\"]*" + r[2] + r"[\'\"]*" for r in rules]


def test_before_fix_every_rule_fired_on_exact_cis_filters(monkeypatch):
    monkeypatch.setattr(CloudwatchTrails, 'regexBuilder', lambda self, rules: old_regex_builder(rules))
    fired = set(run([p for _, _, p in CASES])) & ALL_RULES
    assert fired == ALL_RULES   # old behaviour: all 15 flagged although every CIS filter exists


def drop(p, name):
    return re.sub(r'\|\|\s*\(\$\.eventName\s*=\s*"?' + name + r'"?\)', '', p)


WRONG = [
    ('trailWOMAroot1', 'type is IAMUser', '{ $.userIdentity.type = "IAMUser" }'),
    ('trailWOMAunauthAPI2', 'only AccessDenied', '{ ($.errorCode = "AccessDenied*") }'),
    ('trailWOMAnoMFA3', 'MFAUsed = Yes (inverted)', '{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed = "Yes") }'),
    ('trailWOMAnoMFA3', 'no MFA clause', '{ ($.eventName = "ConsoleLogin") }'),
    ('trailWOMAalarm4', 'CreatePolicyVersion but no CreatePolicy',
     CIS['trailWOMAalarm4']['1.4-7.0 4.4'].replace('($.eventName=CreatePolicy)||', '')),
    ('trailWOMATrail5', 'no StopLogging', CIS['trailWOMATrail5']['1.4-7.0 4.5'].replace(' || ($.eventName = StopLogging)', '')),
    ('trailWOMATrail5', 'StopLogging negated', CIS['trailWOMATrail5']['1.4-7.0 4.5'].replace('($.eventName = StopLogging)', '($.eventName != StopLogging)')),
    ('trailWOMAAuthFail6', 'no errorMessage', '{ ($.eventName = ConsoleLogin) }'),
    ('trailWOMACMK7', 'wrong eventSource', CIS['trailWOMACMK7']['1.4-7.0 4.7'].replace('kms.amazonaws.com', 'iam.amazonaws.com')),
    ('trailWOMAS3Policy8', 'no eventSource', CIS['trailWOMAS3Policy8']['1.4-7.0 4.8'].replace('($.eventSource = s3.amazonaws.com) && ', '')),
    ('trailWOMAConfig9', 'no StopConfigurationRecorder', CIS['trailWOMAConfig9']['1.4-7.0 4.9'].replace('($.eventName=StopConfigurationRecorder)||', '')),
    ('trailWOMASecGroup10', 'no DeleteSecurityGroup', drop(CIS['trailWOMASecGroup10']['1.4-4.0 4.10'], 'DeleteSecurityGroup')),
    ('trailWOMANACL11', 'CreateNetworkAclEntry but no CreateNetworkAcl',
     CIS['trailWOMANACL11']['1.4-7.0 4.11'].replace('($.eventName = CreateNetworkAcl) || ', '')),
    ('trailWOMAGateway12', 'no DetachInternetGateway', drop(CIS['trailWOMAGateway12']['1.4-7.0 4.12'], 'DetachInternetGateway')),
    ('trailWOMARouteTable13', 'CreateRouteTable but no CreateRoute',
     CIS['trailWOMARouteTable13']['1.4-2.0 4.13'].replace('($.eventName = CreateRoute) || ', '')),
    ('trailWOMAVPC14', 'no CreateVpc', CIS['trailWOMAVPC14']['1.4-7.0 4.14'].replace('($.eventName = CreateVpc) || ', '')),
    ('trailWOMAOrg15', 'no LeaveOrganization', drop(CIS['trailWOMAOrg15']['1.4-3.0 4.15'], 'LeaveOrganization')),
    ('trailWOMAOrg15', 'no eventSource', CIS['trailWOMAOrg15']['4.0-7.0 4.15'].replace('($.eventSource = organizations.amazonaws.com) && ', '')),
]


@pytest.mark.parametrize('rule,why,pattern', WRONG, ids=[f'{r}-{w}' for r, w, _ in WRONG])
def test_missing_or_wrong_filter_still_fails(rule, why, pattern):
    assert pattern not in {p for _, _, p in CASES}   # the mutation really changed it
    assert rule in run([pattern]), why


def test_clauses_split_across_two_filters_do_not_count():
    a = '{ ($.eventSource = kms.amazonaws.com) }'
    b = '{ ($.eventName = DisableKey) || ($.eventName = ScheduleKeyDeletion) }'
    assert 'trailWOMACMK7' in run([a, b])


def test_unrelated_filter_only_flags_all():
    assert ALL_RULES <= set(run(['{ $.eventName = "GetObject" }']))


# ---------------------------------------------------------------------- #
# An alarm must watch the metric filter's metric (Prowler
# check_cloudwatch_log_metric_filter: filter -> metric -> DescribeAlarms).
# ---------------------------------------------------------------------- #
from services.cloudwatch.Cloudwatch import Cloudwatch  # noqa: E402

ROOT_CIS = CIS['trailWOMAroot1']['1.4-3.0 4.3']


def runAlarmed(filters, alarms):
    logs = MagicMock()
    logs.describe_log_groups.return_value = {'logGroups': [{'logGroupName': 'ct', 'metricFilterCount': len(filters)}]}
    logs.describe_metric_filters.return_value = {'metricFilters': filters}
    d = CloudwatchTrails(('trail', 'arn:aws:logs:us-east-1:1:log-group:ct:*', 'ct'), 'ct', logs,
                         Cloudwatch.alarmedMetrics(alarms))
    d._checkHasLogMetrics()
    return d.results


def test_cis_filter_without_alarm_fails_with_filter_and_metric_named():
    r = runAlarmed([_filter(0, ROOT_CIS)], [])
    assert r['trailWOMAroot1'][0] == -1
    assert 'f0' in r['trailWOMAroot1'][1] and 'CISBenchmark/m0' in r['trailWOMAroot1'][1]


def test_every_exact_cis_filter_without_alarms_fails_every_rule():
    filters = [_filter(i, p) for i, (_, _, p) in enumerate(CASES)]
    r = runAlarmed(filters, [])
    assert ALL_RULES <= set(r)
    assert all(r[k][1] and 'no CloudWatch alarm' in r[k][1] for k in ALL_RULES)


def test_alarm_on_another_metric_or_namespace_does_not_count():
    alarms = [{'AlarmName': 'a', 'MetricName': 'm0', 'Namespace': 'Other'},
              {'AlarmName': 'b', 'MetricName': 'RootUsage', 'Namespace': 'CISBenchmark'}]
    assert runAlarmed([_filter(0, ROOT_CIS)], alarms)['trailWOMAroot1'][0] == -1


def test_alarm_on_filter_metric_passes():
    alarms = [{'AlarmName': 'root', 'MetricName': 'm0', 'Namespace': 'CISBenchmark'}]
    assert 'trailWOMAroot1' not in runAlarmed([_filter(0, ROOT_CIS)], alarms)


def test_metric_math_alarm_on_filter_metric_passes():
    alarms = [{'AlarmName': 'math', 'Metrics': [
        {'Id': 'e1', 'Expression': 'm1 > 0'},
        {'Id': 'm1', 'MetricStat': {'Metric': {'Namespace': 'CISBenchmark', 'MetricName': 'm0'},
                                    'Period': 300, 'Stat': 'Sum'}}]}]
    assert 'trailWOMAroot1' not in runAlarmed([_filter(0, ROOT_CIS)], alarms)


def test_second_matching_filter_with_alarm_passes():
    """Two filters match the CIS pattern; only the second one's metric has an alarm."""
    alarms = [{'AlarmName': 'root', 'MetricName': 'm1', 'Namespace': 'CISBenchmark'}]
    assert 'trailWOMAroot1' not in runAlarmed([_filter(0, ROOT_CIS), _filter(1, ROOT_CIS)], alarms)


def test_alarm_on_non_matching_filter_does_not_count():
    alarms = [{'AlarmName': 'x', 'MetricName': 'm1', 'Namespace': 'CISBenchmark'}]
    r = runAlarmed([_filter(0, ROOT_CIS), _filter(1, '{ $.eventName = "GetObject" }')], alarms)
    assert r['trailWOMAroot1'][0] == -1
