"""Stubber tests for shubOpenCriticalExposures and shubNotCentrallyConfigured.

Stubber validates every request (including the OCSF filter) and response
against the botocore model. The filter itself has not been run against a live
account; see the comment on SecurityhubCommon.OPEN_EXPOSURE_FILTERS.
"""
import os
import sys

import boto3
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.securityhub.drivers.SecurityhubCommon import SecurityhubCommon  # noqa: E402

ACCT = '123456789012'
HUBV2 = {'HubV2Arn': f'arn:aws:securityhub:us-east-1:{ACCT}:hubv2/default',
         'SubscribedAt': '2026-01-01T00:00:00Z'}
EXPO = 'shubOpenCriticalExposures'
CENT = 'shubNotCentrallyConfigured'


def _sh():
    s = boto3.session.Session(aws_access_key_id='x', aws_secret_access_key='x', region_name='us-east-1')
    return s.client('securityhub')


def _driver(sh, enabled=True, region='us-east-1', aggregators=()):
    detail = {'_region': region, '_enabled': enabled,
              '_hub': {'HubArn': 'h'} if enabled else None,
              '_standards': [], '_aggregators': list(aggregators), '_products': [],
              '_unprocessedFindings': 0}
    return SecurityhubCommon(detail, sh, 'cis-aws-foundations-benchmark')


def _stats(*pairs):
    return {'GroupByResults': [{'GroupByField': 'severity', 'GroupByValues': [
        {'FieldValue': v, 'Count': c} for v, c in pairs]}]}


REGION_FILTER = {'FieldName': 'cloud.region', 'Filter': {'Value': 'us-east-1', 'Comparison': 'EQUALS'}}
_COMP = dict(SecurityhubCommon.OPEN_EXPOSURE_FILTERS['CompositeFilters'][0])
_COMP['StringFilters'] = _COMP['StringFilters'] + [REGION_FILTER]
STATS_PARAMS = {'GroupByRules': [{'Filters': {'CompositeFilters': [_COMP]},
                                  'GroupByField': 'severity'}]}


def _runExpo(sh, *stub):
    with Stubber(sh) as st:
        for s in stub:
            s(st)
        d = _driver(sh)
        d._checkShubOpenCriticalExposures()
        st.assert_no_pending_responses()
    return d.results[EXPO]


# ---- shubOpenCriticalExposures -------------------------------------------- #

def test_exposure_filter_targets_open_high_and_critical_exposures():
    f = SecurityhubCommon.OPEN_EXPOSURE_FILTERS['CompositeFilters'][0]
    assert f['Operator'] == 'AND'
    assert f['StringFilters'] == [{'FieldName': 'finding_info.types',
                                   'Filter': {'Value': 'Exposure/', 'Comparison': 'PREFIX'}}]
    nums = {n['FieldName']: n['Filter'] for n in f['NumberFilters']}
    assert nums == {'status_id': {'Gte': 1, 'Lte': 2}, 'severity_id': {'Gte': 4, 'Lte': 6}}


def test_exposures_zero_passes():
    sh = _sh()
    r = _runExpo(sh, lambda st: st.add_response('describe_security_hub_v2', HUBV2),
                 lambda st: st.add_response('get_finding_statistics_v2', _stats(), STATS_PARAMS))
    assert r == [1, 'No open critical or high exposure findings']


def test_exposures_empty_response_passes():
    sh = _sh()
    r = _runExpo(sh, lambda st: st.add_response('describe_security_hub_v2', HUBV2),
                 lambda st: st.add_response('get_finding_statistics_v2', {}, STATS_PARAMS))
    assert r[0] == 1


def test_exposures_nonzero_fails_with_counts_only():
    sh = _sh()
    r = _runExpo(sh, lambda st: st.add_response('describe_security_hub_v2', HUBV2),
                 lambda st: st.add_response('get_finding_statistics_v2',
                                            _stats(('Critical', 2), ('High', 5)), STATS_PARAMS))
    assert r == [-1, '7 open exposure finding(s): 2 critical, 5 high']


def test_exposures_fatal_counts_as_critical():
    sh = _sh()
    r = _runExpo(sh, lambda st: st.add_response('describe_security_hub_v2', HUBV2),
                 lambda st: st.add_response('get_finding_statistics_v2',
                                            _stats(('FATAL', 1), ('High', 0)), STATS_PARAMS))
    assert r == [-1, '1 open exposure finding(s): 1 critical, 0 high']


def test_exposures_v2_not_enabled_is_info():
    sh = _sh()
    r = _runExpo(sh, lambda st: st.add_client_error(
        'describe_security_hub_v2', 'ResourceNotFoundException', http_status_code=404))
    assert r[0] == 0 and 'securityHubV2NotEnabled' in r[1]


def test_exposures_without_essentials_plan_is_info():
    sh = _sh()
    r = _runExpo(sh, lambda st: st.add_response('describe_security_hub_v2',
                                                dict(HUBV2, SecurityHubPlan='SECURITYHUB')))
    assert r[0] == 0 and 'Essentials' in r[1]


def test_exposures_essentials_plan_is_evaluated():
    sh = _sh()
    r = _runExpo(sh, lambda st: st.add_response('describe_security_hub_v2',
                                                dict(HUBV2, SecurityHubPlan='SECURITYHUB_ESSENTIALS')),
                 lambda st: st.add_response('get_finding_statistics_v2', _stats(('High', 1)), STATS_PARAMS))
    assert r[0] == -1


def test_exposures_access_denied_is_info():
    sh = _sh()
    r = _runExpo(sh, lambda st: st.add_client_error(
        'describe_security_hub_v2', 'AccessDeniedException', http_status_code=403))
    assert r == [0, 'Unable to evaluate (AccessDeniedException)']
    r = _runExpo(sh, lambda st: st.add_response('describe_security_hub_v2', HUBV2),
                 lambda st: st.add_client_error('get_finding_statistics_v2', 'AccessDeniedException',
                                                http_status_code=403))
    assert r == [0, 'Unable to evaluate (AccessDeniedException)']


def test_exposures_runs_when_cspm_is_off():
    """The new Security Hub is separate from CSPM's describe_hub."""
    sh = _sh()
    with Stubber(sh) as st:
        st.add_response('describe_security_hub_v2', HUBV2)
        st.add_response('get_finding_statistics_v2', _stats(), STATS_PARAMS)
        d = _driver(sh, enabled=False)
        d._checkShubOpenCriticalExposures()
    assert d.results[EXPO][0] == 1


def test_hub_v2_read_once_for_both_checks():
    sh = _sh()
    with Stubber(sh) as st:
        st.add_response('describe_security_hub_v2', HUBV2)
        st.add_response('get_finding_statistics_v2', _stats(), STATS_PARAMS)
        d = _driver(sh)
        d._checkSecurityHubV2NotEnabled()
        d._checkShubOpenCriticalExposures()
        st.assert_no_pending_responses()
    assert d.results['securityHubV2NotEnabled'][0] == 1
    assert d.results[EXPO][0] == 1


# ---- shubNotCentrallyConfigured ------------------------------------------- #

ASSOC_PARAMS = {'Filters': {'AssociationType': 'APPLIED', 'AssociationStatus': 'SUCCESS'}}


def _org(ctype, status='ENABLED'):
    return {'AutoEnable': False, 'OrganizationConfiguration': {'ConfigurationType': ctype, 'Status': status}}


def _assoc(pid, target='r-abcd', ttype='ROOT'):
    return {'ConfigurationPolicyId': pid, 'TargetId': target, 'TargetType': ttype,
            'AssociationType': 'APPLIED', 'AssociationStatus': 'SUCCESS'}


def _runCent(sh, *stub, enabled=True, aggregators=()):
    with Stubber(sh) as st:
        for s in stub:
            s(st)
        d = _driver(sh, enabled=enabled, aggregators=aggregators)
        d._checkShubNotCentrallyConfigured()
        st.assert_no_pending_responses()
    return d.results[CENT]


def test_central_local_fails():
    sh = _sh()
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', _org('LOCAL')))
    assert r[0] == -1 and 'LOCAL' in r[1]


def test_central_missing_configuration_is_local():
    sh = _sh()
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', {'AutoEnable': True}))
    assert r[0] == -1 and 'LOCAL' in r[1]


def test_central_with_policy_passes():
    sh = _sh()
    pid = 'a1b2c3d4-5678-90ab-cdef-EXAMPLE11111'
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', _org('CENTRAL')),
                 lambda st: st.add_response('list_configuration_policy_associations', {
                     'ConfigurationPolicyAssociationSummaries': [_assoc(pid)]}, ASSOC_PARAMS))
    assert r == [1, 'Central configuration with a policy applied to ROOT r-abcd']


def test_central_self_managed_only_fails_after_all_pages():
    sh = _sh()
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', _org('CENTRAL')),
                 lambda st: st.add_response('list_configuration_policy_associations', {
                     'ConfigurationPolicyAssociationSummaries': [
                         _assoc('SELF_MANAGED_SECURITY_HUB', 'ou-ab12-cdef3456', 'ORGANIZATIONAL_UNIT')],
                     'NextToken': 't'}, ASSOC_PARAMS),
                 lambda st: st.add_response('list_configuration_policy_associations', {
                     'ConfigurationPolicyAssociationSummaries': []}, dict(ASSOC_PARAMS, NextToken='t')))
    assert r[0] == -1 and 'no configuration policy' in r[1]


def test_central_policy_on_second_page_passes():
    sh = _sh()
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', _org('CENTRAL')),
                 lambda st: st.add_response('list_configuration_policy_associations', {
                     'ConfigurationPolicyAssociationSummaries': [], 'NextToken': 't'}, ASSOC_PARAMS),
                 lambda st: st.add_response('list_configuration_policy_associations', {
                     'ConfigurationPolicyAssociationSummaries': [_assoc('p-1', ACCT, 'ACCOUNT')]},
                     dict(ASSOC_PARAMS, NextToken='t')))
    assert r[0] == 1


def test_central_pending_is_info_failed_fails():
    sh = _sh()
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', _org('CENTRAL', 'PENDING')))
    assert r[0] == 0
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', _org('CENTRAL', 'FAILED')))
    assert r[0] == -1 and 'FAILED' in r[1]


def test_central_not_admin_is_info():
    """Standalone, member and non-administrator organization accounts."""
    sh = _sh()
    r = _runCent(sh, lambda st: st.add_client_error(
        'describe_organization_configuration', 'InvalidAccessException', http_status_code=401))
    assert r[0] == 0 and 'delegated administrator' in r[1]


def test_central_access_denied_is_info():
    sh = _sh()
    r = _runCent(sh, lambda st: st.add_client_error(
        'describe_organization_configuration', 'AccessDeniedException', http_status_code=403))
    assert r == [0, 'Unable to evaluate (AccessDeniedException)']
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', _org('CENTRAL')),
                 lambda st: st.add_client_error('list_configuration_policy_associations',
                                                'AccessDeniedException', http_status_code=403))
    assert r == [0, 'Unable to evaluate (AccessDeniedException)']


def test_central_cspm_disabled_is_info_without_calls():
    sh = _sh()
    r = _runCent(sh, enabled=False)
    assert r[0] == 0 and 'shubNotEnabled' in r[1]


# ---- request enums, region handling, fail-soft ---------------------------- #

def _enumErrors(shape, value, path='$'):
    """Stubber checks types but not enum values; walk the request here."""
    errs = []
    if shape.type_name == 'structure':
        for k, v in value.items():
            errs += _enumErrors(shape.members[k], v, f'{path}.{k}')
    elif shape.type_name == 'list':
        for i, v in enumerate(value):
            errs += _enumErrors(shape.member, v, f'{path}[{i}]')
    elif getattr(shape, 'enum', None) and value not in shape.enum:
        errs.append(f'{path}={value!r}')
    return errs


def test_requests_use_model_enum_values():
    model = _sh().meta.service_model
    for op, params in (('GetFindingStatisticsV2', STATS_PARAMS),
                       ('ListConfigurationPolicyAssociations', ASSOC_PARAMS)):
        assert _enumErrors(model.operation_model(op).input_shape, params) == [], op


def test_enum_walker_catches_a_wrong_field():
    model = _sh().meta.service_model
    bad = {'GroupByRules': [{'GroupByField': 'severity', 'Filters': {'CompositeFilters': [{
        'StringFilters': [{'FieldName': 'metadata.product.feature.uid',
                           'Filter': {'Value': 'x', 'Comparison': 'EQUALS'}}]}]}}]}
    assert _enumErrors(model.operation_model('GetFindingStatisticsV2').input_shape, bad)


def test_exposures_counted_for_this_region_only():
    """With an aggregator the home Region also sees linked Regions' findings."""
    sh = _sh()
    comp = dict(_COMP, StringFilters=_COMP['StringFilters'][:1] + [
        {'FieldName': 'cloud.region', 'Filter': {'Value': 'eu-west-1', 'Comparison': 'EQUALS'}}])
    params = {'GroupByRules': [{'Filters': {'CompositeFilters': [comp]}, 'GroupByField': 'severity'}]}
    with Stubber(sh) as st:
        st.add_response('describe_security_hub_v2', HUBV2)
        st.add_response('get_finding_statistics_v2', _stats(('High', 1)), params)
        d = _driver(sh, region='eu-west-1')
        d._checkShubOpenCriticalExposures()
        st.assert_no_pending_responses()
    assert d.results[EXPO][0] == -1


def test_exposures_rejected_filter_is_not_evaluated_not_clean():
    sh = _sh()
    r = _runExpo(sh, lambda st: st.add_response('describe_security_hub_v2', HUBV2),
                 lambda st: st.add_client_error('get_finding_statistics_v2', 'ValidationException',
                                                http_status_code=400))
    assert r == [0, 'Unable to evaluate (ValidationException)']
    r = _runExpo(sh, lambda st: st.add_response('describe_security_hub_v2', HUBV2),
                 lambda st: st.add_client_error('get_finding_statistics_v2', 'InvalidInputException',
                                                http_status_code=400))
    assert r[0] == 0


AGG_US = [{'FindingAggregatorArn': f'arn:aws:securityhub:us-east-1:{ACCT}:finding-aggregator/a1'}]
AGG_EU = [{'FindingAggregatorArn': f'arn:aws:securityhub:eu-west-1:{ACCT}:finding-aggregator/a1'}]


def test_central_declarative_policies_disabled_is_info():
    """AWS reports DISABLED while Security Hub CSPM declarative policies are in use."""
    sh = _sh()
    for ctype in ('CENTRAL', 'LOCAL'):
        r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration',
                                                    _org(ctype, 'DISABLED')))
        assert r[0] == 0 and 'DISABLED' in r[1]


def test_central_linked_region_is_info_without_listing():
    sh = _sh()
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', _org('CENTRAL')),
                 aggregators=AGG_EU)
    assert r == [0, 'Central configuration is managed from the home Region eu-west-1']


def test_central_home_region_is_evaluated():
    sh = _sh()
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', _org('CENTRAL')),
                 lambda st: st.add_response('list_configuration_policy_associations', {
                     'ConfigurationPolicyAssociationSummaries': []}, ASSOC_PARAMS),
                 aggregators=AGG_US)
    assert r[0] == -1


def test_central_local_still_fails_in_every_region():
    sh = _sh()
    r = _runCent(sh, lambda st: st.add_response('describe_organization_configuration', _org('LOCAL')),
                 aggregators=AGG_EU)
    assert r[0] == -1
