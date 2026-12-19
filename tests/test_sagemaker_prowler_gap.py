"""Prowler-gap rules for SageMaker (lane L4): one flagged and one clean case
per rule, plus the collectors that feed them. Real boto3 sagemaker client
wrapped in botocore Stubber (real API shapes); no network calls.
"""
import json
import os
import sys
from datetime import datetime, timezone

import boto3
import pytest
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.sagemaker.Sagemaker import Sagemaker  # noqa: E402
from services.sagemaker.drivers.DomainDriver import DomainDriver  # noqa: E402
from services.sagemaker.drivers.EndpointConfigDriver import EndpointConfigDriver  # noqa: E402
from services.sagemaker.drivers.FeatureGroupDriver import FeatureGroupDriver  # noqa: E402
from services.sagemaker.drivers.SagemakerAccount import SagemakerAccount  # noqa: E402
from utils.Config import Config  # noqa: E402

ACCT = '111122223333'
REGION = 'us-east-1'
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
KEY = f'arn:aws:kms:{REGION}:{ACCT}:key/1234abcd-12ab-34cd-56ef-1234567890ab'
CLARIFY_IMG = f'205585389593.dkr.ecr.{REGION}.amazonaws.com/sagemaker-clarify-processing:1.0'
OTHER_IMG = f'{ACCT}.dkr.ecr.{REGION}.amazonaws.com/preprocess:latest'


class _NoDel(Sagemaker):
    def __del__(self):   # Service.__del__ writes scan output; not wanted in unit tests
        pass


@pytest.fixture
def svc():
    Config.set('_SS_PARAMS', {})
    s = _NoDel.__new__(_NoDel)
    s.tags = []
    s.region = REGION
    s.registerItems = lambda objType, items, idFn=None: items
    s.sagemakerClient = boto3.client('sagemaker', region_name=REGION,
                                     aws_access_key_id='x', aws_secret_access_key='x')
    return s


def _run(driver, method, key):
    getattr(driver, method)()
    return driver.results.get(key)


# ---------------------------------------------------------------------- #
# EndpointConfigKmsEncryption
# ---------------------------------------------------------------------- #
def test_endpoint_config_without_kms_flagged():
    d = EndpointConfigDriver({'EndpointConfigName': 'c1', 'ProductionVariants': []}, None)
    assert _run(d, '_checkEndpointConfigKmsEncryption', 'EndpointConfigKmsEncryption')[0] == -1


def test_endpoint_config_with_kms_clean():
    d = EndpointConfigDriver({'EndpointConfigName': 'c1', 'KmsKeyId': KEY}, None)
    assert _run(d, '_checkEndpointConfigKmsEncryption', 'EndpointConfigKmsEncryption')[0] == 1


# ---------------------------------------------------------------------- #
# FeatureGroupOfflineStoreNoCmk
# ---------------------------------------------------------------------- #
def _fg(offline):
    fg = {'FeatureGroupName': 'fg1', 'FeatureGroupArn': f'arn:aws:sagemaker:{REGION}:{ACCT}:feature-group/fg1'}
    if offline is not None:
        fg['OfflineStoreConfig'] = {'S3StorageConfig': offline}
    return FeatureGroupDriver(fg, None)


def test_feature_group_offline_store_without_cmk_flagged():
    assert _run(_fg({'S3Uri': 's3://b/fs'}), '_checkFeatureGroupOfflineStoreNoCmk',
                'FeatureGroupOfflineStoreNoCmk')[0] == -1


def test_feature_group_offline_store_with_cmk_clean():
    assert _run(_fg({'S3Uri': 's3://b/fs', 'KmsKeyId': KEY}), '_checkFeatureGroupOfflineStoreNoCmk',
                'FeatureGroupOfflineStoreNoCmk')[0] == 1


def test_feature_group_online_only_not_in_scope():
    assert _run(_fg(None), '_checkFeatureGroupOfflineStoreNoCmk', 'FeatureGroupOfflineStoreNoCmk') is None


# ---------------------------------------------------------------------- #
# DomainSsoNotConfigured
# ---------------------------------------------------------------------- #
def _domain(**kw):
    return DomainDriver(dict({'DomainId': 'd-abc123', 'DomainName': 'studio'}, **kw), None)


def test_domain_iam_mode_flagged():
    status, msg = _run(_domain(AuthMode='IAM'), '_checkDomainSsoNotConfigured', 'DomainSsoNotConfigured')
    assert status == -1 and 'IAM' in msg


def test_domain_sso_without_identity_center_app_flagged():
    assert _run(_domain(AuthMode='SSO'), '_checkDomainSsoNotConfigured', 'DomainSsoNotConfigured')[0] == -1


def test_domain_sso_clean():
    d = _domain(AuthMode='SSO', SingleSignOnManagedApplicationInstanceId='ins-123')
    assert _run(d, '_checkDomainSsoNotConfigured', 'DomainSsoNotConfigured')[0] == 1


# ---------------------------------------------------------------------- #
# Region-level: ModelMonitorNotScheduled, ModelRegistryNoApprovedModel, ClarifyNotUsed
# ---------------------------------------------------------------------- #
def _acct(**signals):
    return SagemakerAccount(signals)


@pytest.mark.parametrize('sig,expected', [
    ({'scheduled': None, 'hasSchedules': False}, -1),
    ({'scheduled': None, 'hasSchedules': True}, -1),
    ({'scheduled': 'ms1', 'hasSchedules': True}, 1),
    ({'error': 'AccessDeniedException'}, 0),
])
def test_model_monitor(sig, expected):
    assert _run(_acct(monitoring=sig), '_checkModelMonitorNotScheduled', 'ModelMonitorNotScheduled')[0] == expected


@pytest.mark.parametrize('sig,expected', [
    ({'groups': 0, 'approved': None}, -1),
    ({'groups': 3, 'approved': None}, -1),
    ({'groups': 1, 'approved': 'g1'}, 1),
    ({'groups': 50, 'approved': None, 'truncated': True}, 0),
])
def test_model_registry(sig, expected):
    assert _run(_acct(registry=sig), '_checkModelRegistryNoApprovedModel',
                'ModelRegistryNoApprovedModel')[0] == expected


@pytest.mark.parametrize('sig,expected', [
    ({'job': None, 'scanned': 0, 'truncated': False}, -1),
    ({'job': 'clarify-bias', 'scanned': 4, 'truncated': False}, 1),
])
def test_clarify(sig, expected):
    assert _run(_acct(clarify=sig), '_checkClarifyNotUsed', 'ClarifyNotUsed')[0] == expected


def test_region_checks_out_of_scope_write_nothing():
    d = _acct(monitoring=None, registry=None, clarify=None)
    for m, k in [('_checkModelMonitorNotScheduled', 'ModelMonitorNotScheduled'),
                 ('_checkModelRegistryNoApprovedModel', 'ModelRegistryNoApprovedModel'),
                 ('_checkClarifyNotUsed', 'ClarifyNotUsed')]:
        assert _run(d, m, k) is None


# ---------------------------------------------------------------------- #
# Collectors (Stubber)
# ---------------------------------------------------------------------- #
def _sched(name, status):
    return {'MonitoringScheduleArn': f'arn:aws:sagemaker:{REGION}:{ACCT}:monitoring-schedule/{name}',
            'MonitoringScheduleName': name, 'CreationTime': NOW, 'LastModifiedTime': NOW,
            'MonitoringScheduleStatus': status}


def test_monitoring_signal_none_scheduled(svc):
    st = Stubber(svc.sagemakerClient)
    st.add_response('list_monitoring_schedules', {'MonitoringScheduleSummaries': []},
                    {'StatusEquals': 'Scheduled', 'MaxResults': 1})
    st.add_response('list_monitoring_schedules', {'MonitoringScheduleSummaries': [_sched('ms1', 'Stopped')]},
                    {'MaxResults': 1})
    with st:
        assert svc._monitoringSignal() == {'scheduled': None, 'hasSchedules': True}
        st.assert_no_pending_responses()


def test_monitoring_signal_scheduled(svc):
    st = Stubber(svc.sagemakerClient)
    st.add_response('list_monitoring_schedules', {'MonitoringScheduleSummaries': [_sched('ms1', 'Scheduled')]},
                    {'StatusEquals': 'Scheduled', 'MaxResults': 1})
    with st:
        assert svc._monitoringSignal()['scheduled'] == 'ms1'


def _group(name):
    return {'ModelPackageGroupName': name, 'CreationTime': NOW, 'ModelPackageGroupStatus': 'Completed',
            'ModelPackageGroupArn': f'arn:aws:sagemaker:{REGION}:{ACCT}:model-package-group/{name}'}


def test_registry_signal_stops_at_first_approved(svc):
    st = Stubber(svc.sagemakerClient)
    st.add_response('list_model_package_groups',
                    {'ModelPackageGroupSummaryList': [_group('g1'), _group('g2'), _group('g3')]},
                    {'MaxResults': 100})
    st.add_response('list_model_packages', {'ModelPackageSummaryList': []},
                    {'ModelPackageGroupName': 'g1', 'ModelApprovalStatus': 'Approved', 'MaxResults': 1})
    st.add_response('list_model_packages', {'ModelPackageSummaryList': [{
        'ModelPackageArn': f'arn:aws:sagemaker:{REGION}:{ACCT}:model-package/g2/1', 'CreationTime': NOW,
        'ModelPackageStatus': 'Completed', 'ModelApprovalStatus': 'Approved'}]},
        {'ModelPackageGroupName': 'g2', 'ModelApprovalStatus': 'Approved', 'MaxResults': 1})
    with st:
        assert svc._registrySignal() == {'groups': 2, 'approved': 'g2'}
        st.assert_no_pending_responses()


def _pjob(name):
    return {'ProcessingJobName': name, 'CreationTime': NOW, 'ProcessingJobStatus': 'Completed',
            'ProcessingJobArn': f'arn:aws:sagemaker:{REGION}:{ACCT}:processing-job/{name}'}


def _describePjob(name, image):
    return {'ProcessingJobName': name, 'ProcessingResources': {'ClusterConfig': {
        'InstanceCount': 1, 'InstanceType': 'ml.m5.xlarge', 'VolumeSizeInGB': 30}},
        'AppSpecification': {'ImageUri': image},
        'ProcessingJobArn': f'arn:aws:sagemaker:{REGION}:{ACCT}:processing-job/{name}',
        'ProcessingJobStatus': 'Completed', 'CreationTime': NOW}


def test_clarify_signal_describes_clarify_named_jobs_first(svc, monkeypatch):
    monkeypatch.setattr(Sagemaker, 'DESCRIBE_WORKERS', 1)
    st = Stubber(svc.sagemakerClient)
    st.add_response('list_processing_jobs',
                    {'ProcessingJobSummaries': [_pjob('prep-1'), _pjob('Clarify-Bias-1'), _pjob('prep-2')]},
                    {'SortBy': 'CreationTime', 'SortOrder': 'Descending', 'MaxResults': 100})
    st.add_response('describe_processing_job', _describePjob('Clarify-Bias-1', CLARIFY_IMG),
                    {'ProcessingJobName': 'Clarify-Bias-1'})
    with st:
        sig = svc._clarifySignal()
        st.assert_no_pending_responses()
    assert sig['job'] == 'Clarify-Bias-1'


def test_clarify_signal_no_clarify_job(svc, monkeypatch):
    monkeypatch.setattr(Sagemaker, 'DESCRIBE_WORKERS', 1)
    st = Stubber(svc.sagemakerClient)
    st.add_response('list_processing_jobs', {'ProcessingJobSummaries': [_pjob('prep-1')]},
                    {'SortBy': 'CreationTime', 'SortOrder': 'Descending', 'MaxResults': 100})
    st.add_response('describe_processing_job', _describePjob('prep-1', OTHER_IMG), {'ProcessingJobName': 'prep-1'})
    with st:
        assert svc._clarifySignal() == {'job': None, 'scanned': 1, 'truncated': False}


def test_region_resources_gated_and_domains_unsorted(svc):
    st = Stubber(svc.sagemakerClient)
    st.add_response('list_feature_groups', {'FeatureGroupSummaries': [{
        'FeatureGroupName': 'fg1', 'FeatureGroupArn': f'arn:aws:sagemaker:{REGION}:{ACCT}:feature-group/fg1',
        'CreationTime': NOW}]}, {'SortBy': 'CreationTime', 'SortOrder': 'Descending', 'MaxResults': 100})
    st.add_response('describe_feature_group', {
        'FeatureGroupName': 'fg1', 'FeatureGroupArn': f'arn:aws:sagemaker:{REGION}:{ACCT}:feature-group/fg1',
        'RecordIdentifierFeatureName': 'id', 'EventTimeFeatureName': 'ts', 'CreationTime': NOW,
        'FeatureDefinitions': [{'FeatureName': 'id', 'FeatureType': 'String'}],
        'OfflineStoreConfig': {'S3StorageConfig': {'S3Uri': 's3://b/fs'}}, 'NextToken': ''},
        {'FeatureGroupName': 'fg1'})
    # list_domains takes no SortBy
    st.add_response('list_domains', {'Domains': [{'DomainId': 'd-abc123', 'DomainName': 'studio'}]},
                    {'MaxResults': 100})
    st.add_response('describe_domain', {'DomainId': 'd-abc123', 'DomainName': 'studio', 'AuthMode': 'IAM'},
                    {'DomainId': 'd-abc123'})
    with st:
        # No endpoints, models or training jobs: no monitoring/registry/clarify calls
        out = svc.getRegionResources({'endpoints': [], 'models': [], 'trainingJobs': []})
        st.assert_no_pending_responses()
    assert out['signals'] == {'monitoring': None, 'registry': None, 'clarify': None}
    assert out['featureGroups'][0]['FeatureGroupName'] == 'fg1'
    assert out['domains'][0]['AuthMode'] == 'IAM'


@pytest.mark.parametrize('key', [
    'EndpointConfigKmsEncryption', 'FeatureGroupOfflineStoreNoCmk', 'DomainSsoNotConfigured',
    'ModelMonitorNotScheduled', 'ModelRegistryNoApprovedModel', 'ClarifyNotUsed',
])
def test_reporter_has_rule(key):
    with open(os.path.join(ROOT, 'services', 'sagemaker', 'sagemaker.reporter.json')) as f:
        rules = json.load(f)
    assert rules[key]['criticality'] in ('H', 'M', 'L') and rules[key]['ref']
