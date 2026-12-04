"""Stubbed tests for the re:Invent 2026 rule updates.

S3 ObjectsInIntelligentTier (bucket default storage class), Athena DuckDB
workgroups, Glue 6.x versions and Graviton workers, EBS Adaptive Volumes / TRIM /
multi-AZ, Bedrock AI cost budgets and lambdaRuntimeUpdate version ordering.

Clients are real botocore clients wrapped by botocore.stub.Stubber (request and
response shapes are validated against this botocore's models, so a test fails if
the model lacks a field the rule reads), pointed at an unroutable loopback
endpoint with dummy credentials. MagicMock stands in where only a call result
matters (CloudWatch datapoints, the old-botocore and AccessDenied paths).
"""
import datetime
import os
import sys
from unittest.mock import MagicMock

import boto3
import botocore
import pytest
from botocore.stub import Stubber, ANY

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.s3.drivers.S3Bucket import S3Bucket  # noqa: E402
from services.athena.drivers.AthenaWorkgroup import AthenaWorkgroup  # noqa: E402
from services.glue.drivers.JobDriver import JobDriver  # noqa: E402
from services.ec2.drivers.Ec2EbsVolume import Ec2EbsVolume  # noqa: E402
from services.bedrock.drivers.BedrockAccount import BedrockAccount  # noqa: E402
from services.lambda_.drivers.LambdaCommon import LambdaCommon  # noqa: E402

# Evaluator.__del__ writes to __fork/error.txt, which only exists in a full scan run.
pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCOUNT = '111122223333'
BUCKET = 'reinvent-test-bucket'


@pytest.fixture(autouse=True)
def _config():
    Config.init()
    Config.set('stsInfo', {'Account': ACCOUNT})
    yield
    Config.init()


def _client(svc):
    return boto3.client(svc, region_name='us-east-1', endpoint_url='https://127.0.0.1:1',
                        aws_access_key_id='testing', aws_secret_access_key='testing',
                        aws_session_token='testing')


def _clientError(code, op='Op'):
    return botocore.exceptions.ClientError({'Error': {'Code': code, 'Message': code}}, op)


# --------------------------------------------------------------------------- #
# S3 ObjectsInIntelligentTier: bucket default storage class
# --------------------------------------------------------------------------- #
def _s3Run(default=None, defaultError=None, objects=(), listError=None):
    s3 = _client('s3')
    st = Stubber(s3)
    if defaultError:
        st.add_client_error('get_bucket_default_storage_class', service_error_code=defaultError,
                            expected_params={'Bucket': BUCKET})
    else:
        st.add_response('get_bucket_default_storage_class',
                        {'DefaultStorageClassConfiguration': {'DefaultStorageClass': default}},
                        {'Bucket': BUCKET})
    if listError:
        st.add_client_error('list_objects_v2', service_error_code=listError)
    else:
        st.add_response('list_objects_v2',
                        {'Contents': [{'Key': f'k{i}', 'StorageClass': sc} for i, sc in enumerate(objects)]},
                        {'Bucket': BUCKET, 'MaxKeys': 10})
    obj = S3Bucket(BUCKET, s3)
    with st:
        obj._checkIntelligentTiering()
    st.assert_no_pending_responses()
    return obj


def test_s3_default_intelligent_tiering_passes():
    obj = _s3Run('INTELLIGENT_TIERING', objects=['INTELLIGENT_TIERING'])
    assert obj.results['ObjectsInIntelligentTier'] == [1, 'Bucket default storage class is INTELLIGENT_TIERING']
    assert obj.getII('defaultStorageClass') == 'INTELLIGENT_TIERING'


def test_s3_default_intelligent_tiering_with_old_standard_objects_passes_with_note():
    status, msg = _s3Run('INTELLIGENT_TIERING', objects=['STANDARD']).results['ObjectsInIntelligentTier']
    assert status == 1
    assert 'lifecycle' in msg


def test_s3_default_standard_with_standard_objects_fails_and_names_the_setting():
    status, msg = _s3Run('STANDARD', objects=['STANDARD', 'INTELLIGENT_TIERING']).results['ObjectsInIntelligentTier']
    assert status == -1
    assert 'set INTELLIGENT_TIERING as the bucket default' in msg


def test_s3_default_standard_all_objects_tiered_by_header_passes():
    status, msg = _s3Run('STANDARD', objects=['INTELLIGENT_TIERING'] * 3).results['ObjectsInIntelligentTier']
    assert status == 1
    assert 'bucket default is STANDARD' in msg


def test_s3_empty_bucket_still_passes_and_reports_default():
    status, msg = _s3Run('STANDARD', objects=[]).results['ObjectsInIntelligentTier']
    assert (status, msg) == (1, 'No Objects (bucket default storage class is STANDARD)')


def test_s3_default_access_denied_falls_back_to_object_sample():
    obj = _s3Run(defaultError='AccessDenied', objects=['STANDARD'])
    assert obj.results['ObjectsInIntelligentTier'] == [-1, 'Mixed storage classes (found STANDARD)']


def test_s3_default_read_but_list_denied_uses_default():
    obj = _s3Run('STANDARD', listError='AccessDenied')
    assert obj.results['ObjectsInIntelligentTier'][0] == -1


def test_s3_old_botocore_without_operation_falls_back_to_sample():
    s3 = MagicMock(spec=['list_objects_v2'])
    s3.list_objects_v2.return_value = {'Contents': [{'Key': 'a', 'StorageClass': 'INTELLIGENT_TIERING'}]}
    obj = S3Bucket(BUCKET, s3)
    obj._checkIntelligentTiering()
    assert obj.results['ObjectsInIntelligentTier'] == [1, 'Sample of 1 objects in Intelligent Tiering']


# --------------------------------------------------------------------------- #
# Athena DuckDB workgroups
# --------------------------------------------------------------------------- #
def _wg(configuration, name='wg-duck'):
    return AthenaWorkgroup({'Name': name, 'State': 'ENABLED', 'Configuration': configuration,
                            '_name': name, '_tags': [], '_region': 'us-east-1'}, MagicMock(), MagicMock())


DUCKDB = {'EngineVersion': {'SelectedEngineVersion': 'DuckDB', 'EffectiveEngineVersion': 'DuckDB'}}


def test_athena_duckdb_engine_is_current():
    d = _wg(DUCKDB)
    d._checkAthenaEngineVersionOutdated()
    assert d.results['athenaEngineVersionOutdated'] == [1, "Workgroup 'wg-duck' runs the DuckDB engine"]


def test_athena_duckdb_engine_case_insensitive():
    d = _wg({'EngineVersion': {'EffectiveEngineVersion': 'duckdb'}})
    d._checkAthenaEngineVersionOutdated()
    assert d.results['athenaEngineVersionOutdated'][0] == 1


def test_athena_engine_v2_still_fails():
    d = _wg({'EngineVersion': {'EffectiveEngineVersion': 'Athena engine version 2'}})
    d._checkAthenaEngineVersionOutdated()
    assert d.results['athenaEngineVersionOutdated'][0] == -1


def test_athena_duckdb_without_result_location_is_managed_results():
    d = _wg(DUCKDB)
    assert d.usesManagedQueryResults is True
    d._checkAthenaWorkgroupNotEncrypted()
    assert d.results['athenaWorkgroupNotEncrypted'][0] == 1


def test_athena_duckdb_migrated_with_result_location_is_not_managed():
    cfg = dict(DUCKDB, ResultConfiguration={'OutputLocation': 's3://results/'})
    assert _wg(cfg).usesManagedQueryResults is False


def test_athena_duckdb_managed_explicitly_disabled_is_not_managed():
    cfg = dict(DUCKDB, ManagedQueryResultsConfiguration={'Enabled': False})
    assert _wg(cfg).usesManagedQueryResults is False


def test_athena_engine3_without_location_is_not_inferred_managed():
    assert _wg({'EngineVersion': {'EffectiveEngineVersion': 'Athena engine version 3'}}).usesManagedQueryResults is False


def test_athena_duckdb_bytes_cutoff_is_not_enforced_so_needs_max_dpu():
    d = _wg(dict(DUCKDB, BytesScannedCutoffPerQuery=10 * 1024 ** 3))
    d._checkAthenaBytesScannedNoLimit()
    status, msg = d.results['athenaBytesScannedNoLimit']
    assert status == -1
    assert 'max-dpu-count' in msg


def test_athena_duckdb_with_max_dpu_count_passes():
    cfg = dict(DUCKDB, EngineConfiguration={'Classifications': [
        {'Name': 'athena-execution-properties', 'Properties': {'max-dpu-count': '16'}}]})
    d = _wg(cfg)
    d._checkAthenaBytesScannedNoLimit()
    assert d.results['athenaBytesScannedNoLimit'][0] == 1


def test_athena_engine3_bytes_cutoff_unchanged():
    d = _wg({'EngineVersion': {'EffectiveEngineVersion': 'Athena engine version 3'},
             'BytesScannedCutoffPerQuery': 10 * 1024 ** 3})
    d._checkAthenaBytesScannedNoLimit()
    assert d.results['athenaBytesScannedNoLimit'][0] == 1


# --------------------------------------------------------------------------- #
# Glue versions and Graviton workers
# --------------------------------------------------------------------------- #
def _job(**kw):
    job = {'Name': 'job1', 'Role': 'arn:aws:iam::111122223333:role/glue', 'Command': {'Name': 'glueetl'}}
    job.update(kw)
    return JobDriver(job, MagicMock())


@pytest.mark.parametrize('version,status', [
    ('6.1', 1), ('6.0', 1), ('7.0', 1), ('6.10', 1),
    ('5.0', -1), ('4.0', -1), ('3.0', -1),
    ('2.0', -1), ('1.0', -1), ('0.9', -1),
    ('abc', 0),
])
def test_glue_version_current(version, status):
    d = _job(GlueVersion=version)
    d._checkGlueVersionCurrent()
    assert d.results['GlueVersionCurrent'][0] == status


def test_glue_version_eol_message_and_old_message():
    d = _job(GlueVersion='2.0')
    d._checkGlueVersionCurrent()
    assert 'End-of-life' in d.results['GlueVersionCurrent'][1]
    d = _job(GlueVersion='4.0')
    d._checkGlueVersionCurrent()
    assert '6.1' in d.results['GlueVersionCurrent'][1]


def test_glue_version_missing_defaults_to_09_end_of_life():
    d = _job()
    d._checkGlueVersionCurrent()
    assert d.results['GlueVersionCurrent'][0] == -1


def test_glue_version_skips_ray():
    d = _job(GlueVersion='1.0', Command={'Name': 'glueray'})
    d._checkGlueVersionCurrent()
    d._checkGlueGravitonWorker()
    assert 'GlueVersionCurrent' not in d.results
    assert 'GlueGravitonWorker' not in d.results


@pytest.mark.parametrize('glue,python,expected', [
    ('1.0', '2', -1), ('1.0', '3', -1), ('1.0', None, -1), ('0.9', '2', -1), (None, '2', -1),
    ('3.0', '3.6', -1), ('6.0', '2', -1),
    ('3.0', '3.9', None), ('6.0', '3', None), ('6.0', '3.9', None), ('abc', '3.9', None),
])
def test_glue_python_shell_flags_only_end_of_life(glue, python, expected):
    command = {'Name': 'pythonshell'}
    if python:
        command['PythonVersion'] = python
    kw = {'Command': command}
    if glue:
        kw['GlueVersion'] = glue
    d = _job(**kw)
    d._checkGlueVersionCurrent()
    d._checkGlueGravitonWorker()
    assert (d.results.get('GlueVersionCurrent') or [None])[0] == expected
    assert 'GlueGravitonWorker' not in d.results
    if expected:
        assert 'End-of-life Python shell' in d.results['GlueVersionCurrent'][1]


@pytest.mark.parametrize('version,worker,expected', [
    ('6.0', 'G.1X', -1), ('6.1', 'R.2X', -1), ('6.1', 'G.16X', -1),
    ('6.1', 'G.1X.GRAVITON', 1), ('6.0', 'R.8X.GRAVITON', 1),
    ('5.0', 'G.1X', None), ('6.1', 'Standard', None), ('6.1', 'G.025X', None),
    ('6.1', 'Z.2X', None), ('6.1', None, None),
])
def test_glue_graviton_worker(version, worker, expected):
    kw = {'GlueVersion': version}
    if worker:
        kw['WorkerType'] = worker
    d = _job(**kw)
    d._checkGlueGravitonWorker()
    assert (d.results.get('GlueGravitonWorker') or [None])[0] == expected


def test_glue_graviton_worker_types_exist_in_botocore_model():
    enum = _client('glue').meta.service_model.shape_for('WorkerType').enum
    for w in JobDriver.GRAVITON_TWIN_WORKERS:
        assert w in enum and f'{w}.GRAVITON' in enum


# --------------------------------------------------------------------------- #
# EBS: Adaptive Volumes (IOPS checks + EBSAdaptiveVolume), TRIM, multi-AZ
# --------------------------------------------------------------------------- #
INSTANCE = {'InstanceId': 'i-0123456789abcdef0', 'RootDeviceName': '/dev/xvda',
            'State': {'Name': 'running'}, 'Tags': []}


def _volume(**kw):
    v = {'VolumeId': 'vol-0123456789abcdef0', 'VolumeType': 'gp3', 'Size': 100, 'Iops': 3000,
         'State': 'in-use', 'Encrypted': True,
         'CreateTime': datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=30),
         'Attachments': [{'InstanceId': INSTANCE['InstanceId'], 'Device': '/dev/sdf', 'State': 'attached'}]}
    v.update(kw)
    return v


def _ebs(volume, ec2=None, cw=None, instances=None):
    return Ec2EbsVolume(volume, ec2 or _client('ec2'), cw or MagicMock(),
                        {INSTANCE['InstanceId']: INSTANCE} if instances is None else instances)


def _cw(opsPerHour):
    cw = MagicMock()
    cw.get_metric_statistics.return_value = {'Datapoints': [{'Sum': opsPerHour}] * 168}
    return cw


def test_ebs_gp3a_right_sizing_has_no_3000_baseline():
    d = _ebs(_volume(VolumeType='gp3a', Iops=2000), cw=_cw(60))
    d._checkEBSIops()
    assert d.results.get('EBSRightSizing') == [-1, '']


def test_ebs_gp3_at_baseline_is_not_right_sized():
    d = _ebs(_volume(VolumeType='gp3', Iops=3000), cw=_cw(60))
    d._checkEBSIops()
    assert 'EBSRightSizing' not in d.results


def test_ebs_io2a_high_utilization():
    d = _ebs(_volume(VolumeType='io2a', Iops=100), cw=_cw(100 * 3600))
    d._checkEBSIops()
    assert d.results.get('EBSHighUtilization') == [-1, '']


def test_ebs_gp3a_without_provisioned_iops_is_skipped():
    vol = _volume(VolumeType='gp3a')
    del vol['Iops']
    cw = _cw(100)
    d = _ebs(vol, cw=cw)
    d._checkEBSIops()
    assert d.results == {}
    cw.get_metric_statistics.assert_not_called()


@pytest.mark.parametrize('vtype,size,expected', [
    ('io2', 100, -1), ('gp3', 600, -1), ('gp3', 500, -1), ('gp3', 100, None),
    ('gp3a', 600, 1), ('io2a', 50, 1), ('gp2', 600, None), ('io1', 600, None),
])
def test_ebs_adaptive_volume(vtype, size, expected):
    d = _ebs(_volume(VolumeType=vtype, Size=size))
    d._checkEBSAdaptiveVolume()
    assert (d.results.get('EBSAdaptiveVolume') or [None])[0] == expected


MULTI_AZ = {'ConfigurationType': 'multi-az-1',
            'StandbyAvailabilityZones': [{'AvailabilityZone': 'us-east-1b', 'AvailabilityZoneId': 'use1-az2'}]}


@pytest.mark.parametrize('vtype,size', [('io2', 100), ('gp3', 600)])
@pytest.mark.parametrize('change', [
    {'MultiAvailabilityZoneConfiguration': MULTI_AZ},
    {'MultiAttachEnabled': True},
])
def test_ebs_adaptive_volume_skips_multi_az_and_multi_attach(vtype, size, change):
    d = _ebs(_volume(VolumeType=vtype, Size=size, **change))
    d._checkEBSAdaptiveVolume()
    assert 'EBSAdaptiveVolume' not in d.results


def test_ebs_adaptive_volume_multi_attach_false_still_flags():
    d = _ebs(_volume(VolumeType='io2', MultiAttachEnabled=False))
    d._checkEBSAdaptiveVolume()
    assert d.results['EBSAdaptiveVolume'][0] == -1


def test_ebs_new_types_in_botocore_model():
    m = _client('ec2').meta.service_model
    assert {'gp3a', 'io2a'} <= set(m.shape_for('VolumeType').enum)
    assert {'TrimOnAttach', 'MultiAvailabilityZoneConfiguration'} <= set(m.shape_for('Volume').members)


def _trimRun(volume, snapshots):
    ec2 = _client('ec2')
    st = Stubber(ec2)
    st.add_response('describe_snapshots', {'Snapshots': snapshots},
                    {'Filters': [{'Name': 'volume-id', 'Values': [volume['VolumeId']]}]})
    d = _ebs(volume, ec2=ec2)
    with st:
        d._checkEBSTrimDisabled()
    return d, st


SNAP = {'SnapshotId': 'snap-0123456789abcdef0', 'VolumeId': 'vol-0123456789abcdef0', 'State': 'completed'}


def test_ebs_trim_disabled_with_snapshots_flags():
    d, st = _trimRun(_volume(TrimOnAttach='disabled'), [SNAP])
    st.assert_no_pending_responses()
    assert d.results['EBSTrimDisabled'] == [-1, 'TrimOnAttach disabled, 1 snapshot(s)']


def test_ebs_trim_disabled_on_xen_instance_is_skipped_without_reading_snapshots():
    xen = dict(INSTANCE, Hypervisor='xen')
    ec2 = _client('ec2')
    d = _ebs(_volume(TrimOnAttach='disabled'), ec2=ec2, instances={xen['InstanceId']: xen})
    with Stubber(ec2):  # no responses queued: any describe_snapshots call would raise
        d._checkEBSTrimDisabled()
    assert 'EBSTrimDisabled' not in d.results


def test_ebs_trim_disabled_on_nitro_instance_flags():
    nitro = dict(INSTANCE, Hypervisor='nitro')
    ec2 = _client('ec2')
    st = Stubber(ec2)
    st.add_response('describe_snapshots', {'Snapshots': [SNAP]},
                    {'Filters': [{'Name': 'volume-id', 'Values': ['vol-0123456789abcdef0']}]})
    d = _ebs(_volume(TrimOnAttach='disabled'), ec2=ec2, instances={nitro['InstanceId']: nitro})
    with st:
        d._checkEBSTrimDisabled()
    assert d.results['EBSTrimDisabled'][0] == -1


def test_ebs_trim_disabled_unattached_volume_unchanged():
    d, _ = _trimRun(_volume(TrimOnAttach='disabled', Attachments=[], State='available'), [SNAP])
    assert d.results['EBSTrimDisabled'][0] == -1


def test_ebs_trim_disabled_without_snapshots_is_not_flagged():
    d, _ = _trimRun(_volume(TrimOnAttach='disabled'), [])
    assert 'EBSTrimDisabled' not in d.results


def test_ebs_trim_enabled_passes_without_reading_snapshots():
    d = _ebs(_volume(TrimOnAttach='enabled'), ec2=_client('ec2'))
    st = Stubber(d.ec2Client)
    with st:
        d._checkEBSTrimDisabled()
    assert d.results['EBSTrimDisabled'] == [1, 'enabled']


def test_ebs_trim_field_missing_is_skipped():
    d = _ebs(_volume())
    d._checkEBSTrimDisabled()
    assert 'EBSTrimDisabled' not in d.results


def test_ebs_trim_old_botocore_model_is_skipped():
    ec2 = MagicMock()
    ec2.meta.service_model.shape_for.return_value.members = {'VolumeId': None}
    d = _ebs(_volume(TrimOnAttach='disabled'), ec2=ec2)
    d._checkEBSTrimDisabled()
    assert 'EBSTrimDisabled' not in d.results
    ec2.describe_snapshots.assert_not_called()


def test_ebs_multi_az_candidate_data_volume_single_instance():
    d = _ebs(_volume())
    d._checkEBSMultiAZCandidate()
    assert d.results['EBSMultiAZCandidate'][0] == -1


def test_ebs_multi_az_configured_passes():
    d = _ebs(_volume(MultiAvailabilityZoneConfiguration={
        'ConfigurationType': 'multi-az-1',
        'StandbyAvailabilityZones': [{'AvailabilityZone': 'us-east-1b', 'AvailabilityZoneId': 'use1-az2'}]}))
    d._checkEBSMultiAZCandidate()
    assert d.results['EBSMultiAZCandidate'] == [1, 'multi-AZ']


@pytest.mark.parametrize('change', [
    {'Attachments': [{'InstanceId': INSTANCE['InstanceId'], 'Device': '/dev/xvda'}]},  # root volume
    {'Attachments': []},                                                               # unattached
    {'Attachments': [{'InstanceId': 'i-1', 'Device': '/dev/sdf'},
                     {'InstanceId': 'i-2', 'Device': '/dev/sdf'}]},                    # multi-attach
    {'VolumeType': 'io1'},
    {'VolumeType': 'gp2'},
])
def test_ebs_multi_az_candidate_skips(change):
    d = _ebs(_volume(**change))
    d._checkEBSMultiAZCandidate()
    assert 'EBSMultiAZCandidate' not in d.results


def test_ebs_multi_az_candidate_skips_auto_scaling_instance():
    asg = dict(INSTANCE, Tags=[{'Key': 'aws:autoscaling:groupName', 'Value': 'web'}])
    d = _ebs(_volume(), instances={asg['InstanceId']: asg})
    d._checkEBSMultiAZCandidate()
    assert 'EBSMultiAZCandidate' not in d.results


def test_ebs_multi_az_candidate_unknown_instance_is_skipped():
    d = _ebs(_volume(), instances={})
    d._checkEBSMultiAZCandidate()
    assert 'EBSMultiAZCandidate' not in d.results


# --------------------------------------------------------------------------- #
# Bedrock AI cost budget
# --------------------------------------------------------------------------- #
def _bedrock(invocations=5.0, budgets=None, budgetError=None, cwError=None):
    cw = _client('cloudwatch')
    cst = Stubber(cw)
    if cwError:
        cst.add_client_error('get_metric_data', service_error_code=cwError)
    else:
        cst.add_response('get_metric_data', {'MetricDataResults': [
            {'Id': 'invocations', 'Values': [invocations] if invocations else [], 'Timestamps': []}]},
            {'MetricDataQueries': ANY, 'StartTime': ANY, 'EndTime': ANY})
    bud = _client('budgets')
    bst = Stubber(bud)
    if budgetError:
        bst.add_client_error('describe_budgets', service_error_code=budgetError)
    elif budgets is not None:
        bst.add_response('describe_budgets', {'Budgets': budgets},
                         {'AccountId': ACCOUNT, 'Metrics': ['PublicOnDemandCost', 'EstimatedContractedCost'],
                          'ShowFilterExpression': True})
    d = BedrockAccount([], [], None, MagicMock(), bud, cw)
    with cst, bst:
        d._checkBedrockNoAiBudget()
    return d.results.get('bedrockNoAiBudget')


def _budget(name, filterExpression=None):
    b = {'BudgetName': name, 'TimeUnit': 'MONTHLY', 'BudgetType': 'COST',
         'BudgetLimit': {'Amount': '100', 'Unit': 'USD'}, 'Metrics': ['PublicOnDemandCost']}
    if filterExpression:
        b['FilterExpression'] = filterExpression
    return b


BEDROCK_FILTER = {'Dimensions': {'Key': 'SERVICE', 'Values': ['Amazon Bedrock']}}

# DescribeBudgets(Metrics=...) is in botocore >= 1.44.17; the floor is 1.44.16.
needsAiBudgetModel = pytest.mark.skipif(
    'Metrics' not in _client('budgets').meta.service_model.operation_model('DescribeBudgets').input_shape.members,
    reason='botocore < 1.44.17 has no DescribeBudgets Metrics parameter')


def test_bedrock_unused_region_has_no_result():
    assert _bedrock(invocations=0) is None


@needsAiBudgetModel
def test_bedrock_used_without_ai_budget_fails():
    status, msg = _bedrock(budgets=[])
    assert status == -1
    assert 'no AI cost budget' in msg
    assert 'management-account budget is not visible' in msg


@needsAiBudgetModel
def test_bedrock_ai_budget_covering_bedrock_passes():
    assert _bedrock(budgets=[_budget('ai', BEDROCK_FILTER)])[0] == 1


@needsAiBudgetModel
def test_bedrock_ai_budget_not_naming_bedrock_is_unknown():
    kiroOnly = {'Dimensions': {'Key': 'SERVICE', 'Values': ['Kiro']}}
    assert _bedrock(budgets=[_budget('kiro', kiroOnly)])[0] == 0


@needsAiBudgetModel
def test_bedrock_budgets_access_denied_is_unable_to_evaluate():
    assert _bedrock(budgetError='AccessDeniedException') == [0, 'Unable to evaluate (AccessDeniedException)']


def test_bedrock_usage_access_denied_is_unable_to_evaluate():
    assert _bedrock(cwError='AccessDenied')[0] == 0


def test_bedrock_old_botocore_without_metrics_param():
    cw = MagicMock()
    cw.get_metric_data.return_value = {'MetricDataResults': [{'Values': [3.0]}]}
    bud = MagicMock()
    bud.get_paginator.return_value.paginate.side_effect = botocore.exceptions.ParamValidationError(
        report='Unknown parameter in input: "Metrics"')
    d = BedrockAccount([], [], None, MagicMock(), bud, cw)
    d._checkBedrockNoAiBudget()
    assert d.results['bedrockNoAiBudget'] == [0, 'Unable to evaluate (AI cost budgets need boto3 >= 1.44.17)']


def test_bedrock_real_botocore_without_metrics_param_degrades_to_unknown():
    """The boto3 floor is 1.44.16 and DescribeBudgets(Metrics=...) arrived in
    1.44.17. A real client's own validator must raise ParamValidationError
    before any request, and the rule must answer 0. On botocore >= 1.44.17 the
    two new members are taken out of this client's model to get the 1.44.16
    request shape."""
    bud = _client('budgets')
    members = bud.meta.service_model.operation_model('DescribeBudgets').input_shape.members
    for name in ('Metrics', 'ShowFilterExpression'):
        members.pop(name, None)
    sent = []

    def _noSend(request, **kw):  # a request that passed validation lands here
        sent.append(request)
        raise AssertionError('DescribeBudgets passed validation and was sent')
    bud.meta.events.register('before-send.budgets.DescribeBudgets', _noSend)
    cw = MagicMock()
    cw.get_metric_data.return_value = {'MetricDataResults': [{'Values': [3.0]}]}
    d = BedrockAccount([], [], None, MagicMock(), bud, cw)
    d._checkBedrockNoAiBudget()
    assert sent == []
    assert d.results['bedrockNoAiBudget'] == [0, 'Unable to evaluate (AI cost budgets need boto3 >= 1.44.17)']


def test_bedrock_without_clients_is_skipped():
    d = BedrockAccount([], [], None, MagicMock())
    d._checkBedrockNoAiBudget()
    assert 'bedrockNoAiBudget' not in d.results


# --------------------------------------------------------------------------- #
# lambdaRuntimeUpdate: integer version ordering
# --------------------------------------------------------------------------- #
def _lambda(runtime, packageType='Zip'):
    fn = {'FunctionName': 'fn', 'Runtime': runtime, 'PackageType': packageType,
          'Role': 'arn:aws:iam::111122223333:role/r'}
    d = LambdaCommon(fn, MagicMock(), MagicMock(), {})
    d._check_runtime()
    return d.results.get('lambdaRuntimeUpdate')


@pytest.mark.parametrize('runtime', ['python3.9', 'python3.10', 'python3.14', 'nodejs20.x', 'nodejs24.x',
                                     'nodejs', 'nodejs4.3-edge', 'dotnet8', 'ruby3.4', 'python2.7'])
def test_lambda_runtime_update_flags_older_runtime(runtime):
    assert _lambda(runtime) == [-1, runtime]


@pytest.mark.parametrize('runtime', ['python3.15', 'nodejs26.x', 'dotnet10', 'ruby4.0', 'go1.x',
                                     'dotnetcore3.1', 'java8', 'java25', 'provided.al2', 'custom'])
def test_lambda_runtime_update_does_not_flag_latest_or_skipped(runtime):
    assert _lambda(runtime) is None


def test_lambda_runtime_update_skips_container_image():
    assert _lambda('python3.9', packageType='Image') is None


def test_lambda_runtime_version_parser():
    v = LambdaCommon._runtimeFamilyVersion
    assert v('python3.9', 'python') < v('python3.14', 'python')
    assert v('dotnetcore3.1', 'dotnet') is None
    assert v('nodejs', 'nodejs') == (0,)
    assert v('nodejs4.3-edge', 'nodejs') == (4, 3)
