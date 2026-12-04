"""Flag -> fix -> re-run tests for the re:Invent 2026 rule updates the AWS Emulator
can drive (emulator 1.0.1016, boto3 >= 1.44.16).

- Athena DuckDB runs only on botocore <= 1.44.16 (the e2e job's pin): 1.44.17
  moved Athena to the rest-json protocol and emulator 1.0.1016 still expects
  awsJson (x-amz-target), so every Athena call fails with SerializationException.
  On newer botocore that test skips; tests/test_stub_reinvent2026.py covers it.

Not here, and why (covered by tests/test_stub_reinvent2026.py):
- Glue 6.1: the emulator rejects GlueVersion 6.1 ("is invalid"); 6.0 is used.
- bedrockNoAiBudget: the gate reads AWS/Bedrock Invocations, which only real
  Bedrock traffic produces.
- EBSMultiAZCandidate: needs an instance with a data volume attached; the stub
  tests pin the root / Auto Scaling / multi-attach paths.
"""
import boto3
import pytest

from tests.emulator.conftest import assertFlagFixCycle, runCheck, REGION


def test_s3_bucket_default_storage_class(emu, uid):
    s3 = emu.client('s3')
    bucket = f'ss-dsc-{uid}'
    s3.create_bucket(Bucket=bucket)
    try:
        def misconfigure():
            s3.put_object(Bucket=bucket, Key='a.txt', Body=b'a', StorageClass='STANDARD')

        def fix():
            s3.put_bucket_default_storage_class(
                Bucket=bucket, DefaultStorageClassConfiguration={'DefaultStorageClass': 'INTELLIGENT_TIERING'})

        assertFlagFixCycle(emu, 's3', 'ObjectsInIntelligentTier', bucket, misconfigure, fix)
    finally:
        try:
            s3.delete_object(Bucket=bucket, Key='a.txt')
        except Exception:
            pass
        s3.delete_bucket(Bucket=bucket)


def _volume(ec2, uid, **kw):
    vid = ec2.create_volume(AvailabilityZone=f'{REGION}a', TagSpecifications=[
        {'ResourceType': 'volume', 'Tags': [{'Key': 'ss-test', 'Value': uid}]}], **kw)['VolumeId']
    ec2.get_waiter('volume_available').wait(VolumeIds=[vid])
    return vid


def test_ebs_adaptive_volume_io2_to_io2a(emu, uid):
    ec2 = emu.client('ec2')
    vid = _volume(ec2, uid, Size=10, VolumeType='io2', Iops=1000)
    try:
        assertFlagFixCycle(emu, 'ec2', 'EBSAdaptiveVolume', f'EBS::{vid}', lambda: None,
                           lambda: ec2.modify_volume(VolumeId=vid, VolumeType='io2a'))
    finally:
        ec2.delete_volume(VolumeId=vid)


def test_ebs_trim_disabled_with_snapshot(emu, uid):
    ec2 = emu.client('ec2')
    vid = _volume(ec2, uid, Size=1, VolumeType='gp3', TrimOnAttach='disabled')
    snap = None
    try:
        def misconfigure():
            nonlocal snap
            snap = ec2.create_snapshot(VolumeId=vid)['SnapshotId']

        assertFlagFixCycle(emu, 'ec2', 'EBSTrimDisabled', f'EBS::{vid}', misconfigure,
                           lambda: ec2.modify_volume(VolumeId=vid, TrimOnAttach='enabled'))
    finally:
        if snap:
            ec2.delete_snapshot(SnapshotId=snap)
        ec2.delete_volume(VolumeId=vid)


def _job(glue, name, version, worker):
    glue.create_job(Name=name, Role='arn:aws:iam::000000000000:role/ss-test-glue', GlueVersion=version,
                    WorkerType=worker, NumberOfWorkers=2,
                    Command={'Name': 'glueetl', 'ScriptLocation': f's3://ss-test/{name}.py'})


def _update(glue, name, **kw):
    job = {k: v for k, v in glue.get_job(JobName=name)['Job'].items()
           if k in ('Role', 'Command', 'GlueVersion', 'WorkerType', 'NumberOfWorkers')}
    job.update(kw)
    glue.update_job(JobName=name, JobUpdate=job)


def test_glue_graviton_worker(emu, uid):
    glue = emu.client('glue')
    name = f'ss-grav-{uid}'
    _job(glue, name, '6.0', 'G.1X')
    try:
        assertFlagFixCycle(emu, 'glue', 'GlueGravitonWorker', f'Job::{name}', lambda: None,
                           lambda: _update(glue, name, WorkerType='G.1X.GRAVITON'))
    finally:
        glue.delete_job(JobName=name)


def test_glue_version_5_is_old(emu, uid):
    glue = emu.client('glue')
    name = f'ss-ver-{uid}'
    _job(glue, name, '5.0', 'G.1X')
    try:
        assertFlagFixCycle(emu, 'glue', 'GlueVersionCurrent', f'Job::{name}', lambda: None,
                           lambda: _update(glue, name, GlueVersion='6.0'))
    finally:
        glue.delete_job(JobName=name)


def test_ebs_adaptive_volume_skips_io2_multi_attach(emu, uid):
    ec2 = emu.client('ec2')
    vid = _volume(ec2, uid, Size=10, VolumeType='io2', Iops=1000, MultiAttachEnabled=True)
    try:
        assert runCheck(emu, 'ec2', 'EBSAdaptiveVolume', f'EBS::{vid}').statuses() == {}
    finally:
        ec2.delete_volume(VolumeId=vid)


def test_glue_python_shell_end_of_life(emu, uid):
    glue = emu.client('glue')
    name = f'ss-pysh-{uid}'
    glue.create_job(Name=name, Role='arn:aws:iam::000000000000:role/ss-test-glue', GlueVersion='1.0',
                    MaxCapacity=0.0625,
                    Command={'Name': 'pythonshell', 'PythonVersion': '3', 'ScriptLocation': f's3://ss-test/{name}.py'})
    try:
        before = runCheck(emu, 'glue', 'GlueVersionCurrent', f'Job::{name}').statuses()
        assert before and all(s == -1 for s in before.values()), before
        _update(glue, name, GlueVersion='6.0', Command={'Name': 'pythonshell', 'PythonVersion': '3',
                                                        'ScriptLocation': f's3://ss-test/{name}.py'})
        # A supported Python shell job gets no row: GlueVersion does not change it.
        assert runCheck(emu, 'glue', 'GlueVersionCurrent', f'Job::{name}').statuses() == {}
    finally:
        glue.delete_job(JobName=name)


@pytest.mark.skipif(boto3.client('athena', region_name=REGION).meta.service_model.protocol != 'json',
                    reason='botocore >= 1.44.17 speaks rest-json to Athena; emulator 1.0.1016 accepts awsJson only')
def test_athena_duckdb_needs_max_dpu_count(emu, uid):
    athena = emu.client('athena')
    name = f'ss-duck-{uid}'
    athena.create_work_group(Name=name, Configuration={
        'EngineVersion': {'SelectedEngineVersion': 'DuckDB'}, 'BytesScannedCutoffPerQuery': 10_000_000_000})
    try:
        assert set(runCheck(emu, 'athena', 'athenaEngineVersionOutdated', name).statuses().values()) == {1}
        assertFlagFixCycle(emu, 'athena', 'athenaBytesScannedNoLimit', name, lambda: None,
                           lambda: athena.update_work_group(WorkGroup=name, ConfigurationUpdates={
                               'EngineConfiguration': {'Classifications': [
                                   {'Name': 'athena-execution-properties', 'Properties': {'max-dpu-count': '8'}}]}}))
    finally:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
