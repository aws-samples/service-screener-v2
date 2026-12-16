"""DMS checks ported from Prowler (lane L8 of the Prowler gap work).

One flagged and one clean case per rule, plus Prowler's exceptions:
- dmsReplicationInstancePublic: public but SG-filtered (or no active SG) passes,
- endpoint rules only apply to their engine,
- unreadable data -> status 0, never a silent PASS.
Driver inputs mirror real describe_replication_instances /
describe_replication_tasks / describe_endpoints / describe_security_groups
shapes. The service wiring test drives Dms.advise() with botocore Stubber.
"""
import json
import os
import sys

import boto3
import pytest
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.dms.Dms import Dms  # noqa: E402
from services.dms.drivers.DmsEndpoint import DmsEndpoint  # noqa: E402
from services.dms.drivers.DmsReplicationInstance import DmsReplicationInstance  # noqa: E402
from services.dms.drivers.DmsReplicationTask import DmsReplicationTask  # noqa: E402

ACCT = '111122223333'
RI_ARN = f'arn:aws:dms:us-east-1:{ACCT}:rep:RI1'
TASK_ARN = f'arn:aws:dms:us-east-1:{ACCT}:task:T1'
EP_ARN = f'arn:aws:dms:us-east-1:{ACCT}:endpoint:E1'


def _status(driver, method, key):
    getattr(driver, method)()
    return driver.results[key][0] if key in driver.results else None


# ------------------------------------------------------------ replication instance
def _ri(**kw):
    base = {'ReplicationInstanceIdentifier': 'ri1', 'ReplicationInstanceArn': RI_ARN,
            'ReplicationInstanceClass': 'dms.t3.medium', 'ReplicationInstanceStatus': 'available',
            'EngineVersion': '3.5.3', 'PubliclyAccessible': False, 'MultiAZ': True,
            'AutoMinorVersionUpgrade': True,
            'VpcSecurityGroups': [{'VpcSecurityGroupId': 'sg-1', 'Status': 'active'}]}
    base.update(kw)
    return base


def _sg(gid='sg-1', cidr=None, cidr6=None, proto='tcp', fromPort=443, toPort=443):
    perm = {'IpProtocol': proto, 'IpRanges': [], 'Ipv6Ranges': [], 'PrefixListIds': [],
            'UserIdGroupPairs': []}
    if proto != '-1':
        perm.update(FromPort=fromPort, ToPort=toPort)
    if cidr:
        perm['IpRanges'] = [{'CidrIp': c} for c in ([cidr] if isinstance(cidr, str) else cidr)]
    if cidr6:
        perm['Ipv6Ranges'] = [{'CidrIpv6': cidr6}]
    return {gid: {'GroupId': gid, 'GroupName': gid, 'IpPermissions': [perm]}}


PUB = '_checkDmsReplicationInstancePublic', 'dmsReplicationInstancePublic'


def test_public_instance_open_sg_flagged_then_private_clean():
    assert _status(DmsReplicationInstance(_ri(PubliclyAccessible=True), _sg(cidr='0.0.0.0/0')), *PUB) == -1
    assert _status(DmsReplicationInstance(_ri(PubliclyAccessible=False), _sg(cidr='0.0.0.0/0')), *PUB) == 1


@pytest.mark.parametrize('sg', [
    _sg(cidr6='::/0'),
    _sg(proto='-1', cidr='0.0.0.0/0'),
    _sg(cidr=['0.0.0.0/1', '128.0.0.0/1']),   # together cover the whole IPv4 space
])
def test_public_instance_other_open_forms_flagged(sg):
    assert _status(DmsReplicationInstance(_ri(PubliclyAccessible=True), sg), *PUB) == -1


def test_public_instance_filtered_by_sg_is_not_flagged():
    # Prowler exception: publicly accessible but SG only admits a known range.
    assert _status(DmsReplicationInstance(_ri(PubliclyAccessible=True), _sg(cidr='203.0.113.0/24')), *PUB) == 1


def test_public_instance_no_active_sg_is_not_flagged():
    inst = _ri(PubliclyAccessible=True, VpcSecurityGroups=[{'VpcSecurityGroupId': 'sg-1', 'Status': 'removing'}])
    assert _status(DmsReplicationInstance(inst, {}), *PUB) == 1


def test_public_instance_unreadable_sg_is_not_evaluable():
    assert _status(DmsReplicationInstance(_ri(PubliclyAccessible=True), None), *PUB) == 0


def test_multi_az():
    K = '_checkDmsReplicationInstanceNoMultiAz', 'dmsReplicationInstanceNoMultiAz'
    assert _status(DmsReplicationInstance(_ri(MultiAZ=False)), *K) == -1
    assert _status(DmsReplicationInstance(_ri(MultiAZ=True)), *K) == 1


def test_auto_minor_version_upgrade():
    K = '_checkDmsReplicationInstanceAutoMinorUpgradeDisabled', 'dmsReplicationInstanceAutoMinorUpgradeDisabled'
    assert _status(DmsReplicationInstance(_ri(AutoMinorVersionUpgrade=False)), *K) == -1
    assert _status(DmsReplicationInstance(_ri(AutoMinorVersionUpgrade=True)), *K) == 1


def test_instance_fields_missing_are_not_evaluable():
    inst = {'ReplicationInstanceIdentifier': 'ri1', 'ReplicationInstanceArn': RI_ARN}
    d = DmsReplicationInstance(inst)
    for m in ('_checkDmsReplicationInstancePublic', '_checkDmsReplicationInstanceNoMultiAz',
              '_checkDmsReplicationInstanceAutoMinorUpgradeDisabled'):
        getattr(d, m)()
    assert {v[0] for v in d.results.values()} == {0}


# ------------------------------------------------------------ replication task
def _task(logging):
    settings = json.dumps({'TargetMetadata': {}, 'Logging': logging}) if logging is not None else None
    t = {'ReplicationTaskIdentifier': 't1', 'ReplicationTaskArn': TASK_ARN, 'MigrationType': 'full-load-and-cdc',
         'SourceEndpointArn': EP_ARN, 'TargetEndpointArn': EP_ARN, 'Status': 'ready'}
    if settings is not None:
        t['ReplicationTaskSettings'] = settings
    return t


def _comps(**sev):
    ids = ('SOURCE_CAPTURE', 'SOURCE_UNLOAD', 'TARGET_APPLY', 'TARGET_LOAD', 'TASK_MANAGER')
    return [{'Id': i, 'Severity': sev.get(i, 'LOGGER_SEVERITY_DEFAULT')} for i in ids]


SRC = '_checkDmsReplicationTaskSourceLoggingDisabled', 'dmsReplicationTaskSourceLoggingDisabled'
TGT = '_checkDmsReplicationTaskTargetLoggingDisabled', 'dmsReplicationTaskTargetLoggingDisabled'


@pytest.mark.parametrize('K', [SRC, TGT])
def test_task_logging_disabled_flagged_then_enabled_clean(K):
    assert _status(DmsReplicationTask(_task({'EnableLogging': False, 'LogComponents': _comps()})), *K) == -1
    assert _status(DmsReplicationTask(_task({'EnableLogging': True, 'LogComponents': _comps()})), *K) == 1


def test_task_source_component_below_default_flagged():
    low = _task({'EnableLogging': True, 'LogComponents': _comps(SOURCE_UNLOAD='LOGGER_SEVERITY_WARNING')})
    assert _status(DmsReplicationTask(low), *SRC) == -1
    assert _status(DmsReplicationTask(low), *TGT) == 1


def test_task_target_component_below_default_flagged():
    low = _task({'EnableLogging': True, 'LogComponents': _comps(TARGET_APPLY='LOGGER_SEVERITY_ERROR')})
    assert _status(DmsReplicationTask(low), *TGT) == -1
    assert _status(DmsReplicationTask(low), *SRC) == 1


def test_task_debug_severity_counts_as_enough():
    dbg = _task({'EnableLogging': True, 'LogComponents': _comps(
        SOURCE_CAPTURE='LOGGER_SEVERITY_DETAILED_DEBUG', TARGET_LOAD='LOGGER_SEVERITY_DEBUG')})
    assert _status(DmsReplicationTask(dbg), *SRC) == 1
    assert _status(DmsReplicationTask(dbg), *TGT) == 1


@pytest.mark.parametrize('K', [SRC, TGT])
def test_task_settings_missing_or_bad_is_not_evaluable(K):
    assert _status(DmsReplicationTask(_task(None)), *K) == 0
    bad = _task(None)
    bad['ReplicationTaskSettings'] = '{not json'
    assert _status(DmsReplicationTask(bad), *K) == 0


# ------------------------------------------------------------ endpoints
def _ep(engine, **kw):
    base = {'EndpointIdentifier': 'e1', 'EndpointArn': EP_ARN, 'EndpointType': 'SOURCE',
            'EngineName': engine, 'SslMode': 'none', 'Status': 'active'}
    base.update(kw)
    return base


MONGO = '_checkDmsEndpointMongoDbNoAuth', 'dmsEndpointMongoDbNoAuth'
NEPT = '_checkDmsEndpointNeptuneNoIamAuth', 'dmsEndpointNeptuneNoIamAuth'


def test_mongodb_auth():
    assert _status(DmsEndpoint(_ep('mongodb', MongoDbSettings={'AuthType': 'no'}), None), *MONGO) == -1
    assert _status(DmsEndpoint(_ep('mongodb', MongoDbSettings={'AuthType': 'password',
                                                               'AuthMechanism': 'scram_sha_1'}), None), *MONGO) == 1
    # AuthType omitted -> API default "password".
    assert _status(DmsEndpoint(_ep('mongodb', MongoDbSettings={'NestingLevel': 'none'}), None), *MONGO) == 1
    assert _status(DmsEndpoint(_ep('mongodb'), None), *MONGO) == 0
    assert _status(DmsEndpoint(_ep('postgres'), None), *MONGO) is None


def test_neptune_iam_auth():
    assert _status(DmsEndpoint(_ep('neptune', NeptuneSettings={'S3BucketName': 'b', 'IamAuthEnabled': False}),
                               None), *NEPT) == -1
    # IamAuthEnabled omitted -> API default false.
    assert _status(DmsEndpoint(_ep('neptune', NeptuneSettings={'S3BucketName': 'b'}), None), *NEPT) == -1
    assert _status(DmsEndpoint(_ep('neptune', NeptuneSettings={'S3BucketName': 'b', 'IamAuthEnabled': True}),
                               None), *NEPT) == 1
    assert _status(DmsEndpoint(_ep('neptune'), None), *NEPT) == 0
    assert _status(DmsEndpoint(_ep('mysql'), None), *NEPT) is None


# ------------------------------------------------------------ service wiring
def _client(name):
    return boto3.client(name, region_name='us-east-1', aws_access_key_id='x', aws_secret_access_key='x')


@pytest.fixture
def svc(tmp_path, monkeypatch):
    from utils.Checkpoint import Checkpoint
    monkeypatch.setattr(Checkpoint, 'CHECKPOINT_DIR', str(tmp_path / 'checkpoint'))
    monkeypatch.setattr(Checkpoint, '_cache', {})
    keys = ('Dms::rules', 'scanned_dms', 'sequential')
    saved = {k: Config.get(k, None) for k in keys}
    Config.set('Dms::rules', [])
    Config.set('scanned_dms', {'resources': 0, 'rules': 0, 'exceptions': 0})
    Config.set('sequential', True)
    ## Same class name as the real scanner (checkpoint key / rule prefix),
    ## without Service.__init__/__del__ side effects.
    cls = type('Dms', (Dms,), {'__del__': lambda self: None})
    s = cls.__new__(cls)
    s.region = 'us-east-1'
    s.tags = None
    s.dmsClient, s.ec2Client = _client('dms'), _client('ec2')
    yield s
    for k, v in saved.items():
        Config.set(k, v)


def test_advise_wires_all_three_drivers(svc):
    task = _task({'EnableLogging': False, 'LogComponents': _comps()})
    with Stubber(svc.dmsClient) as dms, Stubber(svc.ec2Client) as ec2:
        dms.add_response('describe_endpoints', {'Endpoints': [_ep('mongodb', MongoDbSettings={'AuthType': 'no'})]}, {})
        dms.add_response('describe_replication_instances',
                         {'ReplicationInstances': [_ri(PubliclyAccessible=True, MultiAZ=False)]}, {})
        ec2.add_response('describe_security_groups', {'SecurityGroups': list(_sg(cidr='0.0.0.0/0').values())},
                         {'GroupIds': ['sg-1']})
        dms.add_response('describe_replication_tasks', {'ReplicationTasks': [task]}, {'WithoutSettings': False})
        objs = svc.advise()
        dms.assert_no_pending_responses()
        ec2.assert_no_pending_responses()

    assert objs['Endpoint::e1']['results']['dmsEndpointMongoDbNoAuth'][0] == -1
    ri = objs['ReplicationInstance::ri1']['results']
    assert ri['dmsReplicationInstancePublic'][0] == -1
    assert ri['dmsReplicationInstanceNoMultiAz'][0] == -1
    assert ri['dmsReplicationInstanceAutoMinorUpgradeDisabled'][0] == 1
    t = objs['ReplicationTask::t1']['results']
    assert t['dmsReplicationTaskSourceLoggingDisabled'][0] == -1
    assert t['dmsReplicationTaskTargetLoggingDisabled'][0] == -1


def test_advise_skips_sg_lookup_when_no_public_instance(svc):
    with Stubber(svc.dmsClient) as dms, Stubber(svc.ec2Client) as ec2:
        dms.add_response('describe_endpoints', {'Endpoints': []}, {})
        dms.add_response('describe_replication_instances', {'ReplicationInstances': [_ri()]}, {})
        dms.add_response('describe_replication_tasks', {'ReplicationTasks': []}, {'WithoutSettings': False})
        objs = svc.advise()
        ec2.assert_no_pending_responses()
    assert objs['ReplicationInstance::ri1']['results']['dmsReplicationInstancePublic'][0] == 1


def test_advise_sg_access_denied_is_not_evaluable(svc):
    with Stubber(svc.dmsClient) as dms, Stubber(svc.ec2Client) as ec2:
        dms.add_response('describe_endpoints', {'Endpoints': []}, {})
        dms.add_response('describe_replication_instances',
                         {'ReplicationInstances': [_ri(PubliclyAccessible=True)]}, {})
        ec2.add_client_error('describe_security_groups', 'UnauthorizedOperation')
        dms.add_response('describe_replication_tasks', {'ReplicationTasks': []}, {'WithoutSettings': False})
        objs = svc.advise()
    assert objs['ReplicationInstance::ri1']['results']['dmsReplicationInstancePublic'][0] == 0


# ------------------------------------------------------------ tester additions
def test_advise_stale_sg_id_does_not_hide_other_instances(svc):
    """One deleted SG makes the batch lookup fail with InvalidGroup.NotFound.
    The per-id fallback must still evaluate the other instances."""
    ri1 = _ri(PubliclyAccessible=True)
    ri2 = _ri(ReplicationInstanceIdentifier='ri2', PubliclyAccessible=True,
              VpcSecurityGroups=[{'VpcSecurityGroupId': 'sg-gone', 'Status': 'active'}])
    with Stubber(svc.dmsClient) as dms, Stubber(svc.ec2Client) as ec2:
        dms.add_response('describe_endpoints', {'Endpoints': []}, {})
        dms.add_response('describe_replication_instances', {'ReplicationInstances': [ri1, ri2]}, {})
        ec2.add_client_error('describe_security_groups', 'InvalidGroup.NotFound',
                             expected_params={'GroupIds': ['sg-1', 'sg-gone']})
        ec2.add_response('describe_security_groups', {'SecurityGroups': list(_sg(cidr='0.0.0.0/0').values())},
                         {'GroupIds': ['sg-1']})
        ec2.add_client_error('describe_security_groups', 'InvalidGroup.NotFound',
                             expected_params={'GroupIds': ['sg-gone']})
        dms.add_response('describe_replication_tasks', {'ReplicationTasks': []}, {'WithoutSettings': False})
        objs = svc.advise()
        ec2.assert_no_pending_responses()
    assert objs['ReplicationInstance::ri1']['results']['dmsReplicationInstancePublic'][0] == -1
    assert objs['ReplicationInstance::ri2']['results']['dmsReplicationInstancePublic'][0] == 1


def test_sg_fallback_other_error_is_not_evaluable(svc):
    with Stubber(svc.ec2Client) as ec2:
        ec2.add_client_error('describe_security_groups', 'InvalidGroup.NotFound')
        ec2.add_client_error('describe_security_groups', 'RequestLimitExceeded')
        assert svc.getSecurityGroups({'sg-1', 'sg-2'}) is None


def test_advise_empty_account_makes_no_ec2_call(svc):
    with Stubber(svc.dmsClient) as dms, Stubber(svc.ec2Client) as ec2:
        dms.add_response('describe_endpoints', {'Endpoints': []}, {})
        dms.add_response('describe_replication_instances', {'ReplicationInstances': []}, {})
        dms.add_response('describe_replication_tasks', {'ReplicationTasks': []}, {'WithoutSettings': False})
        objs = svc.advise()
        dms.assert_no_pending_responses()
        ec2.assert_no_pending_responses()
    assert objs == {}


def test_replication_instances_paginate(svc):
    ri2 = _ri(ReplicationInstanceIdentifier='ri2')
    with Stubber(svc.dmsClient) as dms:
        dms.add_response('describe_replication_instances',
                         {'ReplicationInstances': [_ri()], 'Marker': 'm1'}, {})
        dms.add_response('describe_replication_instances',
                         {'ReplicationInstances': [ri2]}, {'Marker': 'm1'})
        got = svc.getReplicationInstances()
        dms.assert_no_pending_responses()
    assert [i['ReplicationInstanceIdentifier'] for i in got] == ['ri1', 'ri2']
