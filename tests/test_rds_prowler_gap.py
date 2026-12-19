"""RDS rules ported from Prowler (lane L5): IAM DB auth, copy tags to snapshots,
default port, Extended Support enrollment, inside VPC, Aurora MySQL Backtrack."""
import os
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
import services.rds.drivers.RdsCommon as rdsCommonModule  # noqa: E402
from services.rds.drivers.RdsMysql import RdsMysql  # noqa: E402
from services.rds.drivers.RdsMysqlAurora import RdsMysqlAurora  # noqa: E402
from services.rds.drivers.RdsPostgres import RdsPostgres  # noqa: E402
from services.rds.drivers.RdsMssql import RdsMssql  # noqa: E402
from services.rds.drivers.RdsMariadb import RdsMariadb  # noqa: E402


@pytest.fixture(autouse=True)
def _config(monkeypatch):
    Config.init()
    Config.set('stsInfo', {'Account': '123456789012'})
    monkeypatch.setattr(rdsCommonModule, 'aws_parseInstanceFamily', lambda *a, **k: {
        'prefix': 'db.m6g', 'prefixDetail': {'family': 'm', 'version': '6', 'attributes': 'g'},
        'specification': {'vcpu': 2, 'memoryInGiB': 8}})
    yield
    Config.init()


def _rds():
    c = MagicMock()
    c.meta.region_name = 'us-east-1'
    c.describe_db_engine_versions.return_value = {'DBEngineVersions': [{'ValidUpgradeTarget': []}]}
    c.describe_certificates.return_value = {'Certificates': []}
    c.describe_db_parameters.return_value = {'Parameters': []}
    c.describe_db_cluster_parameters.return_value = {'Parameters': []}
    return c


def _instance(engine='mysql', **kw):
    db = {'DBInstanceIdentifier': 'db1', 'Engine': engine, 'EngineVersion': '8.0.35',
          'DBInstanceClass': 'db.m6g.large', 'DBParameterGroups': [{'DBParameterGroupName': 'pg1'}],
          'CACertificateIdentifier': 'rds-ca-x', 'TagList': [],
          'DBSubnetGroup': {'VpcId': 'vpc-1'}, 'Endpoint': {'Port': 3306}}
    db.update(kw)
    return db


def _cluster(engine='aurora-mysql', **kw):
    db = {'DBClusterIdentifier': 'c1', 'Engine': engine, 'EngineVersion': '8.0.mysql_aurora.3.05.2',
          'DBClusterParameterGroup': 'cpg1', 'TagList': [], 'Port': 3306, 'EngineMode': 'provisioned'}
    db.update(kw)
    return db


def _driver(db, cls=RdsMysql, engine=None):
    d = cls(db, _rds(), MagicMock(), MagicMock())
    d.setEngine(engine or db['Engine'])
    return d


def _run(db, check, key, cls=RdsMysql, engine=None):
    d = _driver(db, cls, engine)
    getattr(d, check)()
    return d.results.get(key)


# ---- IAM database authentication ----
def test_iam_auth_instance_flagged():
    assert _run(_instance(IAMDatabaseAuthenticationEnabled=False), '_checkRdsIamAuthDisabled', 'rdsIamAuthDisabled')[0] == -1


def test_iam_auth_instance_clean():
    assert _run(_instance(IAMDatabaseAuthenticationEnabled=True), '_checkRdsIamAuthDisabled', 'rdsIamAuthDisabled')[0] == 1


def test_iam_auth_cluster_flagged_and_clean():
    assert _run(_cluster(IAMDatabaseAuthenticationEnabled=False), '_checkRdsIamAuthDisabled',
                'rdsIamAuthDisabled', RdsMysqlAurora)[0] == -1
    assert _run(_cluster(IAMDatabaseAuthenticationEnabled=True), '_checkRdsIamAuthDisabled',
                'rdsIamAuthDisabled', RdsMysqlAurora)[0] == 1


def test_iam_auth_cluster_with_subnet_group_name():
    # DescribeDBClusters returns DBSubnetGroup as a name (str), not a dict.
    assert _run(_cluster(IAMDatabaseAuthenticationEnabled=False, DBSubnetGroup='default'),
                '_checkRdsIamAuthDisabled', 'rdsIamAuthDisabled', RdsMysqlAurora)[0] == -1


def test_iam_auth_skips_sqlserver_and_cluster_members():
    db = _instance('sqlserver-se', IAMDatabaseAuthenticationEnabled=False, Endpoint={'Port': 1433})
    assert _run(db, '_checkRdsIamAuthDisabled', 'rdsIamAuthDisabled', RdsMssql, 'sqlserver') is None
    member = _instance('aurora-mysql', IAMDatabaseAuthenticationEnabled=False, DBClusterIdentifier='c1')
    assert _run(member, '_checkRdsIamAuthDisabled', 'rdsIamAuthDisabled', RdsMysqlAurora) is None


OUTPOST_SUBNETS = {'VpcId': 'vpc-1', 'Subnets': [
    {'SubnetIdentifier': 'subnet-1', 'SubnetOutpost': {'Arn': 'arn:aws:outposts:us-east-1:1:outpost/op-1'}}]}


@pytest.mark.parametrize('db, cls', [
    # Aurora Serverless v1 cannot use IAM database authentication
    (_cluster(EngineMode='serverless', IAMDatabaseAuthenticationEnabled=False), RdsMysqlAurora),
    # RDS for MariaDB supports it from 10.11 only
    (_instance('mariadb', EngineVersion='10.6.16', IAMDatabaseAuthenticationEnabled=False), RdsMariadb),
    # RDS on Outposts: not supported for any engine
    (_instance(IAMDatabaseAuthenticationEnabled=False, DBSubnetGroup=OUTPOST_SUBNETS), RdsMysql),
    # RDS for PostgreSQL cannot have Kerberos and IAM auth at the same time
    (_instance('postgres', EngineVersion='16.3', Endpoint={'Port': 5432}, IAMDatabaseAuthenticationEnabled=False,
               DomainMemberships=[{'Domain': 'd-1', 'Status': 'kerberos-enabled'}]), RdsPostgres),
])
def test_iam_auth_skips_unsupported(db, cls):
    assert _run(db, '_checkRdsIamAuthDisabled', 'rdsIamAuthDisabled', cls) is None


@pytest.mark.parametrize('db, cls', [
    (_instance('mariadb', EngineVersion='10.11.8', IAMDatabaseAuthenticationEnabled=False), RdsMariadb),
    (_instance('postgres', EngineVersion='16.3', Endpoint={'Port': 5432}, IAMDatabaseAuthenticationEnabled=False,
               DomainMemberships=[{'Domain': 'd-1', 'Status': 'removed'}]), RdsPostgres),
    (_cluster(EngineMode='provisioned', IAMDatabaseAuthenticationEnabled=False), RdsMysqlAurora),
])
def test_iam_auth_still_flags_supported(db, cls):
    assert _run(db, '_checkRdsIamAuthDisabled', 'rdsIamAuthDisabled', cls)[0] == -1


def test_docdb_and_neptune_never_reach_rds_drivers():
    # describe_db_instances/clusters also return DocumentDB and Neptune; Rds.advise
    # skips any engine without a driver, so none of the new rules run on them.
    from services.rds.Rds import Rds
    for engine in ('docdb', 'neptune'):
        assert engine not in Rds.engineDriver


# ---- copy tags to snapshots ----
def test_copy_tags_flagged_and_clean():
    assert _run(_instance(CopyTagsToSnapshot=False), '_checkRdsCopyTagsToSnapshotDisabled',
                'rdsCopyTagsToSnapshotDisabled')[0] == -1
    assert _run(_instance(CopyTagsToSnapshot=True), '_checkRdsCopyTagsToSnapshotDisabled',
                'rdsCopyTagsToSnapshotDisabled')[0] == 1
    assert _run(_cluster(CopyTagsToSnapshot=False), '_checkRdsCopyTagsToSnapshotDisabled',
                'rdsCopyTagsToSnapshotDisabled', RdsMysqlAurora)[0] == -1


def test_copy_tags_skips_aurora_member():
    member = _instance('aurora-mysql', CopyTagsToSnapshot=False, DBClusterIdentifier='c1')
    assert _run(member, '_checkRdsCopyTagsToSnapshotDisabled', 'rdsCopyTagsToSnapshotDisabled', RdsMysqlAurora) is None


# ---- default port ----
@pytest.mark.parametrize('engine, cls, port, flagged', [
    ('mysql', RdsMysql, 3306, True), ('mysql', RdsMysql, 3307, False),
    ('postgres', RdsPostgres, 5432, True), ('postgres', RdsPostgres, 3306, False),
])
def test_default_port_instance(engine, cls, port, flagged):
    got = _run(_instance(engine, Endpoint={'Port': port}), '_checkRdsDefaultPort', 'rdsDefaultPort', cls)
    assert got[0] == (-1 if flagged else 1)


def test_default_port_cluster_and_missing_endpoint():
    assert _run(_cluster(Port=3306), '_checkRdsDefaultPort', 'rdsDefaultPort', RdsMysqlAurora)[0] == -1
    assert _run(_cluster(Port=13306), '_checkRdsDefaultPort', 'rdsDefaultPort', RdsMysqlAurora)[0] == 1
    db = _instance()
    db.pop('Endpoint')
    assert _run(db, '_checkRdsDefaultPort', 'rdsDefaultPort') is None


# ---- Extended Support ----
def _lifecycles(endByMajor):
    import datetime
    return {'DBMajorEngineVersions': [
        {'Engine': 'mysql', 'MajorEngineVersion': major, 'SupportedEngineLifecycles': [
            {'LifecycleSupportName': 'open-source-rds-standard-support',
             'LifecycleSupportStartDate': datetime.datetime(2018, 1, 1, tzinfo=datetime.timezone.utc),
             'LifecycleSupportEndDate': end},
            {'LifecycleSupportName': 'open-source-rds-extended-support',
             'LifecycleSupportStartDate': end,
             'LifecycleSupportEndDate': datetime.datetime(2099, 1, 1, tzinfo=datetime.timezone.utc)}]}
        for major, end in endByMajor.items()]}


def _runExt(db, resp, fresh=True):
    if fresh:  # drop the per-engine lifecycle cache
        Config.init()
        Config.set('stsInfo', {'Account': '123456789012'})
    d = _driver(db)
    if isinstance(resp, Exception):
        d.rdsClient.describe_db_major_engine_versions.side_effect = resp
    else:
        d.rdsClient.describe_db_major_engine_versions.return_value = resp
    d._checkRdsExtendedSupportEnrolled()
    return d.results.get('rdsExtendedSupportEnrolled'), d.rdsClient


def test_extended_support_only_flags_past_standard_support():
    import datetime
    utc = datetime.timezone.utc
    past, future = datetime.datetime(2020, 1, 1, tzinfo=utc), datetime.datetime(2099, 1, 1, tzinfo=utc)
    enrolled = 'open-source-rds-extended-support'
    # 8.0.35 matches major '8.0' (not '8'): past end -> flagged
    r, _ = _runExt(_instance(EngineLifecycleSupport=enrolled), _lifecycles({'8.0': past, '8': future}))
    assert r[0] == -1 and '2020-01-01' in r[1]
    # still in standard support -> not flagged
    r, _ = _runExt(_instance(EngineLifecycleSupport=enrolled), _lifecycles({'8.0': future}))
    assert r[0] == 1
    # unknown major or API error -> info, never a false FAIL
    r, _ = _runExt(_instance(EngineLifecycleSupport=enrolled, EngineVersion='5.7.44'), _lifecycles({'8.0': past}))
    assert r[0] == 0
    r, _ = _runExt(_instance(EngineLifecycleSupport=enrolled), RuntimeError('boom'))
    assert r[0] == 0


def test_extended_support_lifecycle_listing_is_cached_per_engine():
    import datetime
    past = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
    enrolled = 'open-source-rds-extended-support'
    _, c1 = _runExt(_instance(EngineLifecycleSupport=enrolled), _lifecycles({'8.0': past}))
    _, c2 = _runExt(_instance(DBInstanceIdentifier='db2', EngineLifecycleSupport=enrolled), _lifecycles({'8.0': past}),
                    fresh=False)
    assert c1.describe_db_major_engine_versions.call_count == 1
    assert c2.describe_db_major_engine_versions.call_count == 0


def test_extended_support_flagged_clean_absent():
    key = 'rdsExtendedSupportEnrolled'
    assert _run(_instance(EngineLifecycleSupport='open-source-rds-extended-support-disabled'),
                '_checkRdsExtendedSupportEnrolled', key)[0] == 1
    assert _run(_instance(), '_checkRdsExtendedSupportEnrolled', key) is None


# ---- inside VPC ----
def test_not_in_vpc_flagged_and_clean():
    assert _run(_instance(DBSubnetGroup={}), '_checkRdsNotInVpc', 'rdsNotInVpc')[0] == -1
    assert _run(_instance(), '_checkRdsNotInVpc', 'rdsNotInVpc')[0] == 1
    assert _run(_cluster(), '_checkRdsNotInVpc', 'rdsNotInVpc', RdsMysqlAurora) is None


# ---- Aurora MySQL Backtrack ----
def test_backtrack_flagged_and_clean():
    key = 'auroraBacktrackDisabled'
    assert _run(_cluster(), '_checkAuroraBacktrackDisabled', key, RdsMysqlAurora)[0] == -1
    assert _run(_cluster(BacktrackWindow=86400), '_checkAuroraBacktrackDisabled', key, RdsMysqlAurora)[0] == 1


@pytest.mark.parametrize('extra', [{'EngineMode': 'serverless'}, {'GlobalClusterIdentifier': 'g1'},
                                   {'ReplicationSourceIdentifier': 'arn:aws:rds:us-west-2:1:cluster:src'}])
def test_backtrack_skips_unsupported(extra):
    assert _run(_cluster(**extra), '_checkAuroraBacktrackDisabled', 'auroraBacktrackDisabled', RdsMysqlAurora) is None


def test_backtrack_skips_member_instance():
    member = _instance('aurora-mysql', DBClusterIdentifier='c1')
    assert _run(member, '_checkAuroraBacktrackDisabled', 'auroraBacktrackDisabled', RdsMysqlAurora) is None
