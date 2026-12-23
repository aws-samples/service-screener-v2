"""rds.LatestInstanceGeneration must not depend on set order.

The orderable instance classes pass through set(), so their order changes with
the hash seed of each Python process. The check used to keep the LAST
generation seen per family, so the same account gave a different result from
run to run. It now keeps the highest generation.
"""
import json
import os
import subprocess
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
import services.rds.drivers.RdsCommon as rdsCommonModule  # noqa: E402
from services.rds.drivers.RdsMysql import RdsMysql  # noqa: E402

ORDERABLE = ['db.m5.large', 'db.m6g.large', 'db.m7g.large', 'db.t3.micro',
             'db.t4g.micro', 'db.r5.large', 'db.r6i.large', 'db.serverless']


def _client():
    c = MagicMock()
    c.meta.region_name = 'us-east-1'
    c.meta.partition = 'aws'
    return c


def _rds(orderable):
    rds = _client()
    rds.describe_db_engine_versions.return_value = {
        'DBEngineVersions': [{'Engine': 'mysql', 'EngineVersion': '8.0.35'}]}
    rds.describe_certificates.return_value = {'Certificates': []}
    rds.describe_db_parameters.return_value = {'Parameters': []}
    rds.describe_orderable_db_instance_options.return_value = {
        'OrderableDBInstanceOptions': [{'DBInstanceClass': c} for c in orderable]}
    return rds


def _run(instClass, orderable, monkeypatch):
    family, version = instClass.split('.')[1][0], instClass.split('.')[1][1]
    monkeypatch.setattr(rdsCommonModule, 'aws_parseInstanceFamily', lambda *a, **k: {
        'prefixDetail': {'family': family, 'version': version, 'attributes': ''},
        'specification': {'vcpu': 2, 'memoryInGiB': 8}})
    db = {'DBInstanceIdentifier': 'db1', 'Engine': 'mysql', 'EngineVersion': '8.0.35',
          'DBInstanceClass': instClass, 'DBParameterGroups': [{'DBParameterGroupName': 'pg1'}],
          'CACertificateIdentifier': 'rds-ca-x', 'TagList': []}
    d = RdsMysql(db, _rds(orderable), _client(), _client())
    d._checkIsInstanceLatestGeneration()
    return d.results.get('LatestInstanceGeneration')


@pytest.fixture(autouse=True)
def _config():
    Config.init()
    Config.set('stsInfo', {'Account': '123456789012'})
    yield
    Config.init()


@pytest.mark.parametrize('order', [ORDERABLE, ORDERABLE[::-1], sorted(ORDERABLE, key=lambda s: s[::-1])])
@pytest.mark.parametrize('instClass, flagged', [
    ('db.m5.large', True), ('db.m6g.large', True), ('db.m7g.large', False),
    ('db.t3.micro', True), ('db.t4g.micro', False), ('db.r6i.large', False),
])
def test_latest_generation_uses_highest(order, instClass, flagged, monkeypatch):
    got = _run(instClass, order, monkeypatch)
    assert (got == [-1, instClass]) == flagged, got


PROBE = r'''
import json, sys
sys.path.insert(0, sys.argv[1])
import pytest
from tests.test_rds_latest_generation import _run, ORDERABLE
from utils.Config import Config
mp = pytest.MonkeyPatch()
Config.init()
Config.set('stsInfo', {'Account': '123456789012'})
print(json.dumps({c: _run(c, ORDERABLE, mp) for c in ('db.m5.large', 'db.m6g.large', 'db.m7g.large')}))
'''


def test_latest_generation_same_for_every_hash_seed():
    seen = set()
    for seed in range(12):
        env = dict(os.environ, PYTHONHASHSEED=str(seed))
        out = subprocess.run([sys.executable, '-c', PROBE, ROOT], cwd=ROOT, env=env,  # nosec B603
                             capture_output=True, text=True, timeout=120, check=True)
        seen.add(out.stdout.strip().splitlines()[-1])
    assert len(seen) == 1, seen
    got = json.loads(seen.pop())
    assert got == {'db.m5.large': [-1, 'db.m5.large'], 'db.m6g.large': [-1, 'db.m6g.large'],
                   'db.m7g.large': None}


@pytest.mark.parametrize('code, want', [
    ('InvalidParameterCombination', [-1, '**DEPRECIATED**db.m5.large']),
    ('AccessDenied', [-1, '_ERROR_']),
])
def test_orderable_read_error_keeps_deprecated_verdict(code, want, monkeypatch):
    # The '**DEPRECIATED**' result used to be overwritten by '_ERROR_' on the next line.
    import botocore.exceptions
    real = _rds

    def failing(orderable):
        rds = real(orderable)
        rds.describe_orderable_db_instance_options.side_effect = botocore.exceptions.ClientError(
            {'Error': {'Code': code, 'Message': 'x'}}, 'DescribeOrderableDBInstanceOptions')
        return rds
    monkeypatch.setattr(sys.modules[__name__], '_rds', failing)
    assert _run('db.m5.large', ORDERABLE, monkeypatch) == want


def test_family_not_in_orderable_list_does_not_raise(monkeypatch):
    # db.x2g is not offered for this engine version: used to raise KeyError 'x'.
    assert _run('db.x2g.large', ORDERABLE, monkeypatch) is None
