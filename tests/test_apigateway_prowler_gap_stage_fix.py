"""ApiGatewayRest._checkStage: ExecutionLogging and EncryptionAtRest.

Before the fix, `value != 'INFO' or 'ERROR'` was always true, so every
method setting raised ExecutionLogging, and every stage with caching on
raised EncryptionAtRest even when cacheDataEncrypted was true.
"""
import importlib.util
import os
import subprocess  # nosec B404
import sys
import tempfile
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.apigateway.drivers.ApiGatewayRest import ApiGatewayRest  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_scan():
    Config.init()
    yield
    Config.init()


def _run(methodSettings):
    client = MagicMock()
    client.get_stages.return_value = {'item': [{
        'stageName': 'prod',
        'methodSettings': methodSettings,
        'tracingEnabled': True,
        'clientCertificateId': 'cert',
        'webAclArn': 'arn:aws:wafv2:us-east-1:111122223333:regional/webacl/a/b',
    }]}
    d = ApiGatewayRest({'id': 'abc123', 'name': 'api'}, client)
    d._checkStage()
    return d.results


@pytest.mark.parametrize('level', ['INFO', 'ERROR'])
def test_logging_info_or_error_not_flagged(level):
    r = _run({'*/*': {'loggingLevel': level, 'cachingEnabled': False}})
    assert 'ExecutionLogging' not in r


@pytest.mark.parametrize('settings', [
    {'*/*': {'loggingLevel': 'OFF'}},
    {'*/*': {'metricsEnabled': True}},  # no loggingLevel at all
    {},  # no method settings
])
def test_logging_off_flagged(settings):
    r = _run(settings)
    assert r['ExecutionLogging'][0] == -1


def test_one_method_off_flags_stage():
    r = _run({'*/*': {'loggingLevel': 'INFO'}, 'res/GET': {'loggingLevel': 'OFF'}})
    assert r['ExecutionLogging'][0] == -1


def test_cache_encrypted_not_flagged():
    r = _run({'*/*': {'loggingLevel': 'INFO', 'cachingEnabled': True, 'cacheDataEncrypted': True}})
    assert 'EncryptionAtRest' not in r
    assert r['CachingEnabled'][0] == 1


def test_cache_unencrypted_flagged():
    r = _run({'*/*': {'loggingLevel': 'INFO', 'cachingEnabled': True, 'cacheDataEncrypted': False}})
    assert r['EncryptionAtRest'][0] == -1


def test_cache_off_no_encryption_finding():
    r = _run({'*/*': {'loggingLevel': 'INFO', 'cachingEnabled': False, 'cacheDataEncrypted': False}})
    assert 'EncryptionAtRest' not in r


def _runStages(cls, stages):
    client = MagicMock()
    client.get_stages.return_value = {'item': [dict(s, tracingEnabled=True, clientCertificateId='c',
                                                    webAclArn='arn:waf') for s in stages]}
    d = cls({'id': 'abc123', 'name': 'api'}, client)
    d._checkStage()
    return d.results


CACHED = {'stageName': 'prod', 'methodSettings': {'*/*': {'loggingLevel': 'INFO', 'cachingEnabled': True,
                                                          'cacheDataEncrypted': True}}}
BARE = {'stageName': 'dev', 'methodSettings': {}}


@pytest.mark.parametrize('stages', [[CACHED, BARE], [BARE, CACHED]])
def test_caching_finding_does_not_depend_on_stage_order(stages):
    assert _runStages(ApiGatewayRest, stages)['CachingEnabled'] == [-1, 'Stage name: dev']


# ---- before/after: the driver as it was before the fix (commit 4f7b12f) ----
PRE_FIX_COMMIT = '4f7b12f'
DRIVER = 'services/apigateway/drivers/ApiGatewayRest.py'


def _loadPreFix():
    try:
        src = subprocess.check_output(['git', '-C', ROOT, 'show', f'{PRE_FIX_COMMIT}:{DRIVER}'],  # nosec B603 B607
                                      stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip(f'{PRE_FIX_COMMIT} not in this checkout')
    fd, path = tempfile.mkstemp(suffix='.py')
    with os.fdopen(fd, 'wb') as f:
        f.write(src)
    spec = importlib.util.spec_from_file_location('PreFixApiGatewayRest', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    os.unlink(path)
    return mod.ApiGatewayRest


# (stage, pre-fix results, post-fix results) for the three keys the fix changed.
BEFORE_AFTER = [
    # Logging at INFO, cache on and encrypted: old raised two false findings.
    (CACHED, {'ExecutionLogging': -1, 'CachingEnabled': 1, 'EncryptionAtRest': -1},
     {'CachingEnabled': 1}),
    # Logging at ERROR, no cache: old raised a false ExecutionLogging.
    ({'stageName': 's', 'methodSettings': {'*/*': {'loggingLevel': 'ERROR'}}},
     {'ExecutionLogging': -1}, {}),
    # Logging OFF: both flag it.
    ({'stageName': 's', 'methodSettings': {'*/*': {'loggingLevel': 'OFF'}}},
     {'ExecutionLogging': -1}, {'ExecutionLogging': -1}),
    # Cache on, not encrypted: both flag EncryptionAtRest.
    ({'stageName': 's', 'methodSettings': {'*/*': {'loggingLevel': 'INFO', 'cachingEnabled': True,
                                                   'cacheDataEncrypted': False}}},
     {'ExecutionLogging': -1, 'CachingEnabled': 1, 'EncryptionAtRest': -1},
     {'CachingEnabled': 1, 'EncryptionAtRest': -1}),
    # No method settings (logging off): old missed it.
    (BARE, {}, {'ExecutionLogging': -1, 'CachingEnabled': -1}),
]
KEYS = ('ExecutionLogging', 'CachingEnabled', 'EncryptionAtRest')


@pytest.mark.parametrize('stage,before,after', BEFORE_AFTER)
def test_before_and_after_fix(stage, before, after):
    old = _runStages(_loadPreFix(), [stage])
    new = _runStages(ApiGatewayRest, [stage])
    assert {k: old[k][0] for k in KEYS if k in old} == before
    assert {k: new[k][0] for k in KEYS if k in new} == after
