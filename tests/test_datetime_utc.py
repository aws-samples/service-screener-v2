"""Times are timezone-aware UTC (datetime.utcnow() is deprecated since 3.12).

The Lambda memory check turns "now" into epoch seconds for Logs Insights. With
naive utcnow(), .timestamp() read it as LOCAL time, so on a UTC+8 host the
query window ended 8 hours in the past. The MCP cache keeps its scanned_at
format: naive ISO time plus 'Z'.
"""
import importlib.util
import json
import os
import sys
import time
import warnings
from datetime import datetime
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.lambda_.drivers.LambdaCommon import LambdaCommon  # noqa: E402


@pytest.fixture
def utc_plus_8(monkeypatch):
    if not hasattr(time, 'tzset'):
        pytest.skip('time.tzset is POSIX only')
    monkeypatch.setenv('TZ', 'Asia/Kuala_Lumpur')
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.fixture(autouse=True)
def _fresh_config():
    Config.init()
    yield
    Config.init()


def test_lambda_logs_query_window_ends_now_on_non_utc_host(utc_plus_8):
    logs = MagicMock()
    logs.describe_log_groups.return_value = {'logGroups': [{'logGroupName': '/aws/lambda/fn1'}]}
    logs.start_query.return_value = {'queryId': 'q1'}
    logs.get_query_results.return_value = {'status': 'Complete', 'results': []}
    Config.set('LogsClient', logs)
    fn = LambdaCommon({'FunctionName': 'fn1', 'MemorySize': 128}, MagicMock(), MagicMock(), {})

    with warnings.catch_warnings():
        warnings.filterwarnings('error', message=r'.*utcnow', category=DeprecationWarning)
        fn._check_memory_optimization()

    kw = logs.start_query.call_args.kwargs
    now = time.time()
    assert abs(kw['endTime'] - now) < 60, (kw['endTime'], now)
    assert kw['endTime'] - kw['startTime'] == 7 * 24 * 3600


def test_mcp_cache_scanned_at_format(tmp_path):
    spec = importlib.util.spec_from_file_location(
        'ssv2_mcp_cache', os.path.join(ROOT, 'usecases', 'mcp', 'mcp_server', 'cache.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cm = object.__new__(mod.CacheManager)
    cm.cache_dir = tmp_path

    cm.save_scan_results('111122223333', {})

    got = json.loads((tmp_path / '111122223333' / 'api-full.json').read_text())['scanned_at']
    assert got.endswith('Z') and '+' not in got, got
    parsed = datetime.fromisoformat(got[:-1])
    assert parsed.tzinfo is None


def test_mcp_cache_loaded_scanned_at_is_utc_on_non_utc_host(tmp_path, utc_plus_8):
    # Loaded files used to stamp LOCAL mtime with 'Z': 8 hours off on UTC+8.
    spec = importlib.util.spec_from_file_location(
        'ssv2_mcp_cache', os.path.join(ROOT, 'usecases', 'mcp', 'mcp_server', 'cache.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cm = object.__new__(mod.CacheManager)
    f = tmp_path / 'api-full.json'
    f.write_text('{}')
    os.utime(f, (1_700_000_000, 1_700_000_000))  # 2023-11-14T22:13:20Z

    assert cm._load_with_metadata(f)['scanned_at'] == '2023-11-14T22:13:20Z'
