"""usecases/mcp: the MCP server finds the repo root and never waits on stdin.

The server lives in usecases/mcp/mcp_server/, three levels below the repo root.
It used to take usecases/mcp/ as the root, so main.py, services/ and
frameworks/ were never found. Without regions, main.py asks on stdin, which an
MCP client cannot answer, so run_scan must always pass --regions.
"""
import asyncio
import importlib.util
import json
import os
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_DIR = os.path.join(REPO, 'usecases', 'mcp', 'mcp_server')


def _load(name, relpath):
    # Load by path under a unique name: 'scanner' and 'tools' are generic names.
    spec = importlib.util.spec_from_file_location(name, os.path.join(SERVER_DIR, relpath))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def scanner():
    return _load('ssv2_mcp_scanner', 'scanner.py')


@pytest.fixture
def no_aws_region(monkeypatch, tmp_path):
    # An empty AWS setup: no region from env, config file or profile.
    for var in ('AWS_REGION', 'AWS_DEFAULT_REGION', 'AWS_PROFILE', 'AWS_DEFAULT_PROFILE'):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv('AWS_CONFIG_FILE', str(tmp_path / 'config'))
    monkeypatch.setenv('AWS_SHARED_CREDENTIALS_FILE', str(tmp_path / 'credentials'))


def test_scanner_paths_point_at_repo_root(scanner):
    assert os.path.samefile(scanner.BASE_DIR, REPO)
    assert scanner.MAIN_PY.is_file()
    assert 's3' in scanner.get_available_services()
    assert 'CIS' in scanner.get_available_frameworks()


def test_rules_paths_point_at_repo_root():
    pytest.importorskip('mcp')
    rules = _load('ssv2_mcp_rules', os.path.join('tools', 'rules.py'))
    assert os.path.samefile(rules.BASE_DIR, REPO)
    assert rules.SERVICES_DIR.is_dir()


def test_scan_without_regions_uses_the_default_region(scanner, no_aws_region, monkeypatch):
    monkeypatch.setenv('AWS_DEFAULT_REGION', 'eu-west-1')
    cmd = scanner._build_scan_cmd(services=['s3'])
    assert cmd[cmd.index('--regions') + 1] == 'eu-west-1'


def test_scan_with_regions_keeps_them(scanner, no_aws_region):
    cmd = scanner._build_scan_cmd(regions=['us-east-1', 'ap-southeast-1'])
    assert cmd[cmd.index('--regions') + 1] == 'us-east-1,ap-southeast-1'


def test_scan_never_asks_to_resume(scanner, no_aws_region):
    # The checkpoint stays after a scan; without --resume 0 the next scan of
    # the same scope asks "Resume?" on stdin, which an MCP client cannot answer.
    cmd = scanner._build_scan_cmd(regions=['us-east-1'], services=['s3'])
    assert cmd[cmd.index('--resume') + 1] == '0'


def test_scan_without_any_region_is_a_clear_error(scanner, no_aws_region):
    with pytest.raises(scanner.ScanError, match='No region given'):
        scanner._build_scan_cmd(services=['s3'])


def test_background_scan_never_reads_stdin(scanner, no_aws_region, monkeypatch):
    monkeypatch.setenv('AWS_DEFAULT_REGION', 'us-east-1')
    seen = {}

    class FakeProcess:
        pid = 4242
        returncode = 0

        def communicate(self, timeout=None):
            return '', ''

    def fake_popen(cmd, **kwargs):
        seen['cmd'] = cmd
        seen['kwargs'] = kwargs
        return FakeProcess()

    monkeypatch.setattr(scanner.subprocess, 'Popen', fake_popen)
    result = scanner.run_scan_async(services=['s3'])
    assert result['status'] == 'started'
    assert seen['kwargs'].get('stdin') is subprocess.DEVNULL
    assert '--regions' in seen['cmd']


def test_scan_progress_counts_only_service_result_files(scanner, tmp_path, monkeypatch):
    # Progress comes from utils/ForkResults.completedServices on the repo's __fork/.
    fork = tmp_path / '__fork'
    fork.mkdir()
    for name in ('s3.json', 's3.stat.json', 'iam.json', 'ec2.stat.json',
                 'CustomPage.TA.s3.json', 'api.json', 'error.txt', 'sess-uuid'):
        (fork / name).write_text('{}')
    monkeypatch.setattr(scanner, 'FORK_DIR', fork)
    monkeypatch.setitem(scanner._scan_state, 'running', True)
    monkeypatch.setitem(scanner._scan_state, 'started_at', 0)
    monkeypatch.setitem(scanner._scan_state, 'services_requested', ['s3', 'iam', 'ec2'])
    progress = scanner.get_scan_progress()
    assert progress['completed_services'] == ['iam', 's3']
    assert progress['remaining_services'] == ['ec2']
    assert progress['progress'] == '2/3 services'


@pytest.fixture
def cache(tmp_path, monkeypatch):
    mod = _load('ssv2_mcp_cache', 'cache.py')
    fork = tmp_path / '__fork'
    fork.mkdir()
    monkeypatch.setattr(mod, 'FORK_DIR', fork)
    # Skip __init__: it makes <repo>/.mcp_cache.
    return mod, mod.CacheManager.__new__(mod.CacheManager), fork


def test_cache_from_fork_reads_service_results_only(cache):
    # Fallback cache reads __fork/<svc>.json through utils/ForkResults.
    mod, mgr, fork = cache
    (fork / 's3.json').write_text(json.dumps({'us-east-1': {'b': 1}}))
    (fork / 'iam.json').write_text(json.dumps({'GLOBAL': {'u': 2}}))
    for name in ('s3.stat.json', 's3.charts.json', 'CustomPage.TA.s3.json', 'api.json',
                 'error.txt', 'sess-uuid', '.hidden.json'):
        (fork / name).write_text('{}')
    out = mgr._load_from_fork()
    assert out['source'] == str(fork)
    assert list(out['data']) == ['iam', 's3']
    assert out['data']['s3'] == {'us-east-1': {'b': 1}}
    assert out['scanned_at'].endswith('Z') and out['age_seconds'] >= 0


@pytest.mark.parametrize('body', ['', '{not json'])
def test_cache_from_fork_skips_empty_or_corrupt_file(cache, body):
    mod, mgr, fork = cache
    (fork / 's3.json').write_text('{}')
    (fork / 'ec2.json').write_text(body)
    assert mgr._load_from_fork()['data'] == {'s3': {}}


def test_cache_from_fork_none_when_no_results(cache):
    mod, mgr, fork = cache
    assert mgr._load_from_fork() is None
    (fork / 'ec2.json').write_text('{bad')
    (fork / 'ec2.stat.json').write_text('{}')
    assert mgr._load_from_fork() is None
    # Not service results either: main counted these, so has_cache was True.
    (fork / 'api.json').write_text('{}')
    (fork / 'CustomPage.TA.s3.json').write_text('{}')
    assert mgr._load_from_fork() is None


def test_requirements_pin_mcp_below_2():
    # mcp 2.x removed Server.list_tools(); the server fails on import.
    from packaging.requirements import Requirement
    with open(os.path.join(SERVER_DIR, 'requirements.txt')) as f:
        reqs = [Requirement(line) for line in f.read().splitlines()
                if line.strip() and not line.startswith('#')]
    spec = next(r for r in reqs if r.name == 'mcp').specifier
    assert '1.28.0' in spec and '1.29.1' in spec
    assert '2.0.0' not in spec and '2.3.0' not in spec


def test_stdio_server_lists_services_from_any_directory(tmp_path):
    """Start the real server from an unrelated cwd and call two tools over stdio."""
    pytest.importorskip('mcp')
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    cache_dir = os.path.join(REPO, '.mcp_cache')
    had_cache_dir = os.path.isdir(cache_dir)
    env = {k: v for k, v in os.environ.items() if not k.startswith('AWS_')}
    env.update({'AWS_CONFIG_FILE': str(tmp_path / 'config'),
                'AWS_SHARED_CREDENTIALS_FILE': str(tmp_path / 'credentials')})
    params = StdioServerParameters(
        command=sys.executable, args=[os.path.join(SERVER_DIR, 'server.py')],
        cwd=str(tmp_path), env=env)

    async def run():
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                services = await session.call_tool('list_supported_services', {})
                scan = await session.call_tool('run_scan', {'services': ['s3']})
                return json.loads(services.content[0].text), json.loads(scan.content[0].text)

    try:
        services, scan = asyncio.run(asyncio.wait_for(run(), timeout=60))
    finally:
        # The server makes <repo>/.mcp_cache on start; leave the tree as it was.
        if not had_cache_dir and os.path.isdir(cache_dir) and not os.listdir(cache_dir):
            os.rmdir(cache_dir)

    assert services['total'] > 0 and 's3' in services['services']
    # No region anywhere: a clear error instead of a scan waiting on stdin.
    assert scan['status'] == 'error'
    assert 'No region given' in scan['error']
