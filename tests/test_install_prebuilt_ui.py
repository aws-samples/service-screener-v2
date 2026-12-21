"""scripts/install.sh with the prebuilt UI from scripts/build-ui-asset.sh.

Each test runs the real scripts in a small fake clone, offline: the release URL
is a file:// folder, the venv python is a stub that skips pip, and `npm`/`node`
are stubs that record their calls (the prebuilt path must never call them).
"""
import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import constants  # noqa: E402
from utils.OutputGenerator import OutputGenerator  # noqa: E402

ASSET = 'cloudscape-ui-dist.tar.gz'
BUILT_HTML = '<html><head></head><body>PREBUILT</body></html>'


@pytest.fixture
def clone(tmp_path):
    repo = tmp_path / 'clone'
    (repo / 'scripts').mkdir(parents=True)
    for name in ('install.sh', 'build-ui-asset.sh', 'ui_source_hash.py'):
        shutil.copy(os.path.join(ROOT, 'scripts', name), repo / 'scripts' / name)
    (repo / 'main.py').write_text('')
    (repo / 'requirements.txt').write_text('')
    ui = repo / 'cloudscape-ui'
    (ui / 'src').mkdir(parents=True)
    (ui / 'src' / 'App.jsx').write_text('export default 1\n')
    (ui / 'package.json').write_text('{"name": "ui"}\n')
    (ui / 'package-lock.json').write_text('{}\n')
    (ui / 'index.html').write_text('<html></html>\n')
    # Stub venv python: pip does nothing, everything else is the real python.
    venv = tmp_path / 'venv'
    (venv / 'bin').mkdir(parents=True)
    stub = venv / 'bin' / 'python'
    stub.write_text(f'#!/bin/sh\ncase "$1" in -m) exit 0 ;; esac\nexec {sys.executable} "$@"\n')
    stub.chmod(0o755)
    # Stub node 22.22 and npm: `npm run build` writes dist/index.html.
    fakebin = tmp_path / 'fakebin'
    fakebin.mkdir()
    log = tmp_path / 'npm.log'
    (fakebin / 'node').write_text('#!/bin/sh\necho v22.22.0\n')
    (fakebin / 'npm').write_text(
        f'#!/bin/sh\necho "npm $* cache=${{npm_config_cache:-}}" >> {log}\n'
        'if [ "$1" = ci ]; then mkdir -p node_modules; fi\n'
        f'if [ "$1" = run ]; then mkdir -p dist && echo \'{BUILT_HTML}\' > dist/index.html; fi\n')
    for f in ('node', 'npm'):
        (fakebin / f).chmod(0o755)
    home = tmp_path / 'home'
    home.mkdir()
    return {'repo': repo, 'ui': ui, 'venv': venv, 'home': home, 'log': log,
            'fakebin': fakebin, 'assets': tmp_path / 'assets'}


def _env(c, node=True, **extra):
    path = '/usr/bin:/bin'
    if node:
        path = f"{c['fakebin']}:{path}"
    env = {'PATH': path, 'HOME': str(c['home'])}
    env.update(extra)
    return env


def _install(c, *args, node=True, **extra):
    url = f"file://{c['assets']}"
    return subprocess.run(['bash', str(c['repo'] / 'scripts' / 'install.sh'), '--venv', str(c['venv']),
                           '--ui-release-url', url, *args],
                          capture_output=True, text=True, env=_env(c, node, **extra), timeout=60)


def _make_asset(c):
    dist = c['ui'] / 'dist'
    dist.mkdir()
    (dist / 'index.html').write_text(BUILT_HTML)
    proc = subprocess.run(['bash', str(c['repo'] / 'scripts' / 'build-ui-asset.sh'), '--no-build',
                           '--out', str(c['assets'])],
                          capture_output=True, text=True, env=_env(c), timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert (c['assets'] / ASSET).is_file()
    assert (c['assets'] / f'{ASSET}.sha256').read_text().endswith(f'  {ASSET}\n')
    shutil.rmtree(dist)


def _npm_calls(c):
    return c['log'].read_text() if c['log'].exists() else ''


def test_source_list_matches_the_stale_build_check():
    sys.path.insert(0, os.path.join(ROOT, 'scripts'))
    import ui_source_hash
    assert ui_source_hash.SOURCES == OutputGenerator.CLOUDSCAPE_SOURCES


def test_prebuilt_ui_is_used_without_node_and_the_loader_finds_it(clone, monkeypatch):
    _make_asset(clone)
    proc = _install(clone, node=False)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert 'Using the prebuilt UI' in out
    assert 'npm' not in _npm_calls(clone)
    assert (clone['ui'] / 'dist' / 'index.html').read_text() == BUILT_HTML
    assert (clone['ui'] / 'dist' / 'UI_SOURCE_SHA256').is_file()
    # The scan's loader finds the unpacked UI, and it is not flagged stale.
    monkeypatch.setattr(constants, 'ROOT_DIR', str(clone['repo']))
    assert OutputGenerator.hasCloudscapeBuild()
    assert not OutputGenerator.isCloudscapeBuildStale()
    # Running it again changes nothing and downloads nothing.
    shutil.rmtree(clone['assets'])
    again = _install(clone, node=False)
    assert again.returncode == 0, again.stdout + again.stderr
    assert 'already built from this source' in again.stdout
    assert (clone['ui'] / 'dist' / 'index.html').read_text() == BUILT_HTML


def test_no_asset_falls_back_to_the_local_build(clone):
    proc = _install(clone)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert 'No prebuilt UI there' in out
    calls = _npm_calls(clone)
    assert 'npm ci' in calls and 'npm run build' in calls
    assert (clone['ui'] / 'dist' / 'index.html').is_file()
    # The local build is stamped too, so the next run skips it.
    again = _install(clone)
    assert 'already built from this source' in again.stdout
    assert _npm_calls(clone).count('npm run build') == 1


def test_asset_from_other_ui_source_is_not_used(clone):
    _make_asset(clone)
    (clone['ui'] / 'src' / 'App.jsx').write_text('export default 2\n')
    proc = _install(clone)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert 'built from other UI source' in proc.stdout
    assert 'npm run build' in _npm_calls(clone)


def test_asset_with_a_wrong_sha256_is_not_used(clone):
    _make_asset(clone)
    (clone['assets'] / f'{ASSET}.sha256').write_text('0' * 64 + f'  {ASSET}\n')
    proc = _install(clone)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert 'does not match its sha256' in proc.stdout
    assert 'npm run build' in _npm_calls(clone)


def test_asset_with_files_outside_dist_is_not_used(clone, tmp_path):
    evil = tmp_path / 'evil'
    (evil / 'dist').mkdir(parents=True)
    (evil / 'dist' / 'index.html').write_text(BUILT_HTML)
    (evil / 'other.sh').write_text('x')
    clone['assets'].mkdir()
    subprocess.run(['tar', '-C', str(evil), '-czf', str(clone['assets'] / ASSET), 'dist', 'other.sh'],
                   check=True)
    import hashlib
    digest = hashlib.sha256((clone['assets'] / ASSET).read_bytes()).hexdigest()
    (clone['assets'] / f'{ASSET}.sha256').write_text(f'{digest}  {ASSET}\n')
    proc = _install(clone)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert 'files outside dist/' in proc.stdout
    assert not (clone['repo'] / 'other.sh').exists()


def test_cloudshell_fallback_keeps_caches_and_node_modules_out_of_home(clone):
    proc = _install(clone, AWS_EXECUTION_ENV='CloudShell')
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    # The fake clone is not under HOME, as a /tmp clone would not be.
    assert 'Clone into ~ instead' in out
    assert 'git clone https://github.com/aws-samples/service-screener-v2.git ~/service-screener-v2' in out
    calls = _npm_calls(clone)
    assert 'npm run build' in calls
    cache = calls.split('cache=')[1].split()[0]
    assert cache and not cache.startswith(str(clone['home']))
    assert not (clone['ui'] / 'node_modules').exists()
    assert (clone['ui'] / 'dist' / 'index.html').is_file()
    assert 'Install size:' in out


def test_build_ui_forces_the_local_build(clone):
    _make_asset(clone)
    proc = _install(clone, '--build-ui')
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert 'Looking for a prebuilt UI' not in proc.stdout
    assert 'npm run build' in _npm_calls(clone)


def _signed_asset(c, tmp_path, build):
    """Pack tmp_path/evil/dist (made by `build`) as the asset with a correct sha256."""
    import hashlib
    evil = tmp_path / 'evil'
    (evil / 'dist').mkdir(parents=True)
    (evil / 'dist' / 'index.html').write_text(BUILT_HTML)
    build(evil / 'dist')
    c['assets'].mkdir()
    subprocess.run(['tar', '-C', str(evil), '-czf', str(c['assets'] / ASSET), 'dist'], check=True)
    digest = hashlib.sha256((c['assets'] / ASSET).read_bytes()).hexdigest()
    (c['assets'] / f'{ASSET}.sha256').write_text(f'{digest}  {ASSET}\n')


@pytest.mark.parametrize('make', [
    lambda d: os.symlink('/etc/passwd', d / 'link'),
    lambda d: os.mkfifo(d / 'pipe'),
], ids=['symlink', 'fifo'])
def test_asset_with_links_or_special_files_is_not_used(clone, tmp_path, make):
    _signed_asset(clone, tmp_path, make)
    proc = _install(clone)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert 'files outside dist/ or links' in proc.stdout
    assert 'npm run build' in _npm_calls(clone)


@pytest.mark.parametrize('origin, slug', [
    ('https://github.com/aws-samples/service-screener-v2.git', 'aws-samples/service-screener-v2'),
    ('https://github.com/kuettai/service-screener-v2', 'kuettai/service-screener-v2'),
    ('https://github.com/kuettai/service-screener-v2/', 'kuettai/service-screener-v2'),
    ('git@github.com:kuettai/service-screener-v2.git', 'kuettai/service-screener-v2'),
    ('ssh://git@github.com/kuettai/service-screener-v2.git', 'kuettai/service-screener-v2'),
    ('https://user@github.com/kuettai/service-screener-v2.git', 'kuettai/service-screener-v2'),
    ('https://gitlab.example.com/team/service-screener-v2.git', None),
    ('https://github.com.evil.example/x/service-screener-v2.git', None),
])
def test_release_url_follows_the_clone_origin(clone, origin, slug):
    # Offline: a curl stub that fails like a 404, so the run falls back to the build.
    (clone['fakebin'] / 'curl').write_text('#!/bin/sh\nexit 22\n')
    (clone['fakebin'] / 'curl').chmod(0o755)
    subprocess.run(['git', 'init', '-q', str(clone['repo'])], check=True)
    subprocess.run(['git', '-C', str(clone['repo']), 'remote', 'add', 'origin', origin], check=True)
    proc = subprocess.run(['bash', str(clone['repo'] / 'scripts' / 'install.sh'), '--venv', str(clone['venv'])],
                          capture_output=True, text=True, env=_env(clone), timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    if slug:
        assert f'https://github.com/{slug}/releases/latest/download/{ASSET}' in proc.stdout
    else:
        assert 'origin is not on GitHub' in proc.stdout
        assert 'Looking for a prebuilt UI' not in proc.stdout
    assert 'npm run build' in _npm_calls(clone)
