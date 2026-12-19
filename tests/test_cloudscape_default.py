"""The Cloudscape UI is the default report and --beta is a deprecated no-op.

- Cloudscape build present: index.html is Cloudscape, AdminLTE is index-legacy.html.
- Build missing: AdminLTE stays index.html and a hint names the build command.
- --beta (any value) only prints a deprecation warning.
- The GenAI '?' button and modal are gone.
"""
import importlib.util
import os
import shutil
import subprocess
import sys

import pytest
import requests

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import utils.OutputGenerator as og_mod  # noqa: E402
from utils.ArguParser import ArguParser  # noqa: E402
from utils.Config import Config  # noqa: E402
from utils.OutputGenerator import OutputGenerator  # noqa: E402
from services.PageBuilder import PageBuilder  # noqa: E402

ACCOUNT = '111122223333'
CS_HTML = '<html><head><script type="module">app()</script></head><body>CLOUDSCAPE</body></html>'
LTE_HTML = '<html>ADMINLTE</html>'
_MISSING = object()


@pytest.fixture(autouse=True)
def _restoreConfig():
    cache = Config.retrieveAllCache()
    keys = ('HTML_ACCOUNT_FOLDER_FULLPATH', 'stsInfo', 'enriched_content_data')
    saved = {k: cache.get(k, _MISSING) for k in keys}
    yield
    for k, v in saved.items():
        if v is _MISSING:
            cache.pop(k, None)
        else:
            cache[k] = v


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A fake repo root and account folder; _generate_legacy writes AdminLTE's
    index.html and api-full.json, as the real one does. npm must never run."""
    root = tmp_path / 'repo'
    out = root / 'adminlte' / 'aws' / ACCOUNT
    out.mkdir(parents=True)
    monkeypatch.setattr(og_mod._C, 'ROOT_DIR', str(root))
    Config.set('HTML_ACCOUNT_FOLDER_FULLPATH', str(out))
    Config.set('stsInfo', {'Account': ACCOUNT})
    Config.set('enriched_content_data', None)

    def fakeLegacy(self):
        (out / 'index.html').write_text(LTE_HTML)
        (out / 'api-full.json').write_text('{"s3": {}}')

    def noNpm(*a, **k):
        raise AssertionError('the scan must not run npm or node: {}'.format(a))

    monkeypatch.setattr(OutputGenerator, '_generate_legacy', fakeLegacy)
    monkeypatch.setattr(og_mod.subprocess, 'run', noNpm)
    warnings = []
    monkeypatch.setattr(og_mod, '_warn', warnings.append)
    return root, out, warnings


def _build(root):
    dist = root / 'cloudscape-ui' / 'dist'
    dist.mkdir(parents=True)
    (dist / 'index.html').write_text(CS_HTML)


def test_build_present_cloudscape_is_index_and_adminlte_is_legacy(env):
    root, out, warnings = env
    _build(root)
    gen = OutputGenerator()
    gen.generate({}, ['us-east-1'])

    assert gen.cloudscape_generated is True
    index = (out / 'index.html').read_text()
    assert 'CLOUDSCAPE' in index and 'window.__REPORT_DATA__' in index
    assert (out / 'index-legacy.html').read_text() == LTE_HTML
    assert warnings == []


def test_build_missing_adminlte_is_index_and_hint_is_printed(env):
    root, out, warnings = env
    gen = OutputGenerator()
    gen.generate({}, ['us-east-1'])

    assert gen.cloudscape_generated is False
    assert (out / 'index.html').read_text() == LTE_HTML
    assert not (out / 'index-legacy.html').exists()
    assert warnings == [OutputGenerator.CLOUDSCAPE_BUILD_HINT]
    assert 'cd cloudscape-ui && npm install && npm run build' in warnings[0]


def test_hint_uses_the_install_doc_build_commands():
    with open(os.path.join(ROOT, 'docs', 'INSTALL.md'), encoding='utf-8') as f:
        doc = f.read()
    assert 'cd cloudscape-ui\n   npm install\n   npm run build\n   cd ..' in doc
    assert 'cd cloudscape-ui && npm install && npm run build && cd ..' in OutputGenerator.CLOUDSCAPE_BUILD_HINT


def test_embed_failure_keeps_adminlte_as_index(env, monkeypatch):
    root, out, warnings = env
    _build(root)

    def boom(self):
        raise OSError('disk full')

    monkeypatch.setattr(OutputGenerator, '_embed_data', boom)
    gen = OutputGenerator()
    gen.generate({}, ['us-east-1'])

    assert gen.cloudscape_generated is False
    assert (out / 'index.html').read_text() == LTE_HTML
    assert not (out / 'index-legacy.html').exists()


@pytest.mark.parametrize('broken', ['', '<html><head><script>cut'])
def test_incomplete_build_keeps_adminlte_as_index(env, broken):
    root, out, warnings = env
    _build(root)
    (root / 'cloudscape-ui' / 'dist' / 'index.html').write_text(broken)
    gen = OutputGenerator()
    gen.generate({}, ['us-east-1'])

    assert gen.cloudscape_generated is False
    assert (out / 'index.html').read_text() == LTE_HTML
    assert not (out / 'index-legacy.html').exists()
    assert any('looks incomplete' in w for w in warnings)


def _age(path, seconds):
    t = os.path.getmtime(path) - seconds
    os.utime(path, (t, t))


def test_fresh_build_prints_no_stale_warning(env):
    root, out, warnings = env
    src = root / 'cloudscape-ui' / 'src' / 'components'
    src.mkdir(parents=True)
    (src / 'App.jsx').write_text('x')
    (root / 'cloudscape-ui' / 'package.json').write_text('{}')
    _age(src / 'App.jsx', 100)
    _age(root / 'cloudscape-ui' / 'package.json', 100)
    _build(root)
    OutputGenerator().generate({}, ['us-east-1'])
    assert OutputGenerator.STALE_BUILD_WARNING not in warnings
    assert warnings == []


@pytest.mark.parametrize('changed', ['src/components/App.jsx', 'package.json'])
def test_source_newer_than_build_prints_one_stale_warning(env, changed):
    root, out, warnings = env
    ui = root / 'cloudscape-ui'
    _build(root)
    _age(ui / 'dist' / 'index.html', 100)
    path = ui / changed
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('new')
    gen = OutputGenerator()
    gen.generate({}, ['us-east-1'])
    assert warnings == [OutputGenerator.STALE_BUILD_WARNING]
    assert gen.cloudscape_generated is True  # still uses the old build


def test_no_build_is_never_stale(env):
    root, out, warnings = env
    assert OutputGenerator.isCloudscapeBuildStale() is False


def _load(argv, monkeypatch, capsys):
    monkeypatch.setattr(sys, 'argv', ['main.py'] + argv)
    args = ArguParser.Load()
    return args, capsys.readouterr()


@pytest.mark.parametrize('value', ['1', '0', 'true'])
def test_beta_is_a_deprecated_no_op(value, monkeypatch, capsys):
    base, baseOut = _load(['--regions', 'us-east-1'], monkeypatch, capsys)
    args, out = _load(['--regions', 'us-east-1', '--beta', value], monkeypatch, capsys)

    assert 'beta' not in args
    assert args == base
    assert out.err.strip() == ArguParser.BETA_DEPRECATION
    assert '--beta is no longer needed; Cloudscape is now the default' in out.err
    assert 'beta' not in baseOut.err


def test_bare_beta_is_a_deprecated_no_op(monkeypatch, capsys):
    base, _ = _load(['--regions', 'us-east-1'], monkeypatch, capsys)
    args, out = _load(['--regions', 'us-east-1', '--beta'], monkeypatch, capsys)
    assert args == base
    assert out.err.strip() == ArguParser.BETA_DEPRECATION


@pytest.mark.parametrize('argv,want', [([], False), (['--disable-content-enrichment', '1'], '1')])
def test_content_enrichment_can_be_turned_off(argv, want, monkeypatch, capsys):
    args, _ = _load(['--regions', 'us-east-1'] + argv, monkeypatch, capsys)
    assert args['disable_content_enrichment'] == want


def test_enrichment_connect_timeout_is_short(monkeypatch):
    from utils.ContentEnrichment.content_aggregator import ContentAggregator
    agg = ContentAggregator(timeout=30, max_retries=1)
    seen = {}

    def fakeGet(url, timeout):
        seen['timeout'] = timeout
        raise requests.exceptions.ConnectionError('offline')

    monkeypatch.setattr(agg.session, 'get', fakeGet)
    with pytest.raises(Exception):
        agg.fetch_content('https://aws.amazon.com/blogs/security/feed/', 30)
    assert seen['timeout'] == (5, 30)


def test_beta_help_says_deprecated():
    assert 'Deprecated' in ArguParser.CLI_ARGUMENT_RULES['beta']['help']


def test_summary_card_has_no_genai_button():
    pb = object.__new__(PageBuilder)
    html = pb.generateCard('SUMMARY_abc', '<p>x</p>', title='A finding')
    assert 'genai' not in html.lower()
    assert 'question-circle' not in html
    assert not hasattr(PageBuilder, 'genaiModalHtml')


def test_no_genai_code_left_in_page_builders():
    for path in ('services/PageBuilder.py', 'frameworks/WAFS/WAFS.py', 'frameworks/WAFS2027/WAFS2027.py'):
        with open(os.path.join(ROOT, path), encoding='utf-8') as f:
            src = f.read()
        assert 'genai' not in src.lower(), path
        assert 'isBeta' not in src, path


def test_mcp_scan_never_passes_beta(monkeypatch):
    spec = importlib.util.spec_from_file_location(
        'ssv2_mcp_scanner_beta', os.path.join(ROOT, 'usecases', 'mcp', 'mcp_server', 'scanner.py'))
    scanner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scanner)
    for plat in ('darwin', 'linux'):
        monkeypatch.setattr(scanner, 'platform', plat)
        assert '--beta' not in scanner._build_scan_cmd(regions=['us-east-1'], services=['s3'])


NODE = shutil.which('node')


def _check(version):
    script = ("const r = require(process.argv[1]).check(process.argv[2]);"
              "process.stdout.write(r === null ? 'OK' : r);")
    path = os.path.join(ROOT, 'cloudscape-ui', 'check-node.cjs')
    return subprocess.run([NODE, '-e', script, path, version],
                          capture_output=True, text=True, check=True, timeout=30).stdout


@pytest.mark.skipif(NODE is None, reason='node is not installed')
@pytest.mark.parametrize('version', ['18.20.4', '20.19.0', '22.12.0', '22.21.9', 'v22.21.1'])
def test_node_check_rejects_old_node(version):
    msg = _check(version)
    assert msg.startswith('ERROR: Node.js ' + version + ' is too old')
    assert '22.22.0' in msg


@pytest.mark.skipif(NODE is None, reason='node is not installed')
@pytest.mark.parametrize('version', ['22.22.0', '22.23.4', '24.22.1', 'v26.0.0'])
def test_node_check_accepts_new_node(version):
    assert _check(version) == 'OK'


def test_node_check_runs_before_install_and_build():
    import json
    with open(os.path.join(ROOT, 'cloudscape-ui', 'package.json'), encoding='utf-8') as f:
        scripts = json.load(f)['scripts']
    assert scripts['preinstall'] == 'node check-node.cjs'
    assert scripts['prebuild'] == 'node check-node.cjs'
