"""scripts/third_party_licenses.py: picks one short licence name, reads requirement
lines, and lists every Cloudscape UI production dependency. No network."""
import importlib.util
import json
import os

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
SCRIPT = os.path.join(ROOT, 'scripts', 'third_party_licenses.py')
_spec = importlib.util.spec_from_file_location('third_party_licenses', SCRIPT)
tpl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tpl)


@pytest.mark.parametrize('expression, classifiers, text, want', [
    ('MIT', ['License :: OSI Approved :: BSD License'], 'x', 'MIT'),
    (None, ['License :: OSI Approved :: BSD License', 'Topic :: X'], 'x', 'BSD License'),
    (None, [], 'Apache 2.0', 'Apache 2.0'),
    (None, [], 'Copyright (c) 2020\n\nPermission is hereby granted ...', ''),
    (None, [], None, ''),
])
def test_licence_name(expression, classifiers, text, want):
    assert tpl.licence_name(expression, classifiers, text) == want


def test_read_requirements(tmp_path, monkeypatch):
    (tmp_path / 'r.txt').write_text(
        '# comment\nboto3==1.2.3\nbs4 == 4.1  # why\nmcp>=1.28.0,<2\n-e .\n\n')
    monkeypatch.setattr(tpl, 'ROOT', str(tmp_path))
    assert list(tpl.read_requirements('r.txt')) == [
        ('boto3', '==1.2.3'), ('bs4', '==4.1'), ('mcp', '>=1.28.0,<2')]


def test_js_rows_cover_every_production_dependency():
    with open(tpl.PACKAGE_JSON) as f:
        deps = json.load(f)['dependencies']
    rows = tpl.js_rows()
    assert [r[0] for r in rows] == sorted(deps)
    assert all(r[2] for r in rows), 'a locked package has no licence field'


def test_requirement_files_exist():
    for path, _ in tpl.REQUIREMENTS:
        assert os.path.isfile(os.path.join(ROOT, path)), path


def test_every_vendored_plugin_is_listed():
    plugins = os.path.join(ROOT, 'adminlte', 'aws', 'res', 'plugins')
    listed = {folder for folder, *_ in tpl.BUNDLED}
    for name in os.listdir(plugins):
        assert 'plugins/' + name in listed, 'add %s to BUNDLED' % name
    for folder in listed:
        assert os.path.isdir(os.path.join(ROOT, 'adminlte', 'aws', 'res', folder)), folder


@pytest.fixture
def no_lookups(monkeypatch):
    """--check must not read installed metadata or the network."""
    def boom(*a, **k):
        raise AssertionError('--check looked a package up')
    monkeypatch.setattr(tpl, 'from_installed', boom)
    monkeypatch.setattr(tpl, 'from_pypi', boom)


def test_check_committed_file_is_up_to_date(no_lookups):
    assert tpl.check() == 0


def _copy_tree(tmp_path, monkeypatch):
    """A copy of the inputs under tmp_path, with tpl pointed at it."""
    import shutil
    for path, _ in tpl.REQUIREMENTS:
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(os.path.join(ROOT, path), tmp_path / path)
    for rel in ('setup.py', 'docs/THIRD_PARTY_LICENSES.md',
                'cloudscape-ui/package.json', 'cloudscape-ui/package-lock.json'):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(os.path.join(ROOT, rel), tmp_path / rel)
    monkeypatch.setattr(tpl, 'ROOT', str(tmp_path))
    monkeypatch.setattr(tpl, 'OUT', str(tmp_path / 'docs/THIRD_PARTY_LICENSES.md'))
    monkeypatch.setattr(tpl, 'PACKAGE_JSON', str(tmp_path / 'cloudscape-ui/package.json'))
    monkeypatch.setattr(tpl, 'PACKAGE_LOCK', str(tmp_path / 'cloudscape-ui/package-lock.json'))
    return tmp_path


@pytest.mark.parametrize('edit', ['add', 'bump', 'remove'])
def test_check_fails_when_python_dependency_changes(tmp_path, monkeypatch, no_lookups, edit):
    root = _copy_tree(tmp_path, monkeypatch)
    req = root / 'requirements.txt'
    text = req.read_text()
    if edit == 'add':
        text += 'six==1.17.0\n'
    elif edit == 'bump':
        text = text.replace('boto3==1.45.5', 'boto3==1.45.6')
    else:
        text = text.replace('feedparser==6.0.14\n', '')
    req.write_text(text)
    assert tpl.check() == 1


def test_check_fails_when_js_dependency_is_added(tmp_path, monkeypatch, no_lookups):
    root = _copy_tree(tmp_path, monkeypatch)
    pkg = json.loads((root / 'cloudscape-ui/package.json').read_text())
    pkg['dependencies']['left-pad'] = '1.3.0'
    (root / 'cloudscape-ui/package.json').write_text(json.dumps(pkg))
    assert tpl.check() == 1


def test_range_is_listed_as_range():
    """A new mcp 1.x release must not make --check fail: the row shows the range."""
    with open(tpl.OUT) as f:
        assert '| [mcp](https://pypi.org/project/mcp/) | >=1.28.0,<2 |' in f.read()


def test_check_fails_when_range_changes(tmp_path, monkeypatch, no_lookups):
    root = _copy_tree(tmp_path, monkeypatch)
    req = root / 'usecases/mcp/mcp_server/requirements.txt'
    req.write_text(req.read_text().replace('<2', '<3'))
    assert tpl.check() == 1
