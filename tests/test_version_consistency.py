"""Every place that states the release version says the same thing.

Sources: utils/Config.py ADVISOR['VERSION'] (shown in the report footer), setup.py,
cloudscape-ui/package.json, cloudscape-ui/package-lock.json (root and packages[""]),
and the newest version heading in CHANGELOG.md. See docs/RELEASING.md.
"""
import ast
import json
import os
import re

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEMVER = re.compile(r'^\d+\.\d+\.\d+$')


def _read(*parts):
    with open(os.path.join(REPO, *parts), encoding='utf-8') as f:
        return f.read()


def _config_version():
    # Parse, not import: utils/Config.py imports boto3 and constants.
    tree = ast.parse(_read('utils', 'Config.py'))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == 'ADVISOR' for t in node.targets):
            return ast.literal_eval(node.value)['VERSION']
    raise AssertionError('ADVISOR not found in utils/Config.py')


def _setup_version():
    m = re.search(r"""\bversion\s*=\s*['"]([^'"]+)['"]""", _read('setup.py'))
    assert m, 'version= not found in setup.py'
    return m.group(1)


def _changelog_version():
    # Newest released heading, e.g. "## 2.6.0 - 2026-12-20"; [Unreleased] is skipped.
    m = re.search(r'^## \[?(\d+\.\d+\.\d+)\]?', _read('CHANGELOG.md'), re.MULTILINE)
    assert m, 'no "## X.Y.Z" heading in CHANGELOG.md'
    return m.group(1)


def test_all_version_strings_agree():
    pkg = json.loads(_read('cloudscape-ui', 'package.json'))
    lock = json.loads(_read('cloudscape-ui', 'package-lock.json'))
    found = {
        'utils/Config.py ADVISOR VERSION': _config_version(),
        'setup.py version': _setup_version(),
        'cloudscape-ui/package.json version': pkg['version'],
        'cloudscape-ui/package-lock.json version': lock['version'],
        'cloudscape-ui/package-lock.json packages[""] version': lock['packages']['']['version'],
        'CHANGELOG.md newest heading': _changelog_version(),
    }
    expected = found['utils/Config.py ADVISOR VERSION']
    assert SEMVER.match(expected), f'not X.Y.Z: {expected!r}'
    mismatched = {k: v for k, v in found.items() if v != expected}
    assert not mismatched, f'expected {expected} everywhere, got {mismatched}'
