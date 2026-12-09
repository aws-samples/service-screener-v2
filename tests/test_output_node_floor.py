"""OutputGenerator warns before the Cloudscape build when the local Node is
older than cloudscape-ui/package.json's engines floor (>=22.22.0)."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import utils.OutputGenerator as og_mod  # noqa: E402
from utils.OutputGenerator import OutputGenerator  # noqa: E402


def _runWithNode(monkeypatch, stdout, returncode=0):
    warnings = []
    monkeypatch.setattr(og_mod, '_warn', warnings.append)
    monkeypatch.setattr(
        og_mod.subprocess, 'run',
        lambda *a, **k: subprocess.CompletedProcess(a[0], returncode, stdout, ''))
    OutputGenerator()._warn_on_unsupported_node()
    return warnings


@pytest.mark.parametrize('version', ['v20.19.0', 'v22.12.0', 'v22.21.9', 'v18.20.4'])
def test_warns_below_floor(monkeypatch, version):
    warnings = _runWithNode(monkeypatch, version + '\n')
    assert len(warnings) == 1
    assert version.lstrip('v') in warnings[0]
    assert '>=22.22.0' in warnings[0]


@pytest.mark.parametrize('version', ['v22.22.0', 'v22.23.5', 'v24.22.1', 'v25.0.0'])
def test_silent_at_or_above_floor(monkeypatch, version):
    assert _runWithNode(monkeypatch, version + '\n') == []


@pytest.mark.parametrize('stdout,rc', [('garbage', 0), ('v22', 0), ('', 1)])
def test_silent_when_version_unreadable(monkeypatch, stdout, rc):
    assert _runWithNode(monkeypatch, stdout, rc) == []


def test_silent_when_node_missing(monkeypatch):
    warnings = []
    monkeypatch.setattr(og_mod, '_warn', warnings.append)

    def missing(*a, **k):
        raise FileNotFoundError('node')

    monkeypatch.setattr(og_mod.subprocess, 'run', missing)
    OutputGenerator()._warn_on_unsupported_node()
    assert warnings == []


def test_floor_matches_package_engines():
    with open(os.path.join(ROOT, 'cloudscape-ui', 'package.json'), encoding='utf-8') as f:
        engines = json.load(f)['engines']['node']
    with open(os.path.join(ROOT, 'cloudscape-ui', '.nvmrc'), encoding='utf-8') as f:
        nvmrc = f.read().strip()
    floor = '.'.join(str(p) for p in OutputGenerator.NODE_MIN)
    assert engines == '>=' + floor
    assert nvmrc == floor
