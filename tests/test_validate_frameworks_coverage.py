"""scripts/validate_frameworks.py coverage check: a check that no framework maps
and frameworks/not_mappable.json does not explain is a warning, never a failure.
Neither the validator nor pytest fails on it. A map.json entry, or a
not_mappable.json entry, that names a check which does not exist still fails."""

import importlib.util
import json
import warnings
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    'validate_frameworks', ROOT / 'scripts' / 'validate_frameworks.py')
vf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vf)


def _warnUnexplainedUnmapped():
    """Raise each coverage warning as a pytest warning, never as a failure."""
    for message in vf.unmappedRuleWarnings(vf.loadCheckUniverse()):
        warnings.warn(message, UserWarning, stacklevel=2)


def test_repo_unmapped_checks_only_warn():
    _warnUnexplainedUnmapped()


def test_not_mappable_entries_are_real_checks():
    notMappable, error = vf.loadNotMappable()
    assert error is None
    universe = vf.loadCheckUniverse()
    missing = [entry for entry in notMappable
               if entry.partition('.')[2] not in universe.get(entry.partition('.')[0], ())]
    assert missing == []


def test_new_unmapped_check_warns_in_pytest(monkeypatch):
    real = vf.loadCheckUniverse
    monkeypatch.setattr(vf, 'loadCheckUniverse',
                        lambda: {**real(), 'demo': {'brandNewRule'}})
    with pytest.warns(UserWarning, match="'demo.brandNewRule' is not mapped"):
        _warnUnexplainedUnmapped()


def test_new_unmapped_check_warns_and_does_not_fail(monkeypatch, capsys):
    real = vf.loadCheckUniverse
    monkeypatch.setattr(vf, 'loadCheckUniverse',
                        lambda: {**real(), 'demo': {'brandNewRule'}})
    monkeypatch.setattr('sys.argv', ['validate_frameworks.py'])
    assert vf.main() == 0
    assert "'demo.brandNewRule' is not mapped in any framework" in capsys.readouterr().out


def test_map_entry_to_missing_check_fails(tmp_path, monkeypatch):
    mapPath = tmp_path / 'DEMO' / 'map.json'
    mapPath.parent.mkdir()
    mapPath.write_text(json.dumps({'metadata': {},
                                   'mapping': {'T': {'C': ['sqs.noSuchCheck']}}}))
    monkeypatch.setattr(vf, 'frameworkMapPaths', lambda: [mapPath])
    monkeypatch.setattr('sys.argv', ['validate_frameworks.py'])
    assert vf.main() == 1


def test_stale_not_mappable_entries_warn(tmp_path, monkeypatch):
    path = tmp_path / 'not_mappable.json'
    path.write_text(json.dumps({'demo.gone': 'r', 'demo.mapped': 'r'}))
    monkeypatch.setattr(vf, 'NOT_MAPPABLE_PATH', path)
    monkeypatch.setattr(vf, 'collectMappedEntries', lambda: {'demo.mapped'})
    found = vf.unmappedRuleWarnings({'demo': {'mapped'}})
    assert any("'demo.gone'" in w and 'not a check any more' in w for w in found)
    assert any("'demo.mapped' is mapped now" in w for w in found)
