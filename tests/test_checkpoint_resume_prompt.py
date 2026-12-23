"""A repeat scan with a matching checkpoint asks whether to resume, but only
when stdin is a terminal. Without one (scheduler, MCP, CI) it starts fresh,
the same as --resume 0, instead of crashing on EOFError from input()."""
import io
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Checkpoint import Checkpoint  # noqa: E402

MANIFEST = {'services': ['s3'], 'regions': ['us-east-1'], 'accounts': ['default']}


class _Stdin(io.StringIO):
    def __init__(self, text, tty):
        super().__init__(text)
        self._tty = tty

    def isatty(self):
        return self._tty


@pytest.fixture
def ckpt(tmp_path, monkeypatch):
    d = tmp_path / 'checkpoint'
    monkeypatch.setattr(Checkpoint, 'CHECKPOINT_DIR', str(d))
    monkeypatch.setattr(Checkpoint, 'MANIFEST_PATH', str(d / 'manifest.json'))
    Checkpoint._cache.clear()
    Checkpoint.resetAll()
    Checkpoint.writeManifest(dict(MANIFEST))
    marker = d / 'done.jsonl'
    marker.write_text('{}\n')
    yield marker
    Checkpoint._cache.clear()


def test_no_tty_starts_fresh_without_prompt(ckpt, monkeypatch, capsys):
    monkeypatch.setattr(sys, 'stdin', _Stdin('', tty=False))
    monkeypatch.setattr('builtins.input', lambda *a: pytest.fail('input() called without a terminal'))
    Checkpoint.prepareForRun(None, dict(MANIFEST))
    out = capsys.readouterr().out
    assert 'no terminal to ask; starting a fresh scan' in out
    assert not ckpt.exists()
    assert Checkpoint.loadManifest() is not None


def test_closed_stdin_starts_fresh(ckpt, monkeypatch):
    monkeypatch.setattr(sys, 'stdin', None)
    Checkpoint.prepareForRun(None, dict(MANIFEST))
    assert not ckpt.exists()


@pytest.mark.parametrize('answer,kept', [('y', True), ('n', False)])
def test_tty_still_prompts(ckpt, monkeypatch, capsys, answer, kept):
    monkeypatch.setattr(sys, 'stdin', _Stdin(answer + '\n', tty=True))
    Checkpoint.prepareForRun(None, dict(MANIFEST))
    out = capsys.readouterr().out
    assert 'Resume from where it left off? [y/n]:' in out
    assert ckpt.exists() is kept
