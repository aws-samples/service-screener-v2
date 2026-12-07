"""usecases/wa-summarizer: scripts trust only file reads and leave settings alone.

They ran `kiro-cli settings chat.defaultModel ...`, which rewrote the user's
global default model, then `kiro-cli chat --trust-all-tools`, which let the
model run any command, AWS CLI writes included, without asking.
"""
import glob
import os
import re

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = sorted(glob.glob(os.path.join(REPO, 'usecases', 'wa-summarizer', '**', '*.sh'),
                           recursive=True))
CHAT_SCRIPTS = [s for s in SCRIPTS if 'kiro-cli chat' in open(s).read()]


def _code_lines(path):
    with open(path) as f:
        return [line for line in f if not line.lstrip().startswith('#')]


def test_chat_scripts_found():
    assert len(CHAT_SCRIPTS) == 3


@pytest.mark.parametrize('path', SCRIPTS, ids=os.path.basename)
def test_no_global_settings_change_and_no_trust_all(path):
    code = ''.join(_code_lines(path))
    assert 'kiro-cli settings' not in code
    assert '--trust-all-tools' not in code
    assert not re.search(r'kiro-cli chat\b.*\s-a\b', code)


@pytest.mark.parametrize('path', CHAT_SCRIPTS, ids=os.path.basename)
def test_chat_sets_model_per_run_and_trusts_file_reads_only(path):
    # Scan data (resource names, tags) goes into the prompt, so the user
    # confirms every write and shell command; only reads are trusted.
    chats = [line for line in _code_lines(path) if 'kiro-cli chat' in line]
    assert chats
    for line in chats:
        assert '--model ' in line
        trusted = re.search(r'--trust-tools=(\S*)', line).group(1)
        assert trusted.split(',') == ['fs_read']
