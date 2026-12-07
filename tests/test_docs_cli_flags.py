"""Docs only name CLI flags that utils/ArguParser.py really defines.

README.md said `--suppress-file`; the flag is `--suppress_file`, and argparse
rejects the dashed form. It also said `--filters` for what is `--tags`.
"""
import glob
import os
import re
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from utils.ArguParser import ArguParser  # noqa: E402

FLAGS = set(ArguParser.CLI_ARGUMENT_RULES)
DOCS = ['README.md'] + sorted(
    os.path.relpath(p, REPO)
    for p in glob.glob(os.path.join(REPO, 'docs', '*.md'))
    + glob.glob(os.path.join(REPO, 'usecases', '*', 'README.md')))

# A screener command line: every --flag on it is ours.
COMMAND_RE = re.compile(r'^\s*(screener|python3? main\.py)\b')
ANY_FLAG_RE = re.compile(r'(?<![\w-])--([A-Za-z][\w-]*)')
# In a user README's prose, a backticked `--flag` names our flag. Developer
# docs also name flags of other scripts, so only their command lines count.
TICKED_FLAG_RE = re.compile(r'`--([A-Za-z][\w-]*)`')


def _unknown_flags(path):
    check_prose = os.path.basename(path) == 'README.md'
    bad = []
    with open(os.path.join(REPO, path), encoding='utf-8') as f:
        for lineno, line in enumerate(f, 1):
            if COMMAND_RE.match(line):
                pattern = ANY_FLAG_RE
            elif check_prose:
                pattern = TICKED_FLAG_RE
            else:
                continue
            bad += [(lineno, '--' + t) for t in pattern.findall(line) if t not in FLAGS]
    return bad


@pytest.mark.parametrize('path', DOCS)
def test_docs_name_only_real_flags(path):
    assert _unknown_flags(path) == []


def test_suppress_file_flag_is_underscored():
    assert 'suppress_file' in FLAGS
    assert 'suppress-file' not in FLAGS
