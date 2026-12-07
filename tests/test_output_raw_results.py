"""OutputGenerator writes api-raw.json before frameworks run, so WAFS2027 can
read every check result (PASS included) on the normal output path."""
import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from utils.OutputGenerator import OutputGenerator  # noqa: E402
from frameworks.WAFS2027.WAFS2027 import WAFS2027  # noqa: E402

_MISSING = object()
CONTEXTS = {'iam': {'results': {'GLOBAL': {'User::alice': {'hasMFA': [1, 'ok'],
                                                          'rootMFA': [-1, 'no']}}},
                    'charts': {}}}


@pytest.fixture(autouse=True)
def _restoreConfig():
    cache = Config.retrieveAllCache()
    keys = ('HTML_ACCOUNT_FOLDER_FULLPATH', 'stsInfo')
    saved = {k: cache.get(k, _MISSING) for k in keys}
    yield
    for k, v in saved.items():
        if v is _MISSING:
            cache.pop(k, None)
        else:
            cache[k] = v


def test_generate_writes_raw_results_before_frameworks(tmp_path, monkeypatch):
    out = tmp_path / 'aws' / '111122223333'
    Config.set('HTML_ACCOUNT_FOLDER_FULLPATH', str(out))
    Config.set('stsInfo', {'Account': '111122223333'})
    seen = {}

    def fakeLegacy(self):
        # Framework pages are built inside _generate_legacy.
        seen['raw'] = WAFS2027._loadRawStatus()

    monkeypatch.setattr(OutputGenerator, '_generate_legacy', fakeLegacy)
    OutputGenerator(beta_mode=False).generate(CONTEXTS, ['us-east-1'], ['WAFS2027'])

    assert json.loads((out / 'api-raw.json').read_text()) == CONTEXTS
    assert seen['raw'] == {'iam': {'hasMFA': {1}, 'rootMFA': {-1}}}


def test_write_raw_results_does_not_raise_on_bad_folder(tmp_path):
    blocker = tmp_path / 'file'
    blocker.write_text('x')
    og = OutputGenerator()
    og.html_folder = str(blocker / 'sub')
    og.contexts = CONTEXTS
    og._write_raw_results()  # warns, does not raise
    assert not (blocker / 'sub').exists()
