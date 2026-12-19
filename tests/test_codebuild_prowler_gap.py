"""CodeBuild rules ported from Prowler (lane L6). No network."""
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.codebuild.drivers.CodebuildProject import CodebuildProject  # noqa: E402


def _project(buildspec=None):
    src = {'type': 'GITHUB', 'location': 'https://github.com/o/r'}
    if buildspec is not None:
        src['buildspec'] = buildspec
    return {'name': 'p1', 'source': src}


# ---- cbUserControlledBuildspec ----
@pytest.mark.parametrize('spec', ['buildspec.yml', 'ci/build.yaml', 'BUILD.YML'])
def test_buildspec_file_flagged(spec):
    d = CodebuildProject(_project(spec), MagicMock())
    d._checkCbUserControlledBuildspec()
    assert d.results['cbUserControlledBuildspec'][0] == -1


@pytest.mark.parametrize('spec', [None, '', 'version: 0.2\nphases:\n  build:\n    commands:\n      - make\n',
                                  '{"version": "0.2"}',
                                  'arn:aws:s3:::bucket/buildspec.json'])
def test_inline_or_default_buildspec_clean(spec):
    d = CodebuildProject(_project(spec), MagicMock())
    d._checkCbUserControlledBuildspec()
    assert 'cbUserControlledBuildspec' not in d.results


def test_inline_yaml_ending_in_yml_word_clean():
    spec = 'version: 0.2\nphases:\n  build:\n    commands:\n      - cp a.yml b.yml'
    d = CodebuildProject(_project(spec), MagicMock())
    d._checkCbUserControlledBuildspec()
    assert 'cbUserControlledBuildspec' not in d.results


# ---- cbProjectNotBuilt90Days ----
def _cb(days_ago=None, error=False):
    cb = MagicMock()
    if error:
        cb.list_builds_for_project.side_effect = botocore.exceptions.ClientError(
            {'Error': {'Code': 'AccessDeniedException'}}, 'ListBuildsForProject')
        return cb
    if days_ago is None:
        cb.list_builds_for_project.return_value = {'ids': []}
    else:
        cb.list_builds_for_project.return_value = {'ids': ['p1:b2', 'p1:b1']}
        cb.batch_get_builds.return_value = {'builds': [
            {'id': 'p1:b2', 'startTime': datetime.now(timezone.utc) - timedelta(days=days_ago)}]}
    return cb


def test_old_build_flagged():
    cb = _cb(120)
    d = CodebuildProject(_project(), cb)
    d._checkCbProjectNotBuiltRecently()
    assert d.results['cbProjectNotBuilt90Days'][0] == -1
    cb.list_builds_for_project.assert_called_once_with(projectName='p1', sortOrder='DESCENDING')
    cb.batch_get_builds.assert_called_once_with(ids=['p1:b2'])


def test_never_built_flagged():
    d = CodebuildProject(_project(), _cb(None))
    d._checkCbProjectNotBuiltRecently()
    assert d.results['cbProjectNotBuilt90Days'][0] == -1


def test_recent_build_clean():
    d = CodebuildProject(_project(), _cb(3))
    d._checkCbProjectNotBuiltRecently()
    assert d.results['cbProjectNotBuilt90Days'][0] == 1


def test_error_is_info():
    d = CodebuildProject(_project(), _cb(error=True))
    d._checkCbProjectNotBuiltRecently()
    assert d.results['cbProjectNotBuilt90Days'][0] == 0
