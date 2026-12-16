"""CloudFormation cfnCdkBootstrapOutdated (Prowler cloudformation_stack_cdktoolkit_bootstrap_version)."""
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.cloudformation.Cloudformation import Cloudformation  # noqa: E402
from services.cloudformation.drivers.CloudformationStack import CloudformationStack  # noqa: E402

KEY = 'cfnCdkBootstrapOutdated'


def _stack(name='CDKToolkit', version='14', **kw):
    s = {'StackName': name, 'StackStatus': 'UPDATE_COMPLETE',
         'Outputs': [{'OutputKey': 'BucketName', 'OutputValue': 'b'}]}
    if version is not None:
        s['Outputs'].append({'OutputKey': 'BootstrapVersion', 'OutputValue': version})
    s.update(kw)
    return s


def _run(stack):
    d = CloudformationStack(stack, MagicMock())
    d._checkCfnCdkBootstrapOutdated()
    return d.results


def test_old_bootstrap_flagged():
    assert _run(_stack(version='14'))[KEY][0] == -1


@pytest.mark.parametrize('version', ['21', '30'])
def test_current_bootstrap_clean(version):
    assert _run(_stack(version=version))[KEY][0] == 1


@pytest.mark.parametrize('stack', [
    _stack(name='MyApp', version='5'),   # not the CDKToolkit stack
    _stack(version=None),                # no BootstrapVersion output
    _stack(version='abc'),               # not a number
])
def test_not_applicable(stack):
    assert KEY not in _run(stack)


def test_reads_only_bootstrap_version_output():
    # A Parameter or a look-alike output named like the version is ignored;
    # only the exact BootstrapVersion output counts.
    s = _stack(version=None, Parameters=[{'ParameterKey': 'BootstrapVersion', 'ParameterValue': '5'}])
    s['Outputs'] += [{'OutputKey': 'BootstrapVersionOld', 'OutputValue': '3'},
                     {'OutputKey': 'ImageRepositoryName', 'OutputValue': '7'}]
    assert KEY not in _run(s)
    s['Outputs'].append({'OutputKey': 'BootstrapVersion', 'OutputValue': '25'})
    assert _run(s)[KEY] == [1, 'CDKToolkit BootstrapVersion 25']


def test_old_untouched_cdktoolkit_kept_by_age_filter():
    # _isInteresting reads only the stack; skip Service.__init__ (it opens clients).
    old = datetime.now(timezone.utc) - timedelta(days=2000)
    assert Cloudformation._isInteresting(MagicMock(), _stack(version='6', CreationTime=old))
    assert not Cloudformation._isInteresting(MagicMock(), _stack(version='25', CreationTime=old))
