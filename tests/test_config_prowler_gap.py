"""Prowler gap (L7): config_recorder_using_aws_service_role."""
import os
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.config.drivers.ConfigCommon import ConfigCommon  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCT = '111122223333'
SLR = f'arn:aws:iam::{ACCT}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig'
KEY = 'configRecorderNotServiceLinkedRole'


@pytest.fixture(autouse=True)
def _cfg():
    Config.init()
    Config.set('stsInfo', {'Account': ACCT})
    yield
    Config.init()


def result(roleArn, recording=True, **recorder):
    rec = {'name': 'default', 'roleARN': roleArn}
    rec.update(recorder)
    d = ConfigCommon({'_recorders': [rec], '_recorderStatus': [{'name': 'default', 'recording': recording}]},
                     MagicMock())
    d._checkConfigRecorderNotServiceLinkedRole()
    return d.results.get(KEY)


def test_custom_role_flagged():
    assert result(f'arn:aws:iam::{ACCT}:role/my-config-role')[0] == -1


def test_service_linked_role_passes():
    assert result(SLR)[0] == 1


def test_other_account_slr_flagged():
    assert result(SLR.replace(ACCT, '999988887777'))[0] == -1


def test_not_recording_or_service_linked_recorder_not_judged():
    assert result('arn:aws:iam::1:role/x', recording=False) is None
    assert result('arn:aws:iam::1:role/x', servicePrincipal='config-conforms.amazonaws.com') is None
