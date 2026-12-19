"""Cognito cognitoRecoverySmsPreferred (Prowler cognito_user_pool_account_recovery_sms_not_preferred)."""
import os
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.cognito.drivers.CognitoCommon import CognitoCommon  # noqa: E402

KEY = 'cognitoRecoverySmsPreferred'


def _run(recovery):
    pool = {'Id': 'us-east-1_x', 'Name': 'p'}
    if recovery is not None:
        pool['AccountRecoverySetting'] = {'RecoveryMechanisms': recovery}
    d = CognitoCommon(pool, MagicMock())
    d._checkCognitoRecoverySmsPreferred()
    return d.results


@pytest.mark.parametrize('recovery', [
    [{'Priority': 1, 'Name': 'verified_phone_number'}, {'Priority': 2, 'Name': 'verified_email'}],
    [{'Priority': 2, 'Name': 'verified_email'}, {'Priority': 1, 'Name': 'verified_phone_number'}],
    None,
    [],
])
def test_sms_preferred_or_unset_flagged(recovery):
    assert _run(recovery)[KEY][0] == -1


@pytest.mark.parametrize('recovery', [
    [{'Priority': 1, 'Name': 'verified_email'}, {'Priority': 2, 'Name': 'verified_phone_number'}],
    [{'Priority': 1, 'Name': 'admin_only'}],
])
def test_email_or_admin_preferred_clean(recovery):
    assert _run(recovery)[KEY][0] == 1
