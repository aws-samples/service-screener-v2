"""Transfer Family FIPS and post-quantum SSH policy rules (Prowler, lane L6)."""
import os
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.transfer.drivers.TransferServer import TransferServer  # noqa: E402


def _driver(policy, error=None):
    server = {'ServerId': 's-1', '_error': error}
    if policy is not None:
        server['SecurityPolicyName'] = policy
    return TransferServer(server, MagicMock())


@pytest.mark.parametrize('policy', ['TransferSecurityPolicy-2024-01', 'TransferSecurityPolicy-2025-03'])
def test_not_fips_flagged(policy):
    d = _driver(policy)
    d._checkTransferServerNotFips()
    assert d.results['transferServerNotFips'][0] == -1


@pytest.mark.parametrize('policy', ['TransferSecurityPolicy-FIPS-2024-01', 'TransferSecurityPolicy-FIPS-2025-03'])
def test_fips_clean(policy):
    d = _driver(policy)
    d._checkTransferServerNotFips()
    assert d.results['transferServerNotFips'][0] == 1


@pytest.mark.parametrize('policy', ['TransferSecurityPolicy-2024-01', 'TransferSecurityPolicy-FIPS-2024-01',
                                    'TransferSecurityPolicy-PQ-SSH-Experimental-2023-04'])
def test_no_pq_flagged(policy):
    d = _driver(policy)
    d._checkTransferServerNoPqSshKex()
    assert d.results['transferServerNoPqSshKex'][0] == -1


@pytest.mark.parametrize('policy', ['TransferSecurityPolicy-2025-03', 'TransferSecurityPolicy-FIPS-2025-03',
                                    'TransferSecurityPolicy-AS2Restricted-2025-07'])
def test_pq_clean(policy):
    d = _driver(policy)
    d._checkTransferServerNoPqSshKex()
    assert d.results['transferServerNoPqSshKex'][0] == 1


@pytest.mark.parametrize('policy,error', [(None, None), ('TransferSecurityPolicy-2024-01', 'AccessDenied')])
def test_unreadable_not_reported(policy, error):
    d = _driver(policy, error)
    d._checkTransferServerNotFips()
    d._checkTransferServerNoPqSshKex()
    assert d.results == {}
