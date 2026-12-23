"""API Gateway PostQuantumTLS (Prowler apigateway_domain_name_pqc_tls_enabled)."""
import os
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.apigateway.drivers.ApiGatewayDomainName import ApiGatewayDomainName  # noqa: E402


def _run(policy):
    dn = {'domainName': 'api.example.com'}
    if policy is not None:
        dn['securityPolicy'] = policy
    d = ApiGatewayDomainName(dn, MagicMock())
    d._checkPostQuantumTLS()
    return d.results


@pytest.mark.parametrize('policy', ['TLS_1_2', 'TLS_1_0', 'SecurityPolicy_TLS13_1_3_2025_09', None])
def test_non_pq_policy_flagged(policy):
    assert _run(policy)['PostQuantumTLS'][0] == -1


@pytest.mark.parametrize('policy', ['SecurityPolicy_TLS13_1_2_PQ_2025_09',
                                    'SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09',
                                    'SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09',
                                    'SecurityPolicy_TLS13_1_2_Ext2_FIPS_PQ_2025_09'])
def test_pq_policy_clean(policy):
    assert _run(policy)['PostQuantumTLS'][0] == 1
