"""OpenSearch rules ported from Prowler (lane L5)."""
import os
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.opensearch.drivers.OpensearchCommon import OpensearchCommon  # noqa: E402


@pytest.fixture(autouse=True)
def _config():
    Config.init()
    Config.set('stsInfo', {'Account': '123456789012'})
    yield
    Config.init()


def _domain(**status):
    attr = {'EngineVersion': 'OpenSearch_2.13', 'ClusterConfig': {}}
    attr.update(status)
    os_client = MagicMock()
    os_client.list_versions.return_value = {'Versions': ['OpenSearch_2.13']}
    os_client.list_instance_type_details.return_value = {'InstanceTypeDetails': []}
    return OpensearchCommon(MagicMock(), 'd1', attr, os_client, MagicMock())


def test_internal_user_database():
    d = _domain(AdvancedSecurityOptions={'Enabled': True, 'InternalUserDatabaseEnabled': True})
    d._checkInternalUserDatabaseEnabled()
    assert d.results['InternalUserDatabaseEnabled'][0] == -1
    d = _domain(AdvancedSecurityOptions={'Enabled': True, 'InternalUserDatabaseEnabled': False})
    d._checkInternalUserDatabaseEnabled()
    assert d.results['InternalUserDatabaseEnabled'][0] == 1


@pytest.mark.parametrize('status, want', [
    ({}, -1),
    ({'CognitoOptions': {'Enabled': False}, 'AdvancedSecurityOptions': {'Enabled': True}}, -1),
    ({'CognitoOptions': {'Enabled': True}}, 1),
    ({'AdvancedSecurityOptions': {'Enabled': True, 'SAMLOptions': {'Enabled': True}}}, 1),
])
def test_dashboards_auth(status, want):
    d = _domain(**status)
    d._checkDashboardsAuthNotCognitoOrSaml()
    assert d.results['DashboardsAuthNotCognitoOrSaml'][0] == want
