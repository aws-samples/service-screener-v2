"""Redshift rules ported from Prowler (lane L5)."""
import os
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.redshift.drivers.RedshiftCluster import RedshiftCluster  # noqa: E402


@pytest.fixture(autouse=True)
def _config():
    Config.init()
    Config.set('stsInfo', {'Account': '123456789012'})
    yield
    Config.init()


@pytest.mark.parametrize('cluster, want', [
    ({'NodeType': 'ra3.xlplus', 'MultiAZ': 'Disabled'}, -1),
    ({'NodeType': 'ra3.4xlarge'}, -1),
    ({'NodeType': 'ra3.4xlarge', 'MultiAZ': 'Enabled'}, 1),
    ({'NodeType': 'dc2.large', 'MultiAZ': 'Disabled'}, None),   # Multi-AZ needs RA3
])
def test_redshift_multi_az(cluster, want):
    cluster = dict(cluster, ClusterIdentifier='rs1', ClusterParameterGroups=[])
    rs = MagicMock()
    rs.meta.region_name = 'us-east-1'
    d = RedshiftCluster(cluster, rs)
    d._checkMultiAZDisabled()
    got = d.results.get('MultiAZDisabled')
    assert (got[0] if got else None) == want
