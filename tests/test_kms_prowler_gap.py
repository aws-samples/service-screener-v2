"""Prowler gap (L7): kms_cmk_not_multi_region."""
import os
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from services.kms.drivers.KmsCommon import KmsCommon  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


def result(**meta):
    key = {'KeyId': 'k1', 'Arn': 'arn:aws:kms:us-east-1:111122223333:key/k1',
           'KeyManager': 'CUSTOMER', 'KeyState': 'Enabled'}
    key.update(meta)
    d = KmsCommon(key, MagicMock())
    d._checkMultiRegionKey()
    return d.results.get('kmsCmkMultiRegion')


def test_multi_region_flagged():
    r = result(MultiRegion=True, MultiRegionConfiguration={'MultiRegionKeyType': 'PRIMARY'})
    assert r[0] == -1 and 'PRIMARY' in r[1]


def test_single_region_passes():
    assert result(MultiRegion=False)[0] == 1


def test_disabled_or_checkpoint_placeholder_not_judged():
    assert result(MultiRegion=True, KeyState='Disabled') is None
    d = KmsCommon({'KeyId': 'k1', 'Arn': 'a'}, MagicMock())
    d._checkMultiRegionKey()
    assert 'kmsCmkMultiRegion' not in d.results
