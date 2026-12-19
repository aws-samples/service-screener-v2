"""Prowler gap (L7): acmpca_certificate_authority_pqc_key_algorithm."""
import os
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from services.acm.drivers.AcmPcaCa import AcmPcaCa  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


def result(algorithm, status='ACTIVE'):
    ca = {'Arn': 'arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/1', 'Status': status,
          'Type': 'ROOT', 'CertificateAuthorityConfiguration': {'KeyAlgorithm': algorithm}}
    d = AcmPcaCa(ca, MagicMock())
    d._checkPcaCaNotPqcKeyAlgorithm()
    return d.results.get('pcaCaNotPqcKeyAlgorithm')


def test_rsa_flagged():
    assert result('RSA_2048')[0] == -1


def test_ml_dsa_passes():
    assert result('ML_DSA_65')[0] == 1


def test_inactive_ca_not_judged():
    assert result('RSA_2048', status='DELETED') is None
    assert result('RSA_2048', status='DISABLED')[0] == -1  # still able to be re-enabled
