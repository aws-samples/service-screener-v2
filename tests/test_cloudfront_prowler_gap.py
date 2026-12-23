"""Prowler gap (L7): cloudfront_distributions_security_headers_enforced and
cloudfront_distributions_pqc_tls_enabled."""
import os
import sys
from unittest.mock import MagicMock

import botocore
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.cloudfront.drivers.cloudfrontDist import cloudfrontDist  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

FULL = {'StrictTransportSecurity': {'Override': True, 'AccessControlMaxAgeSec': 31536000},
        'ContentTypeOptions': {'Override': True},
        'FrameOptions': {'Override': True, 'FrameOption': 'DENY'}}


@pytest.fixture(autouse=True)
def _cfg():
    Config.init()
    yield
    Config.init()


def dist(viewerCert=None, default=None, behaviors=(), policies=None):
    client = MagicMock()
    client.get_distribution_config.return_value = {'DistributionConfig': {
        'ViewerCertificate': viewerCert or {'CloudFrontDefaultCertificate': True},
        'DefaultCacheBehavior': default or {},
        'CacheBehaviors': {'Quantity': len(behaviors), 'Items': list(behaviors)},
    }}

    def getPolicy(Id):
        p = (policies or {}).get(Id)
        if isinstance(p, Exception):
            raise p
        return {'ResponseHeadersPolicy': {'Id': Id, 'ResponseHeadersPolicyConfig': {
            'Name': Id, 'SecurityHeadersConfig': p}}}
    client.get_response_headers_policy.side_effect = getPolicy
    return cloudfrontDist('E123', client, MagicMock()), client


def headers(d):
    d._checkSecurityHeaders()
    return d.results['cloudfrontSecurityHeadersMissing']


def test_headers_missing_policy_flagged():
    d, _ = dist(default={'TargetOriginId': 'o'})
    r = headers(d)
    assert r[0] == -1 and 'no response headers policy' in r[1]


def test_headers_partial_policy_flagged_on_one_behavior():
    d, _ = dist(default={'ResponseHeadersPolicyId': 'full'},
                behaviors=[{'PathPattern': '/api/*', 'ResponseHeadersPolicyId': 'partial'}],
                policies={'full': FULL, 'partial': {'ContentTypeOptions': {'Override': True}}})
    r = headers(d)
    assert r[0] == -1 and '/api/*' in r[1] and 'X-Frame-Options' in r[1]


def test_headers_full_policy_passes_and_is_read_once():
    d, client = dist(default={'ResponseHeadersPolicyId': 'full'},
                     behaviors=[{'PathPattern': '/a', 'ResponseHeadersPolicyId': 'full'}],
                     policies={'full': FULL})
    assert headers(d)[0] == 1
    assert client.get_response_headers_policy.call_count == 1


def test_headers_unreadable_policy_is_info():
    err = botocore.exceptions.ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'x'}},
                                          'GetResponseHeadersPolicy')
    d, _ = dist(default={'ResponseHeadersPolicyId': 'p'}, policies={'p': err})
    assert headers(d)[0] == 0


def pqc(viewerCert):
    d, _ = dist(viewerCert=viewerCert)
    d._checkPqcTls()
    return d.results['cloudfrontNoPqcTls'][0]


def test_pqc_tls():
    assert pqc({'CloudFrontDefaultCertificate': True}) == -1
    assert pqc({'ACMCertificateArn': 'arn', 'MinimumProtocolVersion': 'TLSv1.2_2021'}) == -1
    assert pqc({'ACMCertificateArn': 'arn', 'MinimumProtocolVersion': 'TLSv1.3_2025'}) == 1
