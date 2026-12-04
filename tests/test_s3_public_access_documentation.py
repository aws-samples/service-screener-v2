"""
S3 PublicAccessDocumentation must not depend on _checkAccess having run first.

Evaluator.run runs checks in a thread pool, so _checkPublicAccessDocumentation
used to read self.results['PublicReadAccessBlock'] before _checkAccess wrote
it and passed public buckets. It now evaluates access itself (shared, once).
"""
import json
import os
import sys
import threading
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from services.s3.drivers.S3Bucket import S3Bucket  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

PUBLIC_POLICY = {'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject',
                                'Resource': 'arn:aws:s3:::b/*'}]}


def _err(code, op):
    return botocore.exceptions.ClientError({'Error': {'Code': code, 'Message': 'x'}}, op)


def _bucket(public, tags=None):
    client = MagicMock()
    pab = {k: not public for k in ('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy',
                                    'RestrictPublicBuckets')}
    client.get_public_access_block.return_value = {'PublicAccessBlockConfiguration': pab}
    client.get_bucket_acl.return_value = {'Grants': []}
    if public:
        client.get_bucket_policy.return_value = {'Policy': json.dumps(PUBLIC_POLICY)}
    else:
        client.get_bucket_policy.side_effect = _err('NoSuchBucketPolicy', 'GetBucketPolicy')
    if tags is None:
        client.get_bucket_tagging.side_effect = _err('NoSuchTagSet', 'GetBucketTagging')
    else:
        client.get_bucket_tagging.return_value = {'TagSet': tags}
    return S3Bucket('b', client), client


def test_public_bucket_fails_without_check_access_first():
    b, _ = _bucket(public=True)
    b._checkPublicAccessDocumentation()
    assert b.results['PublicAccessDocumentation'] == [-1, 'Public without tags']


def test_public_bucket_with_approval_tag_passes():
    b, _ = _bucket(public=True, tags=[{'Key': 'PublicAccessApproved', 'Value': 'true'}])
    b._checkPublicAccessDocumentation()
    assert b.results['PublicAccessDocumentation'] == [1, 'Public with approval tag']


def test_private_bucket_passes_without_tag_call():
    # Control: a private bucket stays PASS and never reads tags.
    b, client = _bucket(public=False)
    b._checkPublicAccessDocumentation()
    assert b.results['PublicAccessDocumentation'] == [1, 'Not public or documented']
    client.get_bucket_tagging.assert_not_called()


def test_access_evaluated_once_and_results_match():
    b, client = _bucket(public=True)
    b._checkPublicAccessDocumentation()
    b._checkAccess()
    assert b.results['PublicReadAccessBlock'] == [-1, 'NotProhibited']
    assert b.results['PublicAccessBlock'] == [-1, 'Off']
    assert client.get_public_access_block.call_count == 1
    assert client.get_bucket_acl.call_count == 1
    assert client.get_bucket_policy.call_count == 1


def test_concurrent_checks_documentation_first():
    # Documentation check runs while _checkAccess is still waiting on the API.
    b, client = _bucket(public=True)
    release = threading.Event()
    real = client.get_public_access_block.return_value

    def slowPab(**kwargs):
        release.wait(2)
        return real
    client.get_public_access_block.side_effect = slowPab
    client.get_public_access_block.return_value = None

    t1 = threading.Thread(target=b._checkAccess)
    t2 = threading.Thread(target=b._checkPublicAccessDocumentation)
    t1.start()
    t2.start()
    release.set()
    t1.join(5)
    t2.join(5)
    assert b.results['PublicAccessDocumentation'] == [-1, 'Public without tags']
    assert b.results['PublicReadAccessBlock'] == [-1, 'NotProhibited']
    assert client.get_public_access_block.call_count == 1
