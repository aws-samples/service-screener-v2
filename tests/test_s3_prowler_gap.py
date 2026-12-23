"""Prowler gap (L7): s3_multi_region_access_point_public_access_block,
with a Stubber on a real s3control client (real API shapes)."""
import os
import sys
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.stub import Stubber

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.s3.drivers.S3Control import S3Control  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCT = '111122223333'
ON = {'BlockPublicAcls': True, 'IgnorePublicAcls': True, 'BlockPublicPolicy': True, 'RestrictPublicBuckets': True}


@pytest.fixture(autouse=True)
def _cfg():
    Config.init()
    Config.set('stsInfo', {'Account': ACCT, 'Arn': f'arn:aws:iam::{ACCT}:user/u'})
    yield
    Config.init()


def run(pages):
    client = boto3.client('s3control', region_name='us-west-2', aws_access_key_id='testing',
                          aws_secret_access_key='testing')  # nosec - dummy, Stubber only
    st = Stubber(client)
    for i, aps in enumerate(pages):
        resp = {'AccessPoints': aps}
        params = {'AccountId': ACCT}
        if i:
            params['NextToken'] = f't{i}'
        if i < len(pages) - 1:
            resp['NextToken'] = f't{i + 1}'
        st.add_response('list_multi_region_access_points', resp, params)
    st.activate()
    d = S3Control(MagicMock(), client)
    d._checkMultiRegionAccessPointBPA()
    st.assert_no_pending_responses()
    return d.results.get('S3MultiRegionAccessPointBPA')


def ap(name, bpa):
    return {'Name': name, 'Alias': name + '.mrap', 'Status': 'READY', 'PublicAccessBlock': bpa,
            'Regions': [{'Bucket': 'bucket-1', 'Region': 'us-east-1'}]}


def test_bpa_off_flagged_across_pages():
    r = run([[ap('good', ON)], [ap('bad', dict(ON, RestrictPublicBuckets=False))]])
    assert r[0] == -1 and 'bad' in r[1] and 'good' not in r[1]


def test_bpa_on_passes():
    assert run([[ap('good', ON)]])[0] == 1


def test_no_access_points_or_no_client_not_judged():
    assert run([[]]) is None
    d = S3Control(MagicMock(), None)
    d._checkMultiRegionAccessPointBPA()
    assert 'S3MultiRegionAccessPointBPA' not in d.results
