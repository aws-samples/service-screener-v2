"""Macie and Detective are not offered in every Region (ap-southeast-5 today).
MacieToEnable and detectiveNotEnabled must not advise them there. The decision
comes from botocore's endpoint data (utils.Tools.serviceInRegion), with no AWS
call: a Stubber with no responses fails the test if any call is made."""
import os
import sys

import boto3
import pytest
from botocore.stub import Stubber

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from utils.Tools import serviceInRegion  # noqa: E402
from services.s3.drivers.S3Macie import S3Macie  # noqa: E402
from services.guardduty.drivers.GuarddutyDriver import GuarddutyDriver  # noqa: E402

# Evaluator.__del__ writes to __fork/error.txt, which only exists in a full scan run.
pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

NO_MACIE = 'ap-southeast-5'


@pytest.fixture(autouse=True)
def _config():
    Config.init()
    Config.set('stsInfo', {'Account': '123456789012'})
    yield
    Config.init()


def _client(svc, region):
    return boto3.client(svc, region_name=region, endpoint_url='https://127.0.0.1:1',
                        aws_access_key_id='testing', aws_secret_access_key='testing')


def test_botocore_still_lists_no_macie_or_detective_in_malaysia():
    # If this fails, AWS launched them there: the skip then turns off by itself.
    s = boto3.session.Session()
    assert NO_MACIE not in s.get_available_regions('macie2')
    assert NO_MACIE not in s.get_available_regions('detective')
    assert NO_MACIE in s.get_available_regions('guardduty')


@pytest.mark.parametrize('svc,region,expected', [
    ('macie2', NO_MACIE, False),
    ('detective', NO_MACIE, False),
    ('macie2', 'us-east-1', True),
    ('detective', 'ap-southeast-1', True),
    ('guardduty', NO_MACIE, True),
])
def test_service_in_region(svc, region, expected):
    assert serviceInRegion(_client(svc, region)) is expected


def test_service_in_region_unsure_keeps_the_check():
    assert serviceInRegion(object()) is True


def test_macie_not_advised_where_it_has_no_endpoint():
    c = _client('macie2', NO_MACIE)
    obj = S3Macie(c)
    with Stubber(c):  # no responses: any call raises
        obj._checkMacieEnable()
        assert 'MacieToEnable' not in obj.results
        assert obj.getMacieSessionStatus() == (None, [0, 'Macie is not offered in this Region'])


def test_macie_still_advised_where_it_exists():
    c = _client('macie2', 'us-east-1')
    obj = S3Macie(c)
    with Stubber(c) as st:
        st.add_client_error('list_findings', 'AccessDeniedException', 'Macie is not enabled.')
        obj._checkMacieEnable()
    assert obj.results['MacieToEnable'] == [-1, None]


def _gdDriver(region):
    gd, dt = _client('guardduty', region), _client('detective', region)
    return dt, GuarddutyDriver('a' * 32, gd, region, None, None, dt)


def test_detective_not_advised_where_it_has_no_endpoint():
    dt, d = _gdDriver(NO_MACIE)
    with Stubber(dt):  # no responses: any call raises
        d._checkDetectiveNotEnabled()
    assert 'detectiveNotEnabled' not in d.results


def test_detective_still_advised_where_it_exists():
    dt, d = _gdDriver('ap-southeast-1')
    with Stubber(dt) as st:
        st.add_response('list_graphs', {'GraphList': []})
        st.add_response('list_invitations', {'Invitations': []})
        d._checkDetectiveNotEnabled()
    assert d.results['detectiveNotEnabled'][0] == -1
