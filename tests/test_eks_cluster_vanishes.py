"""A cluster deleted between list_clusters and describe_cluster is skipped;
the rest of the EKS scan goes on. Before, one not-found failed the whole service."""
import os
import sys

import boto3
import botocore
import pytest
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import services.eks.Eks as EksMod  # noqa: E402

ARN = 'arn:aws:eks:us-east-1:123456789012:cluster/'


class _NoDel(EksMod.Eks):
    def __del__(self):   # Service.__del__ writes scan output; not wanted in unit tests
        pass


class _FakeCommon:
    ran = []

    def __init__(self, name, info, *clients):
        self.name, self.info = name, info

    def run(self, cls):
        _FakeCommon.ran.append((self.name, self.info['name']))

    def getInfo(self):
        return {'name': self.name}


def _eks(monkeypatch, tags=None):
    monkeypatch.setattr(EksMod, 'EksCommon', _FakeCommon)
    _FakeCommon.ran = []
    s = _NoDel.__new__(_NoDel)
    s.region = 'us-east-1'
    s.tags = tags
    s.eksClient = boto3.client('eks', region_name='us-east-1',
                               aws_access_key_id='x', aws_secret_access_key='x')
    s.ec2Client = s.iamClient = s.ssmClient = None
    monkeypatch.setattr(s, 'registerItems', lambda objType, items: list(items), raising=False)
    return s


def _cluster(name):
    return {'cluster': {'name': name, 'arn': ARN + name, 'version': '1.33'}}


@pytest.mark.parametrize('code', ['ResourceNotFoundException', 'NotFoundException'])
def test_vanished_cluster_is_skipped_and_the_other_is_scanned(monkeypatch, code):
    s = _eks(monkeypatch)
    with Stubber(s.eksClient) as st:
        st.add_response('list_clusters', {'clusters': ['gone', 'alive']})
        st.add_client_error('describe_cluster', code, http_status_code=404,
                            expected_params={'name': 'gone'})
        st.add_response('describe_cluster', _cluster('alive'), {'name': 'alive'})
        objs = s.advise()
        st.assert_no_pending_responses()
    assert list(objs) == ['Cluster::alive']
    assert _FakeCommon.ran == [('alive', 'alive')]


def test_vanished_before_tag_read_is_skipped(monkeypatch):
    s = _eks(monkeypatch, tags=[{'Key': 'env', 'Values': ['prod']}])
    monkeypatch.setattr(s, 'resourceHasTags', lambda t: True, raising=False)
    with Stubber(s.eksClient) as st:
        st.add_response('list_clusters', {'clusters': ['gone', 'alive']})
        st.add_response('describe_cluster', _cluster('gone'), {'name': 'gone'})
        st.add_client_error('list_tags_for_resource', 'NotFoundException', http_status_code=404)
        st.add_response('describe_cluster', _cluster('alive'), {'name': 'alive'})
        st.add_response('list_tags_for_resource', {'tags': {'env': 'prod'}})
        objs = s.advise()
    assert list(objs) == ['Cluster::alive']


def test_other_errors_still_raise(monkeypatch):
    s = _eks(monkeypatch)
    with Stubber(s.eksClient) as st:
        st.add_response('list_clusters', {'clusters': ['a']})
        st.add_client_error('describe_cluster', 'AccessDeniedException', http_status_code=403)
        with pytest.raises(botocore.exceptions.ClientError):
            s.advise()
