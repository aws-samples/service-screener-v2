"""Glue scans must never pull connection passwords: every get_connections
call passes HidePassword=True. Real boto3 glue client wrapped in Stubber;
the Stubber fails the test if a call's parameters differ. No network calls.
"""
import ast
import os
import sys

import boto3
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.glue.Glue import Glue  # noqa: E402
from utils.Config import Config  # noqa: E402

REGION = 'us-east-1'


class _NoDel(Glue):
    def __del__(self):   # Service.__del__ writes scan output; not wanted here
        pass


def _svc():
    Config.set('_SS_PARAMS', {})
    s = _NoDel.__new__(_NoDel)
    s.tags = []
    s.region = REGION
    s.glueClient = boto3.client('glue', region_name=REGION,
                                aws_access_key_id='x', aws_secret_access_key='x')
    return s


def test_every_get_connections_call_in_source_passes_hide_password():
    path = os.path.join(ROOT, 'services', 'glue', 'Glue.py')
    tree = ast.parse(open(path).read())
    calls = [n for n in ast.walk(tree)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and n.func.attr == 'get_connections']
    assert len(calls) >= 2
    for c in calls:
        kw = {k.arg: k.value for k in c.keywords}
        assert 'HidePassword' in kw, f'line {c.lineno}: no HidePassword'
        assert isinstance(kw['HidePassword'], ast.Constant) and kw['HidePassword'].value is True


def test_get_resources_paginates_connections_with_hide_password():
    s = _svc()
    st = Stubber(s.glueClient)
    st.add_response('get_data_catalog_encryption_settings', {'DataCatalogEncryptionSettings': {}})
    st.add_response('get_jobs', {'Jobs': []})
    st.add_response('get_dev_endpoints', {'DevEndpoints': []})
    st.add_response('get_ml_transforms', {'Transforms': []}, {'MaxResults': 100})
    st.add_response('get_connections',
                    {'ConnectionList': [{'Name': 'c1'}], 'NextToken': 't1'},
                    {'MaxResults': 100, 'HidePassword': True})
    st.add_response('get_connections',
                    {'ConnectionList': [{'Name': 'c2'}]},
                    {'MaxResults': 100, 'HidePassword': True, 'NextToken': 't1'})
    st.add_response('get_crawlers', {'Crawlers': []})
    with st:
        res = s.getResources()
    assert [c['Name'] for c in res['connections']] == ['c1', 'c2']
    st.assert_no_pending_responses()
