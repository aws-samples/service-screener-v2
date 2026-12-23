"""Tester additions for lane L4 (Bedrock / SageMaker Prowler gaps):
- list calls in regions where the API is missing are skipped quietly;
- metadata-only rule: no lane code calls an API that returns object, log,
  prompt or model content (GetPrompt, GetFlow and GetAgentVersion included).
Stubber / fakes only; no network calls.
"""
import os
import re
import sys

import boto3
import botocore.exceptions
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.bedrock.Bedrock import Bedrock  # noqa: E402

REGION = 'us-east-1'


class _NoDel(Bedrock):
    def __del__(self):   # Service.__del__ writes scan output; not wanted in unit tests
        pass


def _svc():
    s = _NoDel.__new__(_NoDel)
    s.region = REGION
    kw = dict(region_name=REGION, aws_access_key_id='x', aws_secret_access_key='x')
    s.bedrockClient = boto3.client('bedrock', **kw)
    s.agentClient = boto3.client('bedrock-agent', **kw)
    return s


# ---------------------------------------------------------------------- #
# Region / API not available: skipped quietly
# ---------------------------------------------------------------------- #
class _Paginator:
    def __init__(self, exc):
        self.exc = exc

    def paginate(self, **_):
        raise self.exc


class _FailingClient:
    def __init__(self, exc):
        self.exc = exc

    def get_paginator(self, _op):
        return _Paginator(self.exc)


@pytest.mark.parametrize('exc', [
    botocore.exceptions.EndpointConnectionError(endpoint_url='https://bedrock-agent.ap-east-2.amazonaws.com'),
    botocore.exceptions.ClientError({'Error': {'Code': 'ValidationException', 'Message': 'x'}}, 'ListPrompts'),
    botocore.exceptions.ClientError({'Error': {'Code': 'UnknownOperationException', 'Message': 'x'}}, 'ListPrompts'),
    botocore.exceptions.ClientError({'Error': {'Code': 'AccessDeniedException', 'Message': 'x'}}, 'ListPrompts'),
])
def test_list_unavailable_is_quiet(exc, capsys):
    s = _svc()
    s.agentClient = s.bedrockClient = _FailingClient(exc)
    res = {'prompts': None, 'customModels': [], 'importedModels': [], 'invocationJobs': []}
    s._collectPrompts(res)
    s._collectModelsAndJobs(res)
    assert res['prompts'] is None and res['customModels'] == [] and res['invocationJobs'] == []
    assert capsys.readouterr().out == ''


# ---------------------------------------------------------------------- #
# Static guard: lane code never calls content-reading APIs
# ---------------------------------------------------------------------- #
CONTENT_OPS = {
    # S3 objects, CloudWatch log events / queries
    'get_object', 'select_object_content', 'get_log_events', 'filter_log_events', 'start_query',
    'get_query_results', 'start_live_tail',
    # model / agent / flow invocation and output
    'invoke_model', 'invoke_model_with_response_stream', 'converse', 'converse_stream',
    'invoke_agent', 'invoke_flow', 'retrieve', 'retrieve_and_generate',
    # Bedrock APIs whose response carries prompt templates or agent instructions
    'get_prompt', 'get_flow', 'get_flow_version', 'get_agent_version',
    # secrets
    'get_secret_value', 'get_parameter', 'get_parameters',
}


def _laneSources():
    for svc in ('bedrock', 'sagemaker'):
        base = os.path.join(ROOT, 'services', svc)
        for dirpath, _, files in os.walk(base):
            for f in files:
                if f.endswith('.py'):
                    yield os.path.join(dirpath, f)


def test_no_content_reading_api_calls():
    hits = []
    for path in _laneSources():
        with open(path) as fh:
            src = fh.read()
        calls = set(re.findall(r"\.([a-z_]+)\(", src)) | set(re.findall(r"get_paginator\('([a-z_]+)'\)", src))
        bad = calls & CONTENT_OPS
        if bad:
            hits.append((os.path.relpath(path, ROOT), sorted(bad)))
    assert hits == []
