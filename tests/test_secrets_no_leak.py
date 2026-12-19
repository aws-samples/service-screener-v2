"""Tester check for the credential rules, the Glue HidePassword fix and the
Bedrock GetAgent trim: run EVERY _check method of each driver (not just the
new one) on input that holds marker credentials, and assert no marker reaches
the results, the inventory info (both go to api-full.json via getInfo) or
anything printed or logged. Other checks may fail on the mock clients; their
error output is captured and checked too. No network calls.
"""
import base64
import json
import logging
import os
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.apigateway.drivers.ApiGatewayRest import ApiGatewayRest  # noqa: E402
from services.cloudformation.drivers.CloudformationStack import CloudformationStack  # noqa: E402
from services.stepfunctions.drivers.StepfunctionsCommon import StepfunctionsCommon  # noqa: E402
from services.glue.drivers.JobDriver import JobDriver  # noqa: E402
from services.glue.drivers.ConnectionDriver import ConnectionDriver  # noqa: E402
from services.sagemaker.drivers.NotebookDriver import NotebookDriver  # noqa: E402
from services.bedrock.drivers.BedrockAgent import BedrockAgent  # noqa: E402
from services.bedrock.Bedrock import Bedrock  # noqa: E402

AKID = 'AKIAZZLEAKTEST00ZZ99'
PW = 'LeakTestPw-5e1b'
TOKEN = 'leaktoken-ab12cd34ef56'
INSTR = 'LEAK-INSTRUCTION-91c2'
MARKERS = (AKID, PW, TOKEN, INSTR)


def _runAll(d):
    for m in sorted(x for x in dir(d) if x.startswith('_check')):
        try:
            getattr(d, m)()
        except Exception as e:   # same as Evaluator.run: one check failing is logged
            print(f'{m} failed: {e!r}')


def _assertNoLeak(d, capfd, caplog):
    out, err = capfd.readouterr()
    blob = json.dumps(d.getInfo(), default=str) + out + err + caplog.text
    for v in MARKERS:
        assert v not in blob, f'marker leaked: {v}'
    return d.results


@pytest.fixture(autouse=True)
def _fresh(caplog):
    caplog.set_level(logging.DEBUG)
    Config.set('__sharedMemo', None)
    yield
    Config.set('__sharedMemo', None)


def test_apigateway_stage_variables(capfd, caplog):
    c = MagicMock()
    c.get_stages.return_value = {'item': [{'stageName': 'prod', 'variables': {
        'dbPassword': PW, 'key': AKID, 'authToken': TOKEN}}]}
    d = ApiGatewayRest({'id': 'abc', 'name': 'api'}, c)
    _runAll(d)
    r = _assertNoLeak(d, capfd, caplog)
    assert r['apigwStageVariablesSecrets'][0] == -1


def test_cloudformation_outputs(capfd, caplog):
    d = CloudformationStack({'StackName': 's1', 'StackStatus': 'CREATE_COMPLETE', 'Outputs': [
        {'OutputKey': 'AdminPassword', 'OutputValue': PW},
        {'OutputKey': 'Key', 'OutputValue': AKID},
        {'OutputKey': 'GitToken', 'OutputValue': TOKEN}]}, MagicMock())
    _runAll(d)
    assert _assertNoLeak(d, capfd, caplog)['cfnOutputsSecrets'][0] == -1


def test_stepfunctions_definition(capfd, caplog):
    definition = {'StartAt': 'A', 'States': {'A': {
        'Type': 'Pass', 'End': True,
        'Result': {'password': PW, 'k': AKID, 'apiToken': TOKEN}}}}
    d = StepfunctionsCommon({'name': 'sm', 'stateMachineArn': 'arn:aws:states:us-east-1:1:stateMachine:sm',
                             'definition': json.dumps(definition)}, MagicMock(), MagicMock())
    _runAll(d)
    assert _assertNoLeak(d, capfd, caplog)['sfnDefinitionSecrets'][0] == -1


def test_glue_job_arguments(capfd, caplog):
    d = JobDriver({'Name': 'etl', 'Role': 'arn:aws:iam::1:role/r',
                   'DefaultArguments': {'--db_password': PW, '--k': AKID},
                   'NonOverridableArguments': {'--api_token': TOKEN}}, MagicMock())
    _runAll(d)
    assert _assertNoLeak(d, capfd, caplog)['JobArgumentsSecrets'][0] == -1


def test_glue_connection_even_if_password_returned(capfd, caplog):
    """HidePassword=True means AWS leaves PASSWORD out; if a backend returned
    it anyway, no check may echo it."""
    d = ConnectionDriver({'Name': 'c1', 'ConnectionType': 'JDBC', 'ConnectionProperties': {
        'JDBC_CONNECTION_URL': 'jdbc:mysql://db:3306/x', 'USERNAME': 'admin', 'PASSWORD': PW}}, MagicMock())
    _runAll(d)
    assert _assertNoLeak(d, capfd, caplog)['ConnectionPasswordInline'][0] == -1


def test_sagemaker_lifecycle_scripts(capfd, caplog):
    c = MagicMock()
    c.meta.region_name = 'us-east-1'
    script = f'export AWS_ACCESS_KEY_ID={AKID}\nDB_PASSWORD={PW}\nTOKEN={TOKEN}\n'
    c.describe_notebook_instance_lifecycle_config.return_value = {
        'OnStart': [{'Content': base64.b64encode(script.encode()).decode()}]}
    d = NotebookDriver({'NotebookInstanceName': 'nb', 'NotebookInstanceLifecycleConfigName': 'lcc'}, c)
    _runAll(d)
    assert _assertNoLeak(d, capfd, caplog)['NotebookLifecycleConfigSecrets'][0] == -1
    assert all(v not in repr(Config.get('__sharedMemo')) for v in MARKERS)


def test_bedrock_agent_all_checks(capfd, caplog):
    raw = {'agentId': 'A1', 'agentName': 'helper', 'agentArn': 'arn:aws:bedrock:us-east-1:1:agent/A1',
           'agentStatus': 'PREPARED', 'agentResourceRoleArn': 'arn:aws:iam::1:role/r',
           'instruction': f'You are {INSTR}', 'description': INSTR,
           'promptOverrideConfiguration': {'promptConfigurations': [{'basePromptTemplate': INSTR}]}}
    agent = Bedrock._trimAgent(raw)
    agent['_actionGroups'] = [Bedrock._trimActionGroup(
        {'actionGroupName': 'g', 'apiSchema': {'payload': INSTR}, 'description': INSTR})]
    agent['_versions'] = []
    d = BedrockAgent(agent, MagicMock(), MagicMock())
    _runAll(d)
    assert _assertNoLeak(d, capfd, caplog)['bedrockAgentNoInstruction'][0] == 1
