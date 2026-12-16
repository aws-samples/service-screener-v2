"""Prowler-gap 'keep' checks for credentials in configuration (L0 triage):
API Gateway stage variables, CloudFormation outputs, Step Functions
definitions, Glue job arguments, Glue connections and SageMaker notebook
lifecycle scripts. One flagged and one clean case per rule, and every
flagged message is checked to hold the location and kind only, never the
value. Real boto3 clients in Stubber where an API is read; no network calls.
"""
import base64
import json
import os
import sys
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.ec2.drivers.Ec2UserDataScan import findSecretsInPairs, describeSecretPairs  # noqa: E402
from services.apigateway.drivers.ApiGatewayRest import ApiGatewayRest  # noqa: E402
from services.cloudformation.drivers.CloudformationStack import CloudformationStack  # noqa: E402
from services.stepfunctions.drivers.StepfunctionsCommon import StepfunctionsCommon  # noqa: E402
from services.glue.drivers.JobDriver import JobDriver  # noqa: E402
from services.glue.drivers.ConnectionDriver import ConnectionDriver  # noqa: E402
from services.sagemaker.drivers.NotebookDriver import NotebookDriver  # noqa: E402

REGION = 'us-east-1'
## Fake credential material (documented example key shapes).
AKID = 'AKIAIOSFODNN7EXAMPLE'
PASSWORD = 'Sup3rS3cretPw!'
TOKEN = 'ghp_0123456789abcdefABCDEF0123456789abcd'
PEM = '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----'
VALUES = (AKID, PASSWORD, TOKEN, 'MIIBOgIBAAJBAK')


def _client(name):
    return boto3.client(name, region_name=REGION, aws_access_key_id='x', aws_secret_access_key='x')


def _noValues(result):
    text = json.dumps(result, default=str)
    for v in VALUES:
        assert v not in text, f'value leaked: {v[:4]}...'


# ---------------------------------------------------------------------- #
# Shared helper
# ---------------------------------------------------------------------- #
def test_find_secrets_in_pairs_names_and_values():
    found = dict(findSecretsInPairs([
        ('DbPassword', PASSWORD),                       # name-side literal
        ('--github_token', TOKEN),                      # name-side literal
        ('Notes', f'key {AKID}'),                       # value-side pattern
        ('Cert', PEM),                                  # value-side pattern
        ('DbPasswordSecretArn', 'arn:aws:secretsmanager:us-east-1:111122223333:secret:db'),
        ('DbPassword2', '{{resolve:secretsmanager:db:SecretString:password}}'),
        ('ApiKeySource', 'HEADER'),                     # metadata about a key
        ('PasswordEnabled', 'true'),
        ('--TempDir', 's3://bucket/tmp/'),
        ('Count', 3),                                   # not a string
    ]))
    assert found == {
        'DbPassword': ['password literal'],
        '--github_token': ['token literal'],
        'Notes': ['AWS access key ID'],
        'Cert': ['private key (PEM)'],
    }
    _noValues(found)


def test_references_and_common_non_secret_values_not_flagged():
    assert findSecretsInPairs([
        ('TaskToken', '$$.Task.Token'),                 # Step Functions context object
        ('authToken', '${stageVariables.token}'),       # API Gateway reference
        ('--db_password', '$DB_PASSWORD'),              # env var
        ('RequestId', '3f2504e0-4f89-11d3-9a0c-0305e82c3301'),
        ('config', 'eyJhIjogMSwgImIiOiAyfQ=='),         # base64 JSON config
        ('RoleArn', 'arn:aws:iam::111122223333:role/x'),
        ('SecretArn', 'arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/db-AbCdEf'),
        ('--secret_name', 'prod/db/creds'),
        ('TokenEndpoint', 'https://auth.example.com/oauth2/token'),
    ]) == []


def test_password_label_not_duplicated():
    assert findSecretsInPairs([('password', f'password={PASSWORD}')]) == [('password', ['password literal'])]


def test_describe_secret_pairs_caps():
    found = [(f'k{i}', ['password literal']) for i in range(7)]
    assert describeSecretPairs(found).endswith('+2 more')


# ---------------------------------------------------------------------- #
# apigwStageVariablesSecrets
# ---------------------------------------------------------------------- #
def _apigw(stages):
    c = _client('apigateway')
    st = Stubber(c)
    st.add_response('get_stages', {'item': stages}, {'restApiId': 'abc123'})
    st.activate()
    return ApiGatewayRest({'id': 'abc123', 'name': 'api'}, c)


def test_apigw_stage_variable_with_password_flagged():
    d = _apigw([{'stageName': 'prod', 'variables': {'dbPassword': PASSWORD, 'lambdaAlias': 'live'}},
                {'stageName': 'dev', 'variables': {'region': 'us-east-1'}}])
    d._checkStageVariablesSecrets()
    r = d.results['apigwStageVariablesSecrets']
    assert r[0] == -1 and 'prod:dbPassword (password literal)' in r[1]
    _noValues(r)


def test_apigw_clean_and_no_variables():
    d = _apigw([{'stageName': 'prod', 'variables': {'lambdaAlias': 'live'}}])
    d._checkStageVariablesSecrets()
    assert d.results['apigwStageVariablesSecrets'][0] == 1
    d = _apigw([{'stageName': 'prod'}])
    d._checkStageVariablesSecrets()
    assert 'apigwStageVariablesSecrets' not in d.results


# ---------------------------------------------------------------------- #
# cfnOutputsSecrets
# ---------------------------------------------------------------------- #
def _stack(outputs):
    return CloudformationStack({'StackName': 's1', 'StackStatus': 'CREATE_COMPLETE', 'Outputs': outputs}, MagicMock())


def test_cfn_output_with_access_key_flagged():
    d = _stack([{'OutputKey': 'BucketName', 'OutputValue': 'my-bucket'},
                {'OutputKey': 'DeployUserKey', 'OutputValue': AKID},
                {'OutputKey': 'AdminPassword', 'OutputValue': PASSWORD}])
    d._checkCfnOutputsSecrets()
    r = d.results['cfnOutputsSecrets']
    assert r[0] == -1
    assert 'DeployUserKey (AWS access key ID)' in r[1] and 'AdminPassword (password literal)' in r[1]
    _noValues(r)


def test_cfn_outputs_clean_and_none():
    d = _stack([{'OutputKey': 'DbSecretArn', 'OutputValue': 'arn:aws:secretsmanager:us-east-1:111122223333:secret:db'},
                {'OutputKey': 'ApiUrl', 'OutputValue': 'https://abc.execute-api.us-east-1.amazonaws.com/prod'}])
    d._checkCfnOutputsSecrets()
    assert d.results['cfnOutputsSecrets'][0] == 1
    d = _stack([])
    d._checkCfnOutputsSecrets()
    assert 'cfnOutputsSecrets' not in d.results


# ---------------------------------------------------------------------- #
# sfnDefinitionSecrets
# ---------------------------------------------------------------------- #
def _sfn(definition):
    return StepfunctionsCommon({'name': 'sm1', 'definition': json.dumps(definition)}, None, None)


def test_sfn_literal_api_key_in_task_parameters_flagged():
    d = _sfn({'StartAt': 'Call', 'States': {
        'Call': {'Type': 'Task', 'Resource': 'arn:aws:states:::http:invoke', 'Next': 'Fan',
                 'Parameters': {'ApiEndpoint': 'https://example.com',
                                'Headers': {'x-api-key': TOKEN}}},
        'Fan': {'Type': 'Parallel', 'End': True, 'Branches': [
            {'StartAt': 'Inner', 'States': {'Inner': {'Type': 'Pass', 'End': True,
                                                      'Result': {'password': PASSWORD}}}}]}}})
    d._checkSfnDefinitionSecrets()
    r = d.results['sfnDefinitionSecrets']
    assert r[0] == -1
    assert 'Call.x-api-key (apikey literal)' in r[1]
    ## The nested state is reported once, under its own name, not again under Fan.
    assert 'Fan.branch0.Inner.password (password literal)' in r[1]
    assert r[1].count('password literal') == 1
    _noValues(r)


def test_sfn_paths_and_secrets_manager_task_clean():
    d = _sfn({'StartAt': 'Get', 'States': {
        'Get': {'Type': 'Task', 'Resource': 'arn:aws:states:::aws-sdk:secretsmanager:getSecretValue',
                'Parameters': {'SecretId': 'prod/db'}, 'ResultSelector': {'password.$': '$.SecretString'},
                'Next': 'Use'},
        'Use': {'Type': 'Pass', 'End': True, 'Parameters': {'token': '{% $states.input.token %}'}}}})
    d._checkSfnDefinitionSecrets()
    assert d.results['sfnDefinitionSecrets'][0] == 1


# ---------------------------------------------------------------------- #
# Glue: JobArgumentsSecrets, ConnectionPasswordInline
# ---------------------------------------------------------------------- #
def test_glue_job_argument_password_flagged():
    d = JobDriver({'Name': 'etl', 'DefaultArguments': {'--TempDir': 's3://b/tmp/', '--db_password': PASSWORD},
                   'NonOverridableArguments': {'--aws_key': AKID}}, None)
    d._checkJobArgumentsSecrets()
    r = d.results['JobArgumentsSecrets']
    assert r[0] == -1 and '--db_password (password literal)' in r[1] and '--aws_key (AWS access key ID)' in r[1]
    _noValues(r)


def test_glue_job_arguments_clean_and_none():
    d = JobDriver({'Name': 'etl', 'DefaultArguments': {'--job-language': 'python', '--secret_name': 'prod/db/secret'}}, None)
    d._checkJobArgumentsSecrets()
    assert d.results['JobArgumentsSecrets'][0] == 1
    d = JobDriver({'Name': 'etl'}, None)
    d._checkJobArgumentsSecrets()
    assert 'JobArgumentsSecrets' not in d.results


def _conn(props, **extra):
    c = {'Name': 'c1', 'ConnectionType': 'JDBC', 'ConnectionProperties': props}
    c.update(extra)
    return ConnectionDriver(c, None)


def test_glue_connection_username_without_secret_flagged():
    ## HidePassword=True: GetConnections leaves PASSWORD out, the check only
    ## needs USERNAME without SECRET_ID.
    d = _conn({'JDBC_CONNECTION_URL': 'jdbc:mysql://db:3306/x', 'USERNAME': 'admin'})
    d._checkConnectionPasswordInline()
    r = d.results['ConnectionPasswordInline']
    assert r[0] == -1 and 'USERNAME' in r[1] and 'admin' not in r[1]


def test_glue_connection_with_secret_clean():
    for d in (_conn({'USERNAME': 'admin', 'SECRET_ID': 'prod/db'}),
              _conn({'USERNAME': 'admin'}, AuthenticationConfiguration={'SecretArn': 'arn:aws:secretsmanager:us-east-1:111122223333:secret:db'}),
              _conn({'KAFKA_SASL_SCRAM_USERNAME': 'u', 'KAFKA_SASL_SCRAM_SECRETS_ARN': 'arn:aws:secretsmanager:us-east-1:111122223333:secret:k'})):
        d._checkConnectionPasswordInline()
        assert d.results['ConnectionPasswordInline'][0] == 1
    d = _conn({'JDBC_CONNECTION_URL': 'jdbc:mysql://db:3306/x'})
    d._checkConnectionPasswordInline()
    assert 'ConnectionPasswordInline' not in d.results


# ---------------------------------------------------------------------- #
# NotebookLifecycleConfigSecrets
# ---------------------------------------------------------------------- #
@pytest.fixture
def fresh():
    Config.set('__sharedMemo', None)
    yield
    Config.set('__sharedMemo', None)


def _b64(text):
    return base64.b64encode(text.encode()).decode()


def _notebook(client, name='nb1', lcc='lcc1'):
    nb = {'NotebookInstanceName': name}
    if lcc:
        nb['NotebookInstanceLifecycleConfigName'] = lcc
    return NotebookDriver(nb, client)


def test_lifecycle_script_with_access_key_flagged_and_read_once(fresh):
    c = _client('sagemaker')
    st = Stubber(c)
    st.add_response('describe_notebook_instance_lifecycle_config', {
        'NotebookInstanceLifecycleConfigName': 'lcc1',
        'OnStart': [{'Content': _b64(f'#!/bin/bash\nexport AWS_ACCESS_KEY_ID={AKID}\nexport DB_PASSWORD={PASSWORD}\n')}],
        'OnCreate': [{'Content': _b64('#!/bin/bash\npip install pandas\n')}]},
        {'NotebookInstanceLifecycleConfigName': 'lcc1'})
    with st:
        d1, d2 = _notebook(c, 'nb1'), _notebook(c, 'nb2')
        d1._checkNotebookLifecycleConfigSecrets()
        d2._checkNotebookLifecycleConfigSecrets()   # same config: no second call
    st.assert_no_pending_responses()
    r = d1.results['NotebookLifecycleConfigSecrets']
    assert r[0] == -1 and 'OnStart (AWS access key ID, password literal)' in r[1] and 'OnCreate' not in r[1]
    assert d2.results['NotebookLifecycleConfigSecrets'] == r
    _noValues(r)
    ## Only labels are cached, never script text.
    cached = repr(Config.get('__sharedMemo')['values'])
    for v in VALUES + ('pip install', '#!/bin/bash'):
        assert v not in cached


def test_lifecycle_clean_none_and_error(fresh):
    c = _client('sagemaker')
    st = Stubber(c)
    st.add_response('describe_notebook_instance_lifecycle_config', {
        'NotebookInstanceLifecycleConfigName': 'lcc1',
        'OnStart': [{'Content': _b64('#!/bin/bash\naws secretsmanager get-secret-value --secret-id x\n')}]},
        {'NotebookInstanceLifecycleConfigName': 'lcc1'})
    st.add_client_error('describe_notebook_instance_lifecycle_config', 'AccessDeniedException', 'no',
                        expected_params={'NotebookInstanceLifecycleConfigName': 'lcc2'})
    with st:
        d = _notebook(c)
        d._checkNotebookLifecycleConfigSecrets()
        assert d.results['NotebookLifecycleConfigSecrets'][0] == 1
        d = _notebook(c, lcc='lcc2')
        d._checkNotebookLifecycleConfigSecrets()
        assert d.results['NotebookLifecycleConfigSecrets'][0] == 0
    d = _notebook(c, lcc=None)
    d._checkNotebookLifecycleConfigSecrets()
    assert 'NotebookLifecycleConfigSecrets' not in d.results
