"""Prowler-gap rules for Bedrock / AgentCore (lane L4): one flagged and one
clean case per rule, plus the collectors that feed them.

Why Stubber: Bedrock models, prompts, flows and agents are not served by the
local AWS Emulator. Real boto3 clients wrapped in botocore Stubber (real API
shapes); no network calls.
"""
import os
import sys
from datetime import datetime, timezone

import boto3
import pytest
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.bedrock.Bedrock import Bedrock  # noqa: E402
from services.bedrock.drivers.BedrockAccount import BedrockAccount  # noqa: E402
from services.bedrock.drivers.BedrockAgent import BedrockAgent  # noqa: E402
from services.bedrock.drivers.BedrockAgentCore import BedrockAgentCore  # noqa: E402
from services.bedrock.drivers.BedrockCustomModel import BedrockCustomModel  # noqa: E402
from services.bedrock.drivers.BedrockImportedModel import BedrockImportedModel  # noqa: E402
from services.bedrock.drivers.BedrockInvocationJob import BedrockInvocationJob  # noqa: E402

ACCT = '111122223333'
REGION = 'us-east-1'
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
CM1 = f'arn:aws:bedrock:{REGION}:{ACCT}:custom-model/amazon.titan-text-express-v1:0:8k/cm1abc123def'
CM2 = f'arn:aws:bedrock:{REGION}:{ACCT}:custom-model/amazon.titan-text-express-v1:0:8k/cm2abc123def'
BASE = f'arn:aws:bedrock:{REGION}::foundation-model/amazon.titan-text-express-v1:0:8k'
CJOB = f'arn:aws:bedrock:{REGION}:{ACCT}:model-customization-job/amazon.titan-text-express-v1:0:8k/abc123def456'
IM1 = f'arn:aws:bedrock:{REGION}:{ACCT}:imported-model/abc123def456'
JOB1 = f'arn:aws:bedrock:{REGION}:{ACCT}:model-invocation-job/abc123def451'
P1ARN = f'arn:aws:bedrock:{REGION}:{ACCT}:prompt/PROMPT0001'
KEY = f'arn:aws:kms:{REGION}:{ACCT}:key/1234abcd-12ab-34cd-56ef-1234567890ab'


def _client(name):
    return boto3.client(name, region_name=REGION, aws_access_key_id='x', aws_secret_access_key='x')


def _status(driver, method):
    getattr(driver, method)()
    key = method[len('_check'):]
    key = key[0].lower() + key[1:]
    return driver.results.get(key)


def _svc():
    s = _NoDel.__new__(_NoDel)
    s.region = REGION
    s.bedrockClient = _client('bedrock')
    s.agentClient = _client('bedrock-agent')
    return s


class _NoDel(Bedrock):
    def __del__(self):   # Service.__del__ writes scan output; not wanted in unit tests
        pass


# ---------------------------------------------------------------------- #
# bedrockAgentRoleShared
# ---------------------------------------------------------------------- #
def _agent(name, role):
    return {'agentId': name.upper(), 'agentName': name,
            'agentArn': f'arn:aws:bedrock:{REGION}:{ACCT}:agent/{name.upper()}',
            'agentResourceRoleArn': role}


def _roleShared(agents, target, unreadable=()):
    index, gaps = Bedrock._agentRoleIndex({'agents': agents, 'agentsUnreadable': list(unreadable)})
    d = BedrockAgent(target, None, None, roleIndex=index, roleIndexGaps=gaps)
    return _status(d, '_checkBedrockAgentRoleShared')


ROLE_A = f'arn:aws:iam::{ACCT}:role/agent-a'
ROLE_B = f'arn:aws:iam::{ACCT}:role/agent-b'


def test_agent_role_shared_flagged():
    a, b = _agent('a', ROLE_A), _agent('b', ROLE_A)
    status, msg = _roleShared([a, b], a)
    assert status == -1 and 'b' in msg


def test_agent_role_dedicated_clean():
    a, b = _agent('a', ROLE_A), _agent('b', ROLE_B)
    assert _roleShared([a, b], a)[0] == 1


def test_agent_role_not_shared_but_inventory_incomplete_is_unknown():
    a, b = _agent('a', ROLE_A), _agent('b', None)
    status, msg = _roleShared([a, b], a, unreadable=['c'])
    assert status == 0 and 'execution role of b' in msg and 'c' in msg


# ---------------------------------------------------------------------- #
# Per-resource CMK rules
# ---------------------------------------------------------------------- #
def test_custom_model_no_cmk_flagged():
    d = BedrockCustomModel({'modelName': 'ft', 'modelArn': 'arn:m'})
    assert _status(d, '_checkBedrockCustomModelNoCMK')[0] == -1


def test_custom_model_cmk_clean():
    d = BedrockCustomModel({'modelName': 'ft', 'modelArn': 'arn:m', 'modelKmsKeyArn': KEY})
    assert _status(d, '_checkBedrockCustomModelNoCMK')[0] == 1


def test_custom_model_unreadable_is_unknown():
    d = BedrockCustomModel({'modelName': 'ft', 'modelArn': 'arn:m', '_detailMissing': True})
    assert _status(d, '_checkBedrockCustomModelNoCMK')[0] == 0


def test_imported_model_no_cmk_flagged():
    assert _status(BedrockImportedModel({'modelName': 'im'}), '_checkBedrockImportedModelNoCMK')[0] == -1


def test_imported_model_cmk_clean():
    d = BedrockImportedModel({'modelName': 'im', 'modelKmsKeyArn': KEY})
    assert _status(d, '_checkBedrockImportedModelNoCMK')[0] == 1


def test_invocation_job_output_no_cmk_flagged():
    d = BedrockInvocationJob({'jobName': 'j', 'outputDataConfig': {'s3OutputDataConfig': {'s3Uri': 's3://b/o/'}}})
    status, msg = _status(d, '_checkBedrockInvocationJobOutputNoCMK')
    assert status == -1 and 's3://b/o/' in msg


def test_invocation_job_output_cmk_clean():
    d = BedrockInvocationJob({'jobName': 'j', 'outputDataConfig': {
        's3OutputDataConfig': {'s3Uri': 's3://b/o/', 's3EncryptionKeyId': KEY}}})
    assert _status(d, '_checkBedrockInvocationJobOutputNoCMK')[0] == 1


# ---------------------------------------------------------------------- #
# Account-level: logging text, log encryption, VPC endpoints, prompt mgmt
# ---------------------------------------------------------------------- #
LOGGING = {'cloudWatchConfig': {'logGroupName': 'br-logs', 'roleArn': f'arn:aws:iam::{ACCT}:role/l'},
           's3Config': {'bucketName': 'br-bucket'}}


def _account(logging=None, guardrails=None, prompts=None, **kw):
    return BedrockAccount([], guardrails or [], logging, None, prompts=prompts, region=REGION, **kw)


def test_logging_without_text_flagged():
    d = _account(dict(LOGGING, textDataDeliveryEnabled=False))
    assert _status(d, '_checkBedrockModelInvocationLoggingNoText')[0] == -1


def test_logging_with_text_clean():
    d = _account(dict(LOGGING, textDataDeliveryEnabled=True))
    assert _status(d, '_checkBedrockModelInvocationLoggingNoText')[0] == 1


def test_logging_text_flag_absent_is_unknown_and_off_is_skipped():
    assert _status(_account(dict(LOGGING)), '_checkBedrockModelInvocationLoggingNoText')[0] == 0
    assert _status(_account(None), '_checkBedrockModelInvocationLoggingNoText') is None


def _logsEnc(s3Encrypted, kms):
    s3, logs = _client('s3'), _client('logs')
    s3s, ls = Stubber(s3), Stubber(logs)
    if s3Encrypted:
        s3s.add_response('get_bucket_encryption', {'ServerSideEncryptionConfiguration': {'Rules': [
            {'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'aws:kms'}}]}}, {'Bucket': 'br-bucket'})
    else:
        s3s.add_client_error('get_bucket_encryption',
                             service_error_code='ServerSideEncryptionConfigurationNotFoundError',
                             expected_params={'Bucket': 'br-bucket'})
    lg = {'logGroupName': 'br-logs'}
    if kms:
        lg['kmsKeyId'] = KEY
    ls.add_response('describe_log_groups', {'logGroups': [{'logGroupName': 'br-logs-other'}, lg]},
                    {'logGroupNamePrefix': 'br-logs', 'limit': 50})
    d = _account(dict(LOGGING), s3Client=s3, logsClient=logs)
    with s3s, ls:
        out = _status(d, '_checkBedrockModelInvocationLogsNotEncrypted')
        s3s.assert_no_pending_responses()
        ls.assert_no_pending_responses()
    return out


def test_logs_not_encrypted_flagged():
    status, msg = _logsEnc(False, False)
    assert status == -1 and 'br-bucket' in msg and 'br-logs' in msg


def test_logs_log_group_without_kms_flagged():
    status, msg = _logsEnc(True, False)
    assert status == -1 and 'br-bucket' not in msg


def test_logs_encrypted_clean():
    assert _logsEnc(True, True)[0] == 1


def test_logs_encryption_access_denied_is_unknown():
    s3, logs = _client('s3'), _client('logs')
    s3s, ls = Stubber(s3), Stubber(logs)
    s3s.add_client_error('get_bucket_encryption', service_error_code='AccessDenied')
    ls.add_client_error('describe_log_groups', service_error_code='AccessDeniedException')
    d = _account(dict(LOGGING), s3Client=s3, logsClient=logs)
    with s3s, ls:
        assert _status(d, '_checkBedrockModelInvocationLogsNotEncrypted')[0] == 0


ALL_SUFFIXES = list(BedrockAccount.BEDROCK_ENDPOINT_SERVICES)


def _vpcCheck(endpointsByVpc, enisByVpc, inUse=True):
    ec2 = _client('ec2')
    st = Stubber(ec2)
    vpcs = sorted(set(endpointsByVpc) | set(enisByVpc))
    st.add_response('describe_vpcs', {'Vpcs': [{'VpcId': v} for v in vpcs]}, {})
    eps = [{'VpcEndpointId': f'vpce-{v}-{i}', 'VpcId': v, 'State': 'available',
            'ServiceName': f'com.amazonaws.{REGION}.{svc}'}
           for v, svcs in endpointsByVpc.items() for i, svc in enumerate(svcs)]
    st.add_response('describe_vpc_endpoints', {'VpcEndpoints': eps}, {})
    for v in vpcs:
        if set(ALL_SUFFIXES) - set(endpointsByVpc.get(v, [])):
            st.add_response('describe_network_interfaces',
                            {'NetworkInterfaces': [{'NetworkInterfaceId': f'eni-{v}'}] if enisByVpc.get(v) else []},
                            {'Filters': [{'Name': 'vpc-id', 'Values': [v]}], 'MaxResults': 5})
    d = _account(dict(LOGGING) if inUse else None, ec2Client=ec2)
    with st:
        out = _status(d, '_checkBedrockVpcEndpointsMissing')
        if inUse:
            st.assert_no_pending_responses()
    return out


def test_vpc_endpoints_missing_flagged():
    status, msg = _vpcCheck({'vpc-1': ['bedrock-runtime']}, {'vpc-1': True})
    assert status == -1 and 'vpc-1' in msg and 'bedrock-agent' in msg and 'bedrock-runtime' not in msg


def test_vpc_endpoints_all_present_clean_and_unused_vpc_ignored():
    status, _ = _vpcCheck({'vpc-1': ALL_SUFFIXES, 'vpc-2': []}, {'vpc-1': True, 'vpc-2': False})
    assert status == 1


def test_vpc_endpoints_skipped_when_bedrock_not_in_use():
    assert _vpcCheck({'vpc-1': []}, {'vpc-1': True}, inUse=False) is None


def test_no_prompt_management_flagged_when_bedrock_in_use():
    assert _status(_account(dict(LOGGING), prompts=[]), '_checkBedrockNoPromptManagement')[0] == -1


def test_prompt_management_clean():
    assert _status(_account(dict(LOGGING), prompts=[{'name': 'p'}]), '_checkBedrockNoPromptManagement')[0] == 1


def test_prompt_management_skipped_when_unused_or_unlisted():
    assert _status(_account(None, prompts=[]), '_checkBedrockNoPromptManagement') is None
    assert _status(_account(dict(LOGGING), prompts=None), '_checkBedrockNoPromptManagement') is None


# ---------------------------------------------------------------------- #
# bedrockACRuntimeJwtNoAuthHeader
# ---------------------------------------------------------------------- #
def _rt(name, jwt=True, headers=None):
    rt = {'agentRuntimeName': name, 'agentRuntimeId': name}
    if jwt:
        rt['authorizerConfiguration'] = {'customJWTAuthorizer': {'discoveryUrl': 'https://idp/.well-known'}}
    if headers is not None:
        rt['requestHeaderConfiguration'] = {'requestHeaderAllowlist': headers}
    return rt


def _jwt(*runtimes):
    return _status(BedrockAgentCore({'runtimes': list(runtimes)}, None, None), '_checkBedrockACRuntimeJwtNoAuthHeader')


def test_agentcore_jwt_runtime_without_auth_header_flagged():
    status, msg = _jwt(_rt('r1', headers=['X-Tenant']), _rt('iam', jwt=False))
    assert status == -1 and 'r1' in msg and 'iam' not in msg


def test_agentcore_jwt_runtime_forwarding_auth_header_clean():
    assert _jwt(_rt('r1', headers=['authorization']))[0] == 1


def test_agentcore_iam_only_runtimes_not_in_scope():
    assert _jwt(_rt('iam', jwt=False)) is None


# ---------------------------------------------------------------------- #
# Collectors
# ---------------------------------------------------------------------- #
NEWEST = {'sortBy': 'CreationTime', 'sortOrder': 'Descending'}


def test_collect_models_and_jobs():
    s = _svc()
    st = Stubber(s.bedrockClient)
    st.add_response('list_custom_models', {'modelSummaries': [
        {'modelArn': CM1, 'modelName': 'cm1', 'creationTime': NOW, 'baseModelArn': BASE,
         'baseModelName': 'b'},
        {'modelArn': CM2, 'modelName': 'cm2', 'creationTime': NOW, 'baseModelArn': BASE,
         'baseModelName': 'b'}]}, dict(NEWEST, isOwned=True))
    st.add_response('get_custom_model', {'modelArn': CM1, 'modelName': 'cm1', 'jobArn': CJOB,
                                         'baseModelArn': BASE, 'creationTime': NOW, 'modelKmsKeyArn': KEY},
                    {'modelIdentifier': CM1})
    st.add_client_error('get_custom_model', service_error_code='ThrottlingException',
                        expected_params={'modelIdentifier': CM2})
    st.add_response('list_imported_models', {'modelSummaries': [
        {'modelArn': IM1, 'modelName': 'im1', 'creationTime': NOW}]}, NEWEST)
    st.add_response('get_imported_model', {'modelArn': IM1, 'modelName': 'im1'},
                    {'modelIdentifier': IM1})
    st.add_response('list_model_invocation_jobs', {'invocationJobSummaries': [
        {'jobArn': JOB1, 'jobName': 'job1', 'modelId': 'm', 'roleArn': ROLE_A, 'submitTime': NOW,
         'inputDataConfig': {'s3InputDataConfig': {'s3Uri': 's3://b/in/'}},
         'outputDataConfig': {'s3OutputDataConfig': {'s3Uri': 's3://b/out/'}}}]}, NEWEST)
    res = {'customModels': [], 'importedModels': [], 'invocationJobs': []}
    with st:
        s._collectModelsAndJobs(res)
        st.assert_no_pending_responses()
    assert [m.get('modelKmsKeyArn') for m in res['customModels']] == [KEY, None]
    assert res['customModels'][1]['_detailMissing'] is True
    assert [m['modelName'] for m in res['importedModels']] == ['im1']
    assert res['invocationJobs'][0]['jobName'] == 'job1'


def test_collect_list_is_capped(monkeypatch):
    s = _svc()
    monkeypatch.setattr(Bedrock, 'RESOURCE_LIST_LIMIT', 2)
    st = Stubber(s.bedrockClient)
    jobs = [{'jobArn': f'{JOB1[:-1]}{i}', 'jobName': f'j{i}', 'modelId': 'm', 'roleArn': ROLE_A, 'submitTime': NOW,
             'inputDataConfig': {'s3InputDataConfig': {'s3Uri': 's3://b/in/'}},
             'outputDataConfig': {'s3OutputDataConfig': {'s3Uri': 's3://b/out/'}}} for i in range(3)]
    st.add_response('list_model_invocation_jobs', {'invocationJobSummaries': jobs, 'nextToken': 't'}, NEWEST)
    with st:
        out = s._listCapped(s.bedrockClient, 'list_model_invocation_jobs', 'invocationJobSummaries', 'jobs',
                            **NEWEST)
    assert [j['jobName'] for j in out] == ['j0', 'j1']


def test_collect_prompts_list_only():
    s = _svc()
    st = Stubber(s.agentClient)
    st.add_response('list_prompts', {'promptSummaries': [
        {'name': 'p1', 'id': 'PROMPT0001', 'arn': P1ARN, 'version': 'DRAFT', 'createdAt': NOW, 'updatedAt': NOW}]}, {})
    res = {'prompts': None}
    with st:
        s._collectPrompts(res)
        st.assert_no_pending_responses()   # no get_prompt / list_flows / get_flow
    assert [p['name'] for p in res['prompts']] == ['p1']


def test_collect_prompts_list_failure_leaves_none():
    s = _svc()
    st = Stubber(s.agentClient)
    st.add_client_error('list_prompts', service_error_code='AccessDeniedException')
    res = {'prompts': None}
    with st:
        s._collectPrompts(res)
    assert res['prompts'] is None


@pytest.mark.parametrize('key', [
    'bedrockAgentRoleShared', 'bedrockCustomModelNoCMK', 'bedrockImportedModelNoCMK',
    'bedrockInvocationJobOutputNoCMK',
    'bedrockModelInvocationLoggingNoText', 'bedrockModelInvocationLogsNotEncrypted',
    'bedrockVpcEndpointsMissing', 'bedrockNoPromptManagement', 'bedrockACRuntimeJwtNoAuthHeader',
])
def test_reporter_has_rule(key):
    import json
    with open(os.path.join(ROOT, 'services', 'bedrock', 'bedrock.reporter.json')) as f:
        rules = json.load(f)
    assert rules[key]['criticality'] in ('H', 'M', 'L') and rules[key]['ref']


@pytest.mark.parametrize('key', ['bedrockPromptNoCMK', 'bedrockFlowNodeNoGuardrail'])
def test_content_reading_rules_excluded(key):
    import json
    with open(os.path.join(ROOT, 'services', 'bedrock', 'bedrock.reporter.json')) as f:
        assert key not in json.load(f)
