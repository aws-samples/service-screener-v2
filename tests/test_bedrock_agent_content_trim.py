"""GetAgent returns the agent's instruction (system prompt) and prompt
templates; GetAgentActionGroup returns the OpenAPI payload. The collector
keeps only the fields the rules read, so that text never reaches the driver
or the results. Real boto3 bedrock-agent client in Stubber; no network.
"""
import json
import os
import sys
from datetime import datetime, timezone

import boto3
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.bedrock.Bedrock import Bedrock  # noqa: E402
from services.bedrock.drivers.BedrockAgent import BedrockAgent  # noqa: E402

ACCT = '111122223333'
REGION = 'us-east-1'
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
ROLE = f'arn:aws:iam::{ACCT}:role/agent-role'
MARK = 'TOP-SECRET-INSTRUCTION-7f3a'
SCHEMA_MARK = 'openapi-payload-9c1d'


class _NoDel(Bedrock):
    def __del__(self):   # Service.__del__ writes scan output; not wanted in unit tests
        pass


def _svc():
    s = _NoDel.__new__(_NoDel)
    s.region = REGION
    s.agentClient = boto3.client('bedrock-agent', region_name=REGION,
                                 aws_access_key_id='x', aws_secret_access_key='x')
    return s


def _getAgentResponse(instruction):
    return {'agent': {
        'agentId': 'AGENT00001', 'agentName': 'helper',
        'agentArn': f'arn:aws:bedrock:{REGION}:{ACCT}:agent/AGENT00001',
        'agentVersion': 'DRAFT', 'agentStatus': 'PREPARED',
        'agentResourceRoleArn': ROLE, 'idleSessionTTLInSeconds': 600,
        'foundationModel': 'anthropic.claude-v2', 'createdAt': NOW, 'updatedAt': NOW,
        'description': f'desc {MARK}',
        'instruction': f'  You are a helper. {MARK}  ',
        'promptOverrideConfiguration': {'promptConfigurations': [{
            'promptType': 'ORCHESTRATION', 'basePromptTemplate': f'template {MARK}'}]},
        'guardrailConfiguration': {'guardrailIdentifier': 'g1', 'guardrailVersion': '1'},
        'memoryConfiguration': {'enabledMemoryTypes': ['SESSION_SUMMARY']},
        'agentCollaboration': 'DISABLED',
    }}


def _collect(instruction=True):
    s = _svc()
    st = Stubber(s.agentClient)
    resp = _getAgentResponse(instruction)
    if not instruction:
        resp['agent'].pop('instruction')
    st.add_response('get_agent', resp, {'agentId': 'AGENT00001'})
    st.add_response('list_agent_action_groups', {'actionGroupSummaries': [
        {'actionGroupId': 'AG00000001', 'actionGroupName': 'orders',
         'actionGroupState': 'ENABLED', 'updatedAt': NOW},
        {'actionGroupId': 'AG00000002', 'actionGroupName': 'bare',
         'actionGroupState': 'ENABLED', 'updatedAt': NOW}]},
        {'agentId': 'AGENT00001', 'agentVersion': 'DRAFT'})
    for agId, name, schema in (('AG00000001', 'orders', {'payload': f'{{"x": "{SCHEMA_MARK}"}}'}),
                               ('AG00000002', 'bare', None)):
        ag = {'agentId': 'AGENT00001', 'agentVersion': 'DRAFT', 'actionGroupId': agId,
              'actionGroupName': name, 'actionGroupState': 'ENABLED',
              'createdAt': NOW, 'updatedAt': NOW, 'description': f'desc {SCHEMA_MARK}'}
        if schema:
            ag['apiSchema'] = schema
        st.add_response('get_agent_action_group', {'agentActionGroup': ag},
                        {'agentId': 'AGENT00001', 'agentVersion': 'DRAFT', 'actionGroupId': agId})
    st.add_response('list_agent_versions', {'agentVersionSummaries': []}, {'agentId': 'AGENT00001'})
    with st:
        agent = s._describeAgent('AGENT00001')
    st.assert_no_pending_responses()
    return agent


def test_instruction_and_templates_dropped_from_collected_agent():
    agent = _collect()
    text = json.dumps(agent, default=str)
    assert MARK not in text
    assert SCHEMA_MARK not in text
    for k in ('instruction', 'promptOverrideConfiguration', 'description'):
        assert k not in agent
    assert agent['_instructionChars'] == len(f'You are a helper. {MARK}')
    assert agent['agentResourceRoleArn'] == ROLE
    assert agent['guardrailConfiguration']['guardrailIdentifier'] == 'g1'
    assert [a['actionGroupName'] for a in agent['_actionGroups']] == ['orders', 'bare']
    for ag in agent['_actionGroups']:
        assert 'apiSchema' not in ag and 'description' not in ag


def test_rules_still_work_and_results_hold_no_instruction_text():
    agent = _collect()
    d = BedrockAgent(agent, None, None)
    d._checkBedrockAgentNoInstruction()
    d._checkBedrockAgentActionGroupNoSchema()
    assert d.results['bedrockAgentNoInstruction'][0] == 1
    assert d.results['bedrockAgentActionGroupNoSchema'] == [-1, 'Action group(s) without schema: bare']
    out = json.dumps({'results': d.results, 'info': d.getInfo()}, default=str)
    assert MARK not in out and SCHEMA_MARK not in out


def test_missing_instruction_still_flagged():
    d = BedrockAgent(_collect(instruction=False), None, None)
    d._checkBedrockAgentNoInstruction()
    assert d.results['bedrockAgentNoInstruction'][0] == -1
