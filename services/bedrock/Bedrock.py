import botocore

from utils.Config import Config
from utils.Tools import _pi
from services.Service import Service

from services.bedrock.drivers.BedrockAgent import BedrockAgent
from services.bedrock.drivers.BedrockGuardrail import BedrockGuardrail
from services.bedrock.drivers.BedrockKnowledgeBase import BedrockKnowledgeBase
from services.bedrock.drivers.BedrockAccount import BedrockAccount
from services.bedrock.drivers.BedrockServiceLimits import BedrockServiceLimits
from services.bedrock.drivers.BedrockAgentCore import BedrockAgentCore
from services.bedrock.drivers.BedrockCustomModel import BedrockCustomModel
from services.bedrock.drivers.BedrockImportedModel import BedrockImportedModel
from services.bedrock.drivers.BedrockInvocationJob import BedrockInvocationJob


class Bedrock(Service):
    """
    Amazon Bedrock service scanner.

    Covers:
      - Agents (bedrock-agent client): get_agent, list_agent_action_groups, list_agent_versions
      - Guardrails (bedrock client): list_guardrails / get_guardrail
      - Knowledge Bases (bedrock-agent client): list_knowledge_bases / get_knowledge_base
        + list_data_sources + list_ingestion_jobs
      - Account-level model invocation logging (bedrock client)
      - Service quotas (service-quotas client, ServiceCode='bedrock')
      - AI cost budgets (budgets: describe_budgets with Metrics) gated on
        Bedrock use (cloudwatch: get_metric_data on AWS/Bedrock Invocations)
    """

    # Cap to avoid pathological costs on accounts with very large agent fleets.
    AGENT_VERSION_LIST_LIMIT = 20
    # Custom/imported models, batch inference jobs and prompts: only the most
    # recent RESOURCE_LIST_LIMIT of each are listed per region.
    RESOURCE_LIST_LIMIT = 100

    def __init__(self, region):
        super().__init__(region)
        ssBoto = self.ssBoto

        # bedrock-agent: agents, action groups, knowledge bases, data sources, ingestion jobs
        self.agentClient = ssBoto.client('bedrock-agent', config=self.bConfig)
        # bedrock: guardrails, model invocation logging
        self.bedrockClient = ssBoto.client('bedrock', config=self.bConfig)
        # service-quotas: service-limit checks
        self.serviceQuotaClient = ssBoto.client('service-quotas', config=self.bConfig)
        # iam: role policy analysis (regional caller, IAM is global)
        self.iamClient = ssBoto.client('iam', config=self.bConfig)
        # budgets (global) + cloudwatch: bedrockNoAiBudget
        self.budgetClient = ssBoto.client('budgets', config=self.bConfig)
        self.cwClient = ssBoto.client('cloudwatch', config=self.bConfig)
        # ec2 (VPC endpoints), s3 + logs (invocation log destination encryption)
        self.ec2Client = ssBoto.client('ec2', config=self.bConfig)
        self.s3Client = ssBoto.client('s3', config=self.bConfig)
        self.logsClient = ssBoto.client('logs', config=self.bConfig)

        # bedrock-agentcore-control: AgentCore runtimes, gateways, memory, policy, identity, evaluators
        # Constructed best-effort; the region may not support AgentCore yet.
        try:
            self.agentcoreControlClient = ssBoto.client(
                'bedrock-agentcore-control', config=self.bConfig
            )
        except Exception as e:
            print(f"bedrock-agentcore-control client unavailable in region {self.region}: {e}")
            self.agentcoreControlClient = None

    # ------------------------------------------------------------------ #
    # Resource discovery
    # ------------------------------------------------------------------ #
    def getResources(self):
        resources = {
            'agents': [],
            'agentsUnreadable': [],   # agents whose execution role could not be read
            'guardrails': [],
            'knowledgeBases': [],
            'loggingConfig': None,
            'agentcore': None,
            'customModels': [],
            'importedModels': [],
            'invocationJobs': [],
            'prompts': None,     # list summaries only; None = could not be listed
        }

        self._collectAgents(resources)
        self._collectGuardrails(resources)
        self._collectKnowledgeBases(resources)
        self._collectLoggingConfig(resources)
        self._collectAgentCore(resources)
        self._collectModelsAndJobs(resources)
        self._collectPrompts(resources)

        return resources

    # ------------------------------------------------------------------ #
    # Custom / imported models, batch inference jobs, prompt list
    # ------------------------------------------------------------------ #
    def _listCapped(self, client, op, key, label, **kwargs):
        """Paginate op, keeping at most RESOURCE_LIST_LIMIT items.
        Returns the items, or None when the list call failed."""
        limit = self.RESOURCE_LIST_LIMIT
        items = []
        try:
            for page in client.get_paginator(op).paginate(**kwargs):
                items.extend(page.get(key, []))
                if len(items) >= limit:
                    if len(items) > limit or page.get('nextToken'):
                        print(f"Bedrock {label}: evaluating the {limit} most recent only")
                    return items[:limit]
        except botocore.exceptions.ClientError as e:
            # ValidationException / UnknownOperationException: the feature is
            # not offered in this region.
            if e.response.get('Error', {}).get('Code') not in ('ValidationException', 'UnknownOperationException'):
                self._logClientError(op, e)
            return None
        except botocore.exceptions.EndpointConnectionError:
            return None
        return items

    def _getDetail(self, fn, where, **kwargs):
        try:
            return fn(**kwargs)
        except botocore.exceptions.ClientError as e:
            self._logClientError(where, e)
            return None

    def _collectModelsAndJobs(self, resources):
        bc = self.bedrockClient
        newest = {'sortBy': 'CreationTime', 'sortOrder': 'Descending'}

        # isOwned=True: models shared in through RAM use a key this account
        # cannot set, so they are not evaluated (Prowler does the same).
        for s in self._listCapped(bc, 'list_custom_models', 'modelSummaries', 'custom models',
                                  isOwned=True, **newest) or []:
            arn = s.get('modelArn')
            if not arn:
                continue
            detail = self._getDetail(bc.get_custom_model, f'get_custom_model({arn})', modelIdentifier=arn)
            # A failed get keeps the summary, flagged so the check reports "unable to evaluate".
            resources['customModels'].append(detail if detail is not None else dict(s, _detailMissing=True))

        for s in self._listCapped(bc, 'list_imported_models', 'modelSummaries', 'imported models',
                                  **newest) or []:
            arn = s.get('modelArn')
            if not arn:
                continue
            detail = self._getDetail(bc.get_imported_model, f'get_imported_model({arn})', modelIdentifier=arn)
            if detail is not None:   # Prowler skips imported models it cannot read
                resources['importedModels'].append(detail)

        # The list summary already carries outputDataConfig, so no per-job get.
        resources['invocationJobs'] = self._listCapped(
            bc, 'list_model_invocation_jobs', 'invocationJobSummaries', 'model invocation jobs',
            **newest) or []

    def _collectPrompts(self, resources):
        """ListPrompts summaries only (name/id/arn/version), for
        bedrockNoPromptManagement. Metadata-only rule: GetPrompt and GetFlow
        return prompt templates, so they are never called (Prowler
        bedrock_prompt_encrypted_with_cmk and bedrock_flow_guardrail_enabled
        are excluded for that reason; see lane-notes/L4.md)."""
        resources['prompts'] = self._listCapped(
            self.agentClient, 'list_prompts', 'promptSummaries', 'prompts')

    def _collectAgents(self, resources):
        try:
            paginator = self.agentClient.get_paginator('list_agents')
            for page in paginator.paginate():
                for summary in page.get('agentSummaries', []):
                    agentId = summary.get('agentId')
                    if not agentId:
                        continue
                    detail = self._describeAgent(agentId)
                    if detail is None:
                        resources['agentsUnreadable'].append(summary.get('agentName') or agentId)
                        continue
                    _pi('Bedrock', f"Agent: {detail.get('agentName', agentId)}")
                    resources['agents'].append(detail)
        except botocore.exceptions.ClientError as e:
            self._logClientError('list_agents', e)
            resources['agentsUnreadable'].append('agents in this region (list_agents failed)')
        except botocore.exceptions.EndpointConnectionError as e:
            print(f"Bedrock not available in region {self.region}: {e}")

    # GetAgent fields the agent rules read. Everything else is dropped right
    # after the call: 'instruction' (the system prompt) and
    # 'promptOverrideConfiguration' (prompt templates) are customer content.
    # ListAgents is metadata-only but lacks the role, model, memory, KMS and
    # collaboration fields, so GetAgent stays and is trimmed instead.
    AGENT_KEEP_FIELDS = (
        'agentId', 'agentArn', 'agentName', 'agentStatus', 'foundationModel',
        'agentResourceRoleArn', 'idleSessionTTLInSeconds', 'guardrailConfiguration',
        'memoryConfiguration', 'customerEncryptionKeyArn', 'agentCollaboration',
    )

    @classmethod
    def _trimAgent(cls, raw):
        """Return only AGENT_KEEP_FIELDS plus '_instructionChars' (the length
        of the stripped instruction). The instruction text itself is not kept."""
        agent = {k: raw[k] for k in cls.AGENT_KEEP_FIELDS if k in raw}
        agent['_instructionChars'] = len((raw.get('instruction') or '').strip())
        return agent

    @staticmethod
    def _trimActionGroup(raw):
        """Keep the name, parent signature and whether a schema exists; drop
        the OpenAPI payload, function definitions and descriptions."""
        apiSchema = raw.get('apiSchema') or {}
        functionSchema = raw.get('functionSchema') or {}
        return {
            'actionGroupName': raw.get('actionGroupName'),
            'parentActionSignature': raw.get('parentActionSignature'),
            '_hasApiSchema': bool(apiSchema.get('payload') or apiSchema.get('s3')),
            '_hasFunctionSchema': bool(functionSchema.get('functions')),
        }

    def _describeAgent(self, agentId):
        try:
            resp = self.agentClient.get_agent(agentId=agentId)
            agent = self._trimAgent(resp.get('agent', {}))
            del resp
        except botocore.exceptions.ClientError as e:
            self._logClientError(f'get_agent({agentId})', e)
            return None

        # Action groups for the working DRAFT version
        actionGroups = []
        try:
            ag_paginator = self.agentClient.get_paginator('list_agent_action_groups')
            for page in ag_paginator.paginate(agentId=agentId, agentVersion='DRAFT'):
                for summary in page.get('actionGroupSummaries', []):
                    agId = summary.get('actionGroupId')
                    if not agId:
                        continue
                    try:
                        agResp = self.agentClient.get_agent_action_group(
                            agentId=agentId,
                            agentVersion='DRAFT',
                            actionGroupId=agId
                        )
                        actionGroups.append(self._trimActionGroup(agResp.get('agentActionGroup', {})))
                        del agResp
                    except botocore.exceptions.ClientError as e:
                        self._logClientError(f'get_agent_action_group({agId})', e)
        except botocore.exceptions.ClientError as e:
            self._logClientError(f'list_agent_action_groups({agentId})', e)

        # Versions (capped)
        versions = []
        try:
            v_paginator = self.agentClient.get_paginator('list_agent_versions')
            for page in v_paginator.paginate(agentId=agentId):
                versions.extend(page.get('agentVersionSummaries', []))
                if len(versions) >= self.AGENT_VERSION_LIST_LIMIT:
                    break
        except botocore.exceptions.ClientError as e:
            self._logClientError(f'list_agent_versions({agentId})', e)

        agent['_actionGroups'] = actionGroups
        agent['_versions'] = versions
        return agent

    def _collectGuardrails(self, resources):
        try:
            paginator = self.bedrockClient.get_paginator('list_guardrails')
            for page in paginator.paginate():
                summaries = page.get('guardrails', [])
                ## idFn mirrors BedrockGuardrail._resourceName exactly: name, falling
                ## back to guardrailId (the detail-response field name; list summaries
                ## use 'id' instead, but 'name' is present in both so this fallback
                ## is effectively dead in practice, same as the driver itself).
                pending = self.registerItems(
                    'BedrockGuardrail', summaries,
                    idFn=lambda s: s.get('name') or s.get('guardrailId', 'unknown')
                )
                pendingIds = {s.get('id') or s.get('arn') for s in pending}

                for summary in summaries:
                    guardrailId = summary.get('id') or summary.get('arn')
                    if not guardrailId:
                        continue

                    if guardrailId not in pendingIds:
                        ## Already checkpointed - keep the lightweight summary so
                        ## advise() still builds BedrockGuardrail and Evaluator.run()
                        ## serves the cached result. Only ever counted (len()) by the
                        ## aggregate drivers, never read per-field, so safe.
                        resources['guardrails'].append(summary)
                        continue

                    detail = self._describeGuardrail(guardrailId)
                    if detail is None:
                        continue
                    _pi('Bedrock', f"Guardrail: {detail.get('name', guardrailId)}")
                    resources['guardrails'].append(detail)
        except botocore.exceptions.ClientError as e:
            self._logClientError('list_guardrails', e)
        except botocore.exceptions.EndpointConnectionError as e:
            print(f"Bedrock guardrails not available in region {self.region}: {e}")

    def _describeGuardrail(self, guardrailId):
        try:
            # No version param => DRAFT (latest)
            return self.bedrockClient.get_guardrail(guardrailIdentifier=guardrailId)
        except botocore.exceptions.ClientError as e:
            self._logClientError(f'get_guardrail({guardrailId})', e)
            return None

    def _collectKnowledgeBases(self, resources):
        try:
            paginator = self.agentClient.get_paginator('list_knowledge_bases')
            for page in paginator.paginate():
                summaries = page.get('knowledgeBaseSummaries', [])
                ## idFn mirrors BedrockKnowledgeBase._resourceName exactly: name,
                ## falling back to knowledgeBaseId. Both fields present in the
                ## list summary and the get_knowledge_base detail response.
                pending = self.registerItems(
                    'BedrockKnowledgeBase', summaries,
                    idFn=lambda s: s.get('name') or s.get('knowledgeBaseId', 'unknown')
                )
                pendingIds = {s.get('knowledgeBaseId') for s in pending}

                for summary in summaries:
                    kbId = summary.get('knowledgeBaseId')
                    if not kbId:
                        continue

                    if kbId not in pendingIds:
                        ## Already checkpointed - keep the lightweight summary so
                        ## advise() still builds BedrockKnowledgeBase and Evaluator.run()
                        ## serves the cached result. Only ever counted (len()) by the
                        ## aggregate drivers, never read per-field, so safe.
                        resources['knowledgeBases'].append(summary)
                        continue

                    detail = self._describeKnowledgeBase(kbId)
                    if detail is None:
                        continue
                    _pi('Bedrock', f"KnowledgeBase: {detail.get('name', kbId)}")
                    resources['knowledgeBases'].append(detail)
        except botocore.exceptions.ClientError as e:
            self._logClientError('list_knowledge_bases', e)
        except botocore.exceptions.EndpointConnectionError as e:
            print(f"Bedrock knowledge bases not available in region {self.region}: {e}")

    def _describeKnowledgeBase(self, kbId):
        try:
            resp = self.agentClient.get_knowledge_base(knowledgeBaseId=kbId)
            kb = resp.get('knowledgeBase', {})
        except botocore.exceptions.ClientError as e:
            self._logClientError(f'get_knowledge_base({kbId})', e)
            return None

        # Data sources
        dataSources = []
        try:
            ds_paginator = self.agentClient.get_paginator('list_data_sources')
            for page in ds_paginator.paginate(knowledgeBaseId=kbId):
                dataSources.extend(page.get('dataSourceSummaries', []))
        except botocore.exceptions.ClientError as e:
            self._logClientError(f'list_data_sources({kbId})', e)

        # Most recent ingestion job per data source (used for sync-stale check)
        ingestionByDs = {}
        for ds in dataSources:
            dsId = ds.get('dataSourceId')
            if not dsId:
                continue
            try:
                ij = self.agentClient.list_ingestion_jobs(
                    knowledgeBaseId=kbId,
                    dataSourceId=dsId,
                    maxResults=10
                )
                jobs = ij.get('ingestionJobSummaries', [])
                ingestionByDs[dsId] = jobs
            except botocore.exceptions.ClientError as e:
                self._logClientError(f'list_ingestion_jobs({dsId})', e)
                ingestionByDs[dsId] = []

        kb['_dataSources'] = dataSources
        kb['_ingestionJobs'] = ingestionByDs
        return kb

    def _collectLoggingConfig(self, resources):
        try:
            resp = self.bedrockClient.get_model_invocation_logging_configuration()
            resources['loggingConfig'] = resp.get('loggingConfig')
        except botocore.exceptions.ClientError as e:
            code = e.response['Error']['Code']
            # ValidationException is the normal "not configured" signal
            if code in ('ValidationException', 'ResourceNotFoundException'):
                resources['loggingConfig'] = None
            else:
                self._logClientError('get_model_invocation_logging_configuration', e)
                resources['loggingConfig'] = None
        except botocore.exceptions.EndpointConnectionError as e:
            print(f"Bedrock invocation logging not available in region {self.region}: {e}")
            resources['loggingConfig'] = None

    # ------------------------------------------------------------------ #
    # AgentCore discovery (best-effort; many regions don't have the service yet)
    # ------------------------------------------------------------------ #
    def _collectAgentCore(self, resources):
        ac = {
            'available': False,
            'runtimes': [],
            'gateways': [],            # each gateway dict carries '_targets'
            'memories': [],
            'policyEngines': [],
            'oauthProviders': [],
            'apiKeyProviders': [],
            'workloadIdentities': [],
            'evaluators': [],
        }
        client = self.agentcoreControlClient
        if client is None:
            resources['agentcore'] = ac
            return

        # If any of these calls returns an EndpointConnectionError, the service
        # isn't available in this region — bail out cleanly.
        try:
            self._collectACRuntimes(client, ac)
            self._collectACGateways(client, ac)
            self._collectACMemories(client, ac)
            self._collectACPolicyEngines(client, ac)
            self._collectACIdentities(client, ac)
            self._collectACEvaluators(client, ac)
            ac['available'] = True
        except botocore.exceptions.EndpointConnectionError as e:
            print(f"Bedrock AgentCore not available in region {self.region}: {e}")
            ac['available'] = False

        resources['agentcore'] = ac

    def _collectACRuntimes(self, client, ac):
        try:
            paginator = client.get_paginator('list_agent_runtimes')
            for page in paginator.paginate():
                for summary in page.get('agentRuntimes', []):
                    rtId = summary.get('agentRuntimeId')
                    if not rtId:
                        continue
                    detail = self._safeGet(
                        client.get_agent_runtime, agentRuntimeId=rtId
                    )
                    if detail is None:
                        # If get fails, fall back to summary so checks still see basic fields
                        detail = summary
                    _pi('Bedrock', f"AgentCore runtime: {detail.get('agentRuntimeName', rtId)}")
                    ac['runtimes'].append(detail)
        except botocore.exceptions.ClientError as e:
            self._logACClientError('list_agent_runtimes', e)

    def _collectACGateways(self, client, ac):
        try:
            paginator = client.get_paginator('list_gateways')
            for page in paginator.paginate():
                for summary in page.get('items', []):
                    gwId = summary.get('gatewayId')
                    if not gwId:
                        continue
                    detail = self._safeGet(client.get_gateway, gatewayIdentifier=gwId)
                    if detail is None:
                        detail = dict(summary)
                    detail['_targets'] = self._collectACGatewayTargets(client, gwId)
                    _pi('Bedrock', f"AgentCore gateway: {detail.get('name', gwId)}")
                    ac['gateways'].append(detail)
        except botocore.exceptions.ClientError as e:
            self._logACClientError('list_gateways', e)

    def _collectACGatewayTargets(self, client, gatewayId):
        targets = []
        try:
            paginator = client.get_paginator('list_gateway_targets')
            for page in paginator.paginate(gatewayIdentifier=gatewayId):
                for summary in page.get('items', []):
                    tId = summary.get('targetId')
                    if not tId:
                        continue
                    detail = self._safeGet(
                        client.get_gateway_target,
                        gatewayIdentifier=gatewayId,
                        targetId=tId,
                    )
                    if detail is None:
                        detail = dict(summary)
                    targets.append(detail)
        except botocore.exceptions.ClientError as e:
            self._logACClientError(f'list_gateway_targets({gatewayId})', e)
        return targets

    def _collectACMemories(self, client, ac):
        try:
            paginator = client.get_paginator('list_memories')
            for page in paginator.paginate():
                for summary in page.get('memories', []):
                    mId = summary.get('id')
                    if not mId:
                        continue
                    detail = self._safeGet(client.get_memory, memoryId=mId)
                    if detail is None:
                        # Get failure — fall back to summary (wrapped to match GetMemory shape)
                        detail = {'memory': summary}
                    ac['memories'].append(detail)
        except botocore.exceptions.ClientError as e:
            self._logACClientError('list_memories', e)

    def _collectACPolicyEngines(self, client, ac):
        try:
            paginator = client.get_paginator('list_policy_engines')
            for page in paginator.paginate():
                for summary in page.get('items', []):
                    peId = summary.get('policyEngineId')
                    if not peId:
                        ac['policyEngines'].append(summary)
                        continue
                    detail = self._safeGet(
                        client.get_policy_engine, policyEngineIdentifier=peId
                    )
                    ac['policyEngines'].append(detail or summary)
        except botocore.exceptions.ClientError as e:
            self._logACClientError('list_policy_engines', e)

    def _collectACIdentities(self, client, ac):
        try:
            paginator = client.get_paginator('list_oauth2_credential_providers')
            for page in paginator.paginate():
                ac['oauthProviders'].extend(
                    page.get('credentialProviders')
                    or page.get('items')
                    or []
                )
        except botocore.exceptions.ClientError as e:
            self._logACClientError('list_oauth2_credential_providers', e)

        try:
            paginator = client.get_paginator('list_api_key_credential_providers')
            for page in paginator.paginate():
                ac['apiKeyProviders'].extend(
                    page.get('credentialProviders')
                    or page.get('items')
                    or []
                )
        except botocore.exceptions.ClientError as e:
            self._logACClientError('list_api_key_credential_providers', e)

        try:
            paginator = client.get_paginator('list_workload_identities')
            for page in paginator.paginate():
                ac['workloadIdentities'].extend(
                    page.get('workloadIdentities')
                    or page.get('items')
                    or []
                )
        except botocore.exceptions.ClientError as e:
            self._logACClientError('list_workload_identities', e)

    def _collectACEvaluators(self, client, ac):
        try:
            paginator = client.get_paginator('list_evaluators')
            for page in paginator.paginate():
                ac['evaluators'].extend(
                    page.get('items')
                    or page.get('evaluators')
                    or []
                )
        except botocore.exceptions.ClientError as e:
            self._logACClientError('list_evaluators', e)

    @staticmethod
    def _safeGet(fn, **kwargs):
        try:
            return fn(**kwargs)
        except botocore.exceptions.ClientError:
            return None

    def _logACClientError(self, where, error):
        code = error.response.get('Error', {}).get('Code', 'Unknown')
        # Quietly swallow access-denied (operator scoped permissions) and
        # not-found (transient race conditions between list and get).
        if code in (
            'AccessDenied', 'AccessDeniedException',
            'ResourceNotFoundException', 'ValidationException',
        ):
            return
        msg = error.response.get('Error', {}).get('Message', str(error))
        print(f"AgentCore {where}: {code} - {msg}")

    # ------------------------------------------------------------------ #
    # Advice / driver orchestration
    # ------------------------------------------------------------------ #
    def advise(self):
        objs = {}
        resources = self.getResources()

        # Per-agent checks
        roleIndex, roleIndexGaps = self._agentRoleIndex(resources)
        for agent in resources['agents']:
            try:
                name = agent.get('agentName') or agent.get('agentId', 'unknown')
                _pi('Bedrock', f"Analyzing Agent: {name}")
                obj = BedrockAgent(agent, self.agentClient, self.iamClient,
                                   roleIndex=roleIndex, roleIndexGaps=roleIndexGaps)
                obj.run(self.__class__)
                objs[f"Agent::{name}"] = obj.getInfo()
                del obj
            except Exception as e:
                print(f"Error processing Bedrock agent {agent.get('agentId')}: {e}")

        # Per-guardrail checks
        for guardrail in resources['guardrails']:
            try:
                name = guardrail.get('name') or guardrail.get('guardrailId', 'unknown')
                _pi('Bedrock', f"Analyzing Guardrail: {name}")
                obj = BedrockGuardrail(guardrail, self.bedrockClient)
                obj.run(self.__class__)
                objs[f"Guardrail::{name}"] = obj.getInfo()
                del obj
            except Exception as e:
                print(f"Error processing Bedrock guardrail {guardrail.get('guardrailId')}: {e}")

        # Per-KB checks
        for kb in resources['knowledgeBases']:
            try:
                name = kb.get('name') or kb.get('knowledgeBaseId', 'unknown')
                _pi('Bedrock', f"Analyzing KnowledgeBase: {name}")
                obj = BedrockKnowledgeBase(kb, self.agentClient, self.iamClient)
                obj.run(self.__class__)
                objs[f"KnowledgeBase::{name}"] = obj.getInfo()
                del obj
            except Exception as e:
                print(f"Error processing Bedrock knowledge base {kb.get('knowledgeBaseId')}: {e}")

        # Custom / imported models, batch inference jobs
        perResource = [
            ('customModels', 'CustomModel', BedrockCustomModel, 'modelName'),
            ('importedModels', 'ImportedModel', BedrockImportedModel, 'modelName'),
            ('invocationJobs', 'InvocationJob', BedrockInvocationJob, 'jobName'),
        ]
        for resKey, label, driver, nameKey in perResource:
            for item in resources.get(resKey) or []:
                try:
                    name = item.get(nameKey) or item.get('id') or 'unknown'
                    _pi('Bedrock', f"Analyzing {label}: {name}")
                    obj = driver(item)
                    obj.run(self.__class__)
                    objs[f"{label}::{name}"] = obj.getInfo()
                    del obj
                except Exception as e:
                    print(f"Error processing Bedrock {label} {item.get(nameKey)}: {e}")

        # Account-level (runs once per region)
        try:
            _pi('Bedrock', 'Analyzing account-level configuration')
            obj = BedrockAccount(
                resources['agents'],
                resources['guardrails'],
                resources['loggingConfig'],
                self.bedrockClient,
                self.budgetClient,
                self.cwClient,
                prompts=resources.get('prompts'),
                ec2Client=self.ec2Client,
                s3Client=self.s3Client,
                logsClient=self.logsClient,
                region=self.region,
            )
            obj.run(self.__class__)
            objs['Bedrock::Account'] = obj.getInfo()
            del obj
        except Exception as e:
            print(f"Error processing Bedrock account-level checks: {e}")

        # Service-limit checks (runs once per region)
        try:
            _pi('Bedrock', 'Analyzing service quotas')
            obj = BedrockServiceLimits(
                resources['agents'],
                resources['guardrails'],
                resources['knowledgeBases'],
                self.serviceQuotaClient
            )
            obj.run(self.__class__)
            objs['Bedrock::ServiceLimits'] = obj.getInfo()
            del obj
        except Exception as e:
            print(f"Error processing Bedrock service-limit checks: {e}")

        # AgentCore checks (only if service is available in this region)
        ac = resources.get('agentcore') or {}
        if ac.get('available'):
            try:
                _pi('Bedrock', 'Analyzing AgentCore configuration')
                obj = BedrockAgentCore(ac, self.serviceQuotaClient, self.iamClient)
                obj.run(self.__class__)
                objs['Bedrock::AgentCore'] = obj.getInfo()
                del obj
            except Exception as e:
                print(f"Error processing Bedrock AgentCore checks: {e}")
        else:
            print(f"Bedrock AgentCore checks skipped in region {self.region} "
                  "(service endpoint unavailable)")

        return objs

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _agentRoleIndex(resources):
        """{roleArn: [(agentArn, agentName)]} over the draft (get_agent) role of
        every agent, plus a list of gaps (agents whose role could not be read).
        shortcut: deployed-version roles are not indexed, because the only API
        that returns them (GetAgentVersion) also returns the agent's
        instructions and prompt templates (metadata-only rule). Upgrade if a
        metadata-only API for version roles appears."""
        index = {}
        gaps = list(resources.get('agentsUnreadable') or [])
        for agent in resources.get('agents') or []:
            name = agent.get('agentName') or agent.get('agentId', 'unknown')
            entry = (agent.get('agentArn') or agent.get('agentId'), name)
            role = agent.get('agentResourceRoleArn')
            if role:
                if entry not in index.setdefault(role, []):
                    index[role].append(entry)
            else:
                gaps.append(f"the execution role of {name}")
        return index, sorted(set(gaps))

    def _logClientError(self, where, error):
        code = error.response.get('Error', {}).get('Code', 'Unknown')
        msg = error.response.get('Error', {}).get('Message', str(error))
        # Don't spam on plain access-denied — operator may have intentionally scoped permissions
        if code in ('AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation'):
            return
        print(f"Bedrock {where}: {code} - {msg}")
