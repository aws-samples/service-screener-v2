import json
from datetime import datetime, timedelta, timezone

import botocore

from utils.Config import Config
from services.Evaluator import Evaluator


class BedrockAccount(Evaluator):
    """
    Account/region-level checks (reporter keys 26-30):
      bedrockModelInvocationLoggingDisabled, bedrockModelInvocationNoCloudWatch,
      bedrockModelInvocationNoS3, bedrockNoGuardrailsExist,
      bedrockAgentWithoutGuardrail.

    Runs once per region.
    """

    ## bedrockNoAiBudget: AI cost budgets are COST budgets with one of these
    ## metrics; DescribeBudgets(Metrics=...) lists only them (boto3 >= 1.44.17).
    AI_BUDGET_METRICS = ['PublicOnDemandCost', 'EstimatedContractedCost']
    BEDROCK_USAGE_DAYS = 14
    BEDROCK_INVOCATIONS_QUERY = (
        "SUM(SEARCH('{AWS/Bedrock,ModelId} MetricName=\"Invocations\"', 'Sum', 86400))")

    ## bedrockVpcEndpointsMissing: interface endpoint service suffixes that
    ## cover every Bedrock API (same list as Prowler bedrock_vpc_endpoints_configured).
    BEDROCK_ENDPOINT_SERVICES = {
        'bedrock': 'Bedrock control plane',
        'bedrock-runtime': 'Bedrock runtime',
        'bedrock-agent': 'Bedrock agent control plane',
        'bedrock-agent-runtime': 'Bedrock agent runtime',
        'bedrock-mantle': 'Bedrock Mantle (OpenAI-compatible API)',
    }

    def __init__(self, agents, guardrails, loggingConfig, bedrockClient,
                 budgetClient=None, cwClient=None, prompts=None,
                 ec2Client=None, s3Client=None, logsClient=None, region=None):
        super().__init__()
        self.agents = agents or []
        self.guardrails = guardrails or []
        self.loggingConfig = loggingConfig  # None if not configured
        self.bedrockClient = bedrockClient
        self.budgetClient = budgetClient
        self.cwClient = cwClient
        self.prompts = prompts          # None = not listed (unknown)
        self.ec2Client = ec2Client
        self.s3Client = s3Client
        self.logsClient = logsClient
        self.region = region

        self._resourceName = 'Account'

        self.addII('agentCount', len(self.agents))
        self.addII('guardrailCount', len(self.guardrails))
        self.addII('loggingConfigured', 'Yes' if self.loggingConfig else 'No')

    # ------------------------------------------------------------------ #
    # 26. Model invocation logging disabled
    # ------------------------------------------------------------------ #
    def _checkBedrockModelInvocationLoggingDisabled(self):
        cfg = self.loggingConfig
        # Logging is considered "configured" when there is at least one destination
        # and at least one data type enabled (text/image/embedding/video).
        hasDestination = bool(cfg) and bool(
            cfg.get('cloudWatchConfig') or cfg.get('s3Config')
        )

        if not hasDestination:
            self.results['bedrockModelInvocationLoggingDisabled'] = [
                -1,
                "Bedrock model invocation logging is not configured"
            ]
        else:
            self.results['bedrockModelInvocationLoggingDisabled'] = [
                1,
                "Model invocation logging is configured"
            ]

    # ------------------------------------------------------------------ #
    # 27. No CloudWatch destination
    # ------------------------------------------------------------------ #
    def _checkBedrockModelInvocationNoCloudWatch(self):
        cfg = self.loggingConfig or {}
        cw = cfg.get('cloudWatchConfig')

        if not self.loggingConfig:
            # Different finding from #26 — be explicit
            self.results['bedrockModelInvocationNoCloudWatch'] = [
                -1,
                "Logging is not configured (no CloudWatch destination)"
            ]
            return

        if not cw or not cw.get('logGroupName'):
            self.results['bedrockModelInvocationNoCloudWatch'] = [
                -1,
                "Logging configured but no CloudWatch destination"
            ]
        else:
            self.results['bedrockModelInvocationNoCloudWatch'] = [
                1,
                f"CloudWatch log group: {cw.get('logGroupName')}"
            ]

    # ------------------------------------------------------------------ #
    # 28. No S3 destination
    # ------------------------------------------------------------------ #
    def _checkBedrockModelInvocationNoS3(self):
        cfg = self.loggingConfig or {}
        s3 = cfg.get('s3Config')

        if not self.loggingConfig:
            self.results['bedrockModelInvocationNoS3'] = [
                -1,
                "Logging is not configured (no S3 archive)"
            ]
            return

        if not s3 or not s3.get('bucketName'):
            self.results['bedrockModelInvocationNoS3'] = [
                -1,
                "Logging configured but no S3 archival destination"
            ]
        else:
            self.results['bedrockModelInvocationNoS3'] = [
                1,
                f"S3 bucket: {s3.get('bucketName')}"
            ]

    # ------------------------------------------------------------------ #
    # 29. Account has zero guardrails
    # ------------------------------------------------------------------ #
    def _checkBedrockNoGuardrailsExist(self):
        if not self.guardrails:
            self.results['bedrockNoGuardrailsExist'] = [
                -1,
                "Account has zero Bedrock guardrails defined in this region"
            ]
        else:
            self.results['bedrockNoGuardrailsExist'] = [
                1,
                f"{len(self.guardrails)} guardrail(s) exist"
            ]

    # ------------------------------------------------------------------ #
    # 30. At least one agent without a guardrail
    # ------------------------------------------------------------------ #
    def _checkBedrockAgentWithoutGuardrail(self):
        if not self.agents:
            self.results['bedrockAgentWithoutGuardrail'] = [0, "No agents in this region"]
            return

        unguarded = []
        for agent in self.agents:
            cfg = agent.get('guardrailConfiguration') or {}
            if not cfg.get('guardrailIdentifier'):
                unguarded.append(agent.get('agentName') or agent.get('agentId', 'unknown'))

        if unguarded:
            self.results['bedrockAgentWithoutGuardrail'] = [
                -1,
                f"{len(unguarded)} agent(s) without a guardrail: {', '.join(unguarded)}"
            ]
        else:
            self.results['bedrockAgentWithoutGuardrail'] = [
                1,
                f"All {len(self.agents)} agent(s) have a guardrail attached"
            ]

    # ------------------------------------------------------------------ #
    # Bedrock in use but no AI cost budget covers it (re:Invent 2026)
    # ------------------------------------------------------------------ #
    def _bedrockInvocations(self):
        """Sum of AWS/Bedrock Invocations in this region over the last
        BEDROCK_USAGE_DAYS days (all models)."""
        end = datetime.now(timezone.utc)
        resp = self.cwClient.get_metric_data(
            MetricDataQueries=[{
                'Id': 'invocations',
                'Expression': self.BEDROCK_INVOCATIONS_QUERY,
                'ReturnData': True,
            }],
            StartTime=end - timedelta(days=self.BEDROCK_USAGE_DAYS),
            EndTime=end,
        )
        return sum(v for r in resp.get('MetricDataResults', []) for v in r.get('Values', []))

    def _aiCostBudgets(self, account):
        """AI cost budgets of the account. Budgets is global, so read once per scan."""
        def fetch():
            budgets = []
            paginator = self.budgetClient.get_paginator('describe_budgets')
            for page in paginator.paginate(AccountId=account, Metrics=self.AI_BUDGET_METRICS,
                                           ShowFilterExpression=True):
                budgets.extend(page.get('Budgets', []))
            return budgets
        return self._sharedMemo(('budgets', 'describe_budgets', 'ai-cost', account), fetch)

    def _checkBedrockNoAiBudget(self):
        key = 'bedrockNoAiBudget'
        if self.budgetClient is None or self.cwClient is None:
            return
        try:
            invocations = self._bedrockInvocations()
        except botocore.exceptions.ClientError as e:
            self.results[key] = [0, f"Unable to evaluate Bedrock usage ({e.response['Error']['Code']})"]
            return
        if not invocations:
            return

        account = (Config.get('stsInfo', {}) or {}).get('Account')
        if not account:
            self.results[key] = [0, 'Unable to evaluate (account ID unknown)']
            return
        try:
            budgets = self._aiCostBudgets(account)
        except botocore.exceptions.ParamValidationError:
            self.results[key] = [0, 'Unable to evaluate (AI cost budgets need boto3 >= 1.44.17)']
            return
        except botocore.exceptions.ClientError as e:
            self.results[key] = [0, f"Unable to evaluate ({e.response['Error']['Code']})"]
            return

        used = f"{int(invocations)} Bedrock invocation(s) in the last {self.BEDROCK_USAGE_DAYS} days"
        if not budgets:
            # A management-account budget over all linked accounts is not
            # returned to a member account, so the message says so.
            self.results[key] = [-1, f"{used} and no AI cost budget in this account "
                                     "(an Organizations management-account budget is not visible here)"]
            return
        bedrock = [b.get('BudgetName', '?') for b in budgets
                   if 'bedrock' in json.dumps(
                       [b.get('FilterExpression'), b.get('CostFilters')], default=str).lower()]
        if bedrock:
            self.results[key] = [1, f"AI cost budget(s) covering Bedrock: {', '.join(bedrock[:5])}"]
        else:
            self.results[key] = [0, f"{used}; {len(budgets)} AI cost budget(s) found, none names "
                                    "Amazon Bedrock in its filter (check the AI services it covers)"]

    # ------------------------------------------------------------------ #
    # Bedrock in use in this region: invocation logging on, or any guardrail
    # or agent (same signal as Prowler bedrock_vpc_endpoints_configured).
    # ------------------------------------------------------------------ #
    def _bedrockInUse(self):
        return bool(self._loggingEnabled() or self.guardrails or self.agents)

    def _loggingEnabled(self):
        cfg = self.loggingConfig or {}
        return bool(cfg.get('cloudWatchConfig') or cfg.get('s3Config'))

    # ------------------------------------------------------------------ #
    # Invocation logging excludes prompt/response text
    # (Prowler bedrock_model_invocation_logging_text_data_enabled)
    # ------------------------------------------------------------------ #
    def _checkBedrockModelInvocationLoggingNoText(self):
        key = 'bedrockModelInvocationLoggingNoText'
        if not self._loggingEnabled():
            return  # only regions that deliver logs are in scope
        flag = self.loggingConfig.get('textDataDeliveryEnabled')
        if flag is None:
            self.results[key] = [0, "Unable to evaluate (textDataDeliveryEnabled not returned)"]
        elif flag:
            self.results[key] = [1, "Prompt and response text is delivered"]
        else:
            self.results[key] = [-1, "Invocation logging excludes prompt and response text"]

    # ------------------------------------------------------------------ #
    # Invocation log destinations not encrypted
    # (Prowler bedrock_model_invocation_logs_encryption_enabled)
    # ------------------------------------------------------------------ #
    def _s3BucketEncrypted(self, bucket):
        """True / False, or None when it cannot be read."""
        try:
            resp = self.s3Client.get_bucket_encryption(Bucket=bucket)
        except botocore.exceptions.ClientError as e:
            if e.response.get('Error', {}).get('Code') == 'ServerSideEncryptionConfigurationNotFoundError':
                return False
            return None
        rules = (resp.get('ServerSideEncryptionConfiguration') or {}).get('Rules') or []
        return bool(rules)

    def _logGroupKmsEncrypted(self, name):
        """True / False, or None when the log group cannot be read or found."""
        try:
            resp = self.logsClient.describe_log_groups(logGroupNamePrefix=name, limit=50)
        except botocore.exceptions.ClientError:
            return None
        for lg in resp.get('logGroups', []):
            if lg.get('logGroupName') == name:
                return bool(lg.get('kmsKeyId'))
        return None

    def _checkBedrockModelInvocationLogsNotEncrypted(self):
        key = 'bedrockModelInvocationLogsNotEncrypted'
        if not self._loggingEnabled() or self.s3Client is None or self.logsClient is None:
            return
        bucket = (self.loggingConfig.get('s3Config') or {}).get('bucketName')
        logGroup = (self.loggingConfig.get('cloudWatchConfig') or {}).get('logGroupName')
        bad, unknown = [], []
        if bucket:
            enc = self._s3BucketEncrypted(bucket)
            if enc is False:
                bad.append(f"S3 bucket {bucket} has no default encryption")
            elif enc is None:
                unknown.append(f"S3 bucket {bucket}")
        if logGroup:
            enc = self._logGroupKmsEncrypted(logGroup)
            if enc is False:
                bad.append(f"log group {logGroup} has no KMS key")
            elif enc is None:
                unknown.append(f"log group {logGroup}")
        if bad:
            self.results[key] = [-1, '; '.join(bad)]
        elif unknown:
            self.results[key] = [0, f"Unable to evaluate ({', '.join(unknown)} not readable)"]
        else:
            self.results[key] = [1, "Invocation log destinations are encrypted"]

    # ------------------------------------------------------------------ #
    # In-use VPCs without endpoints for every Bedrock API
    # (Prowler bedrock_vpc_endpoints_configured)
    # ------------------------------------------------------------------ #
    def _vpcInUse(self, vpcId):
        resp = self.ec2Client.describe_network_interfaces(
            Filters=[{'Name': 'vpc-id', 'Values': [vpcId]}], MaxResults=5)
        return bool(resp.get('NetworkInterfaces'))

    def _checkBedrockVpcEndpointsMissing(self):
        key = 'bedrockVpcEndpointsMissing'
        if self.ec2Client is None or not self._bedrockInUse():
            return
        try:
            vpcIds = [v['VpcId'] for page in self.ec2Client.get_paginator('describe_vpcs').paginate()
                      for v in page.get('Vpcs', []) if v.get('VpcId')]
            found = {}
            for page in self.ec2Client.get_paginator('describe_vpc_endpoints').paginate():
                for ep in page.get('VpcEndpoints', []):
                    if str(ep.get('State', '')).lower() != 'available':
                        continue
                    svc = ep.get('ServiceName', '')
                    for suffix in self.BEDROCK_ENDPOINT_SERVICES:
                        if svc.endswith('.' + suffix):
                            found.setdefault(ep.get('VpcId'), set()).add(suffix)
            missing = {}
            for vpcId in vpcIds:
                lacking = set(self.BEDROCK_ENDPOINT_SERVICES) - found.get(vpcId, set())
                if lacking and self._vpcInUse(vpcId):
                    missing[vpcId] = sorted(lacking)
        except botocore.exceptions.ClientError as e:
            self.results[key] = [0, f"Unable to evaluate ({e.response['Error']['Code']})"]
            return
        if missing:
            detail = '; '.join(f"{v}: {', '.join(m)}" for v, m in sorted(missing.items()))
            self.results[key] = [-1, f"VPC(s) without Bedrock endpoints: {detail}"]
        else:
            self.results[key] = [1, "Every in-use VPC has endpoints for all Bedrock APIs"]

    # ------------------------------------------------------------------ #
    # No Prompt Management prompts (Prowler bedrock_prompt_management_exists)
    # ------------------------------------------------------------------ #
    def _checkBedrockNoPromptManagement(self):
        key = 'bedrockNoPromptManagement'
        if self.prompts is None:
            return  # prompts could not be listed
        if self.prompts:
            self.results[key] = [1, f"{len(self.prompts)} Prompt Management prompt(s)"]
        elif self._bedrockInUse():
            self.results[key] = [-1, "Bedrock is in use but no Prompt Management prompts exist"]
