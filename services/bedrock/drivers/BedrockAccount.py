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

    def __init__(self, agents, guardrails, loggingConfig, bedrockClient,
                 budgetClient=None, cwClient=None):
        super().__init__()
        self.agents = agents or []
        self.guardrails = guardrails or []
        self.loggingConfig = loggingConfig  # None if not configured
        self.bedrockClient = bedrockClient
        self.budgetClient = budgetClient
        self.cwClient = cwClient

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
