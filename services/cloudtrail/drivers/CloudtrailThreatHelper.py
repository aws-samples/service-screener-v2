"""Bounded CloudTrail LookupEvents sampling for the threat-detection checks
(ports of Prowler cloudtrail_threat_detection_privilege_escalation,
_enumeration and _llm_jacking).

Prowler makes one LookupEvents call per listed event name (157 names). LookupEvents
is limited to 2 requests per second per Region, so that would add more than a minute
per Region. Here a few capped, paced scans are shared by all three checks instead:

  all      no filter                          -> enumeration + privilege escalation
  write    ReadOnly=false                     -> privilege escalation
  bedrock  EventSource=bedrock.amazonaws.com  -> LLM jacking

shortcut: this samples the most recent events of the last LOOKBACK_MINUTES, not
every event; raise the caps (or move to CloudTrail Lake / Athena) if a fuller
sweep is needed.

Only eventName and userIdentity.arn / userIdentity.type are read from each event.
"""
import datetime
import json
import math
import re
import time

import botocore

from services.cloudtrail.drivers.CloudtrailHelper import errCode

LOOKBACK_MINUTES = 1440     # Prowler default window: 24 hours
PAGE_SIZE = 50              # LookupEvents maximum
PAGE_INTERVAL_SECONDS = 0.55  # stay under 2 requests/second/Region
DEADLINE_SECONDS = 8.0      # no call starts after this, per Region
# Socket timeouts of the LookupEvents client (Cloudtrail._noRetryConfig), so one
# slow call cannot stretch the budget by botocore's 60 s defaults.
# Worst case per Region: DEADLINE_SECONDS + CONNECT + READ = 13 s.
CONNECT_TIMEOUT_SECONDS = 2
READ_TIMEOUT_SECONDS = 3
# Shared by every Region of one account scan (Regions run one after another):
# once spent, later Regions skip the sample and report INFO. Worst case for the
# whole scan: GLOBAL_BUDGET_SECONDS + CONNECT + READ.
GLOBAL_BUDGET_SECONDS = 60.0
BUDGET_STOP = 'time budget'

SCANS = (
    ('all', None, 300),
    ('write', {'AttributeKey': 'ReadOnly', 'AttributeValue': 'false'}, 200),
    ('bedrock', {'AttributeKey': 'EventSource', 'AttributeValue': 'bedrock.amazonaws.com'}, 100),
)

THROTTLE_CODES = ('ThrottlingException', 'Throttling', 'TooManyRequestsException',
                  'RequestLimitExceeded')

# Persistence / backdoor write events added to the privilege-escalation list
# (not in Prowler's list): a new IAM user, a public Lambda function URL, an
# EventBridge rule and target that run attacker code, and IMDS options changed
# back to allow IMDSv1. They are write events, so the 'write' scan sees them.
# They join the privilege-escalation list instead of a second detector, so one
# identity is reported once. The threshold stays a share of Prowler's own 51
# names (THREATS base), so an identity is still flagged at 11 distinct listed
# actions, as before: adding names must not make the detector less sensitive.
PERSISTENCE_ACTIONS = [
    "CreateUser", "CreateFunctionUrlConfig", "PutRule", "PutTargets",
    "ModifyInstanceMetadataOptions",
]

# Prowler default action lists, kept verbatim (including its duplicates) so the
# threshold denominator matches Prowler (privilege escalation adds
# PERSISTENCE_ACTIONS above, outside the denominator).
PROWLER_PRIVILEGE_ESCALATION_ACTIONS = [
    "AddPermission", "AddRoleToInstanceProfile", "AddUserToGroup", "AssociateAccessPolicy",
    "AssumeRole", "AttachGroupPolicy", "AttachRolePolicy", "AttachUserPolicy",
    "ChangePassword", "CreateAccessEntry", "CreateAccessKey", "CreateDevEndpoint",
    "CreateEventSourceMapping", "CreateFunction", "CreateGroup", "CreateJob",
    "CreateKeyPair", "CreateLoginProfile", "CreatePipeline", "CreatePolicyVersion",
    "CreateRole", "CreateStack", "DeleteRolePermissionsBoundary", "DeleteRolePolicy",
    "DeleteUserPermissionsBoundary", "DeleteUserPolicy", "DetachRolePolicy",
    "DetachUserPolicy", "GetCredentialsForIdentity", "GetId", "GetPolicyVersion",
    "GetUserPolicy", "Invoke", "ModifyInstanceAttribute", "PassRole", "PutGroupPolicy",
    "PutPipelineDefinition", "PutRolePermissionsBoundary", "PutRolePolicy",
    "PutUserPermissionsBoundary", "PutUserPolicy", "ReplaceIamInstanceProfileAssociation",
    "RunInstances", "SetDefaultPolicyVersion", "UpdateAccessKey", "UpdateAssumeRolePolicy",
    "UpdateDevEndpoint", "UpdateEventSourceMapping", "UpdateFunctionCode", "UpdateJob",
    "UpdateLoginProfile",
]
PRIVILEGE_ESCALATION_ACTIONS = PROWLER_PRIVILEGE_ESCALATION_ACTIONS + PERSISTENCE_ACTIONS

ENUMERATION_ACTIONS = [
    "CreateIndex", "DescribeAccessEntry", "DescribeAccountAttributes",
    "DescribeAvailabilityZones", "DescribeBundleTasks", "DescribeCarrierGateways",
    "DescribeClientVpnRoutes", "DescribeCluster", "DescribeDhcpOptions", "DescribeFlowLogs",
    "DescribeImages", "DescribeInstanceAttribute", "DescribeInstanceInformation",
    "DescribeInstanceTypes", "DescribeInstances", "DescribeInstances", "DescribeKeyPairs",
    "DescribeLogGroups", "DescribeLogStreams", "DescribeOrganization", "DescribeRegions",
    "DescribeSecurityGroups", "DescribeSnapshotAttribute", "DescribeSnapshotTierStatus",
    "DescribeSubscriptionFilters", "DescribeTransitGatewayMulticastDomains",
    "DescribeVolumes", "DescribeVolumesModifications",
    "DescribeVpcEndpointConnectionNotifications", "DescribeVpcs", "GetAccount",
    "GetAccountAuthorizationDetails", "GetAccountSendingEnabled", "GetBucketAcl",
    "GetBucketLogging", "GetBucketPolicy", "GetBucketReplication", "GetBucketVersioning",
    "GetCallerIdentity", "GetCertificate", "GetConsoleScreenshot", "GetCostAndUsage",
    "GetDetector", "GetEbsDefaultKmsKeyId", "GetEbsEncryptionByDefault", "GetFindings",
    "GetFlowLogsIntegrationTemplate", "GetIdentityVerificationAttributes", "GetInstances",
    "GetIntrospectionSchema", "GetLaunchTemplateData", "GetLaunchTemplateData",
    "GetLogRecord", "GetParameters", "GetPolicyVersion", "GetPublicAccessBlock",
    "GetQueryResults", "GetRegions", "GetSMSAttributes", "GetSMSSandboxAccountStatus",
    "GetSendQuota", "GetTransitGatewayRouteTableAssociations", "GetUserPolicy",
    "HeadObject", "ListAccessKeys", "ListAccounts", "ListAllMyBuckets",
    "ListAssociatedAccessPolicies", "ListAttachedUserPolicies", "ListClusters",
    "ListDetectors", "ListDomains", "ListFindings", "ListHostedZones", "ListIPSets",
    "ListIdentities", "ListInstanceProfiles", "ListObjects",
    "ListOrganizationalUnitsForParent", "ListOriginationNumbers", "ListPolicyVersions",
    "ListResources", "ListRoles", "ListRoles", "ListRules", "ListServiceQuotas",
    "ListSubscriptions", "ListTargetsByRule", "ListTopics", "ListUsers", "LookupEvents",
    "Search",
]

LLM_JACKING_ACTIONS = [
    "PutUseCaseForModelAccess", "PutFoundationModelEntitlement",
    "PutModelInvocationLoggingConfiguration", "CreateFoundationModelAgreement",
    "InvokeModel", "InvokeModelWithResponseStream", "GetUseCaseForModelAccess",
    "GetModelInvocationLoggingConfiguration", "GetFoundationModelAvailability",
    "ListFoundationModelAgreementOffers", "ListFoundationModels",
    "ListProvisionedModelThroughputs", "SearchAgreements", "AcceptAgreementRequest",
]

# check -> (actions, Prowler default threshold, scans the check reads, threshold
# base). An identity is flagged when its distinct listed actions are more than
# threshold x base. The base is the size of Prowler's own list, so names added
# here do not raise the trigger (privesc: more than 0.2 x 51 = 10.2, so 11).
THREATS = {
    'privesc': (PRIVILEGE_ESCALATION_ACTIONS, 0.2, ('all', 'write'),
                len(PROWLER_PRIVILEGE_ESCALATION_ACTIONS)),
    'enumeration': (ENUMERATION_ACTIONS, 0.3, ('all',), len(ENUMERATION_ACTIONS)),
    'llm': (LLM_JACKING_ACTIONS, 0.4, ('all', 'bedrock'), len(LLM_JACKING_ACTIONS)),
}

# Lambda records many event names with its API version appended
# (CreateFunction20150331, UpdateFunctionCode20150331v2, AddPermission20150331v2);
# the lists hold the plain API action names, so the suffix is dropped first.
_API_VERSION_SUFFIX = re.compile(r'\d{8}(v\d+)?$')


def triggerCount(threat):
    """Fewest distinct listed actions that flag an identity for this threat."""
    _, threshold, _, base = THREATS[threat]
    return math.floor(threshold * base + 1e-9) + 1


def actionName(eventName):
    """CloudTrail eventName -> API action name (Lambda version suffix dropped)."""
    return _API_VERSION_SUFFIX.sub('', eventName or '')


def principalKey(arn):
    """Identity without the session name, used to recognise the scanner itself:
    arn:aws:sts::1:assumed-role/R/sess -> ('1', 'role/R'); IAM user/role ARNs
    map to the same form."""
    parts = (arn or '').split(':', 5)
    if len(parts) < 6:
        return None
    acct, res = parts[4], parts[5]
    if res.startswith('assumed-role/'):
        return acct, 'role/' + res.split('/')[1]
    if res.startswith('role/'):
        return acct, 'role/' + res.split('/')[-1]
    return acct, res


def sampleEvents(client, now, sleep=time.sleep, clock=time.monotonic, budget=None):
    """Run the capped scans. Returns dict with:
      events    {eventId: (eventName, arn, type)} for events that carry an ARN
      seen      {scan: number of events read}
      capped    {scan: True when the cap was reached}
      stopped   None, or why sampling ended early ('throttled', 'deadline',
                BUDGET_STOP, error code)
      elapsed   seconds spent here
    budget: seconds left of the scan-wide GLOBAL_BUDGET_SECONDS (None = no
    scan-wide limit). At or below 0 no call is made.
    """
    start = now - datetime.timedelta(minutes=LOOKBACK_MINUTES)
    out = {'events': {}, 'seen': {}, 'capped': {}, 'stopped': None, 'elapsed': 0.0}
    began = clock()
    deadline, deadlineStop = DEADLINE_SECONDS, 'deadline'
    if budget is not None and budget < DEADLINE_SECONDS:
        deadline, deadlineStop = budget, BUDGET_STOP
    if deadline <= 0:
        out['stopped'] = BUDGET_STOP
    first = True
    for scan, attr, cap in SCANS:
        out['seen'][scan] = 0
        out['capped'][scan] = False
        if out['stopped']:
            continue
        kwargs = {'StartTime': start, 'EndTime': now, 'MaxResults': PAGE_SIZE}
        if attr:
            kwargs['LookupAttributes'] = [attr]
        while True:
            if not first:
                sleep(PAGE_INTERVAL_SECONDS)
            first = False
            ## Checked after the pause, so no call starts past the deadline.
            if clock() - began > deadline:
                out['stopped'] = deadlineStop
                break
            try:
                resp = client.lookup_events(**kwargs)
            except botocore.exceptions.ClientError as e:
                code = errCode(e)
                out['stopped'] = 'throttled' if code in THROTTLE_CODES else code
                break
            except Exception as e:
                out['stopped'] = errCode(e)
                break
            for ev in resp.get('Events', []) or []:
                out['seen'][scan] += 1
                eid = ev.get('EventId')
                if not eid or eid in out['events']:
                    continue
                try:
                    ident = (json.loads(ev.get('CloudTrailEvent') or '{}').get('userIdentity') or {})
                except ValueError:
                    continue
                # Events without an ARN are made by AWS services (Prowler skips them too).
                if ident.get('arn'):
                    out['events'][eid] = (ev.get('EventName'), ident['arn'], ident.get('type') or 'unknown')
            if out['seen'][scan] >= cap:
                out['capped'][scan] = True
                break
            token = resp.get('NextToken')
            if not token:
                break
            kwargs['NextToken'] = token
    out['elapsed'] = clock() - began
    return out


def evaluateThreat(sample, threat, scannerArn=None):
    """Return [status, message] for one threat over the sample, Prowler logic:
    an identity FAILS when it called at least triggerCount(threat) distinct
    listed actions (more than threshold x Prowler's list size). The scanning
    principal itself is never judged."""
    actions, threshold, scans, base = THREATS[threat]
    wanted = set(actions)
    trigger = triggerCount(threat)
    scanner = principalKey(scannerArn)
    seen = {}
    for name, arn, typ in sample['events'].values():
        name = actionName(name)
        if name not in wanted:
            continue
        if scanner and principalKey(arn) == scanner:
            continue
        seen.setdefault((arn, typ), set()).add(name)

    flagged = []
    for (arn, typ), names in seen.items():
        if len(names) >= trigger:
            flagged.append((len(names), arn, typ, names))
    if flagged:
        flagged.sort(key=lambda f: (-f[0], f[1]))
        parts = ['{} {} ({} of {} listed actions, flagged at {} or more: {})'.format(
            typ, arn, n, len(wanted), trigger, ', '.join(sorted(names)[:5]))
            for n, arn, typ, names in flagged[:5]]
        return [-1, '{} identity(ies) flagged: {}'.format(len(flagged), '; '.join(parts))]

    seenCount = sum(sample['seen'].get(s, 0) for s in scans)
    if sample['stopped'] == BUDGET_STOP and not sample['events']:
        return [0, 'Skipped: time budget (the {:.0f}s CloudTrail threat sampling budget for this scan '
                   'was spent in earlier Regions)'.format(GLOBAL_BUDGET_SECONDS)]
    if sample['stopped']:
        return [0, 'Sampling stopped early ({}) after {} event(s); none flagged in the sample'.format(
            sample['stopped'], seenCount)]
    if any(sample['capped'].get(s) for s in scans):
        return [0, 'None flagged in the {} most recent event(s) of the last {}h (sample only)'.format(
            seenCount, LOOKBACK_MINUTES // 60)]
    return [1, 'None flagged in {} event(s) of the last {}h'.format(seenCount, LOOKBACK_MINUTES // 60)]


# ---------------------------------------------------------------------------
# Amazon Bedrock AgentCore data events (Prowler cloudtrail_agentcore_data_events_enabled)
# ---------------------------------------------------------------------------
AGENTCORE_PREFIX = 'AWS::BedrockAgentCore::'
# (label, bedrock-agentcore-control op, result key, extra args, data event types that cover it)
AGENTCORE_INVENTORY = (
    ('memories', 'list_memories', 'memories', {}, ('AWS::BedrockAgentCore::Memory',)),
    ('gateways', 'list_gateways', 'items', {}, ('AWS::BedrockAgentCore::Gateway',)),
    ('agent runtimes', 'list_agent_runtimes', 'agentRuntimes', {},
     ('AWS::BedrockAgentCore::Runtime', 'AWS::BedrockAgentCore::RuntimeEndpoint')),
    # The AWS-owned SYSTEM code interpreter and browser exist in every AgentCore
    # Region, so only account-owned (CUSTOM) ones count as deployed.
    ('code interpreters', 'list_code_interpreters', 'codeInterpreterSummaries', {'type': 'CUSTOM'},
     ('AWS::BedrockAgentCore::CodeInterpreterCustom',)),
    ('browsers', 'list_browsers', 'browserSummaries', {'type': 'CUSTOM'},
     ('AWS::BedrockAgentCore::BrowserCustom',)),
)
AGENTCORE_TYPES = sorted({t for *_, types in AGENTCORE_INVENTORY for t in types})
# Field selectors that do not narrow which AgentCore events are logged.
_NON_NARROWING_FIELDS = ('eventCategory', 'resources.type')


def agentcoreInventory(client):
    """[(label, types, present)] where present is True / False, or an error code
    string when the list call failed. One call per resource kind (maxResults=1):
    only presence matters. AgentCore not offered in the Region -> False."""
    out = []
    for label, op, key, extra, types in AGENTCORE_INVENTORY:
        try:
            resp = getattr(client, op)(maxResults=1, **extra)
            out.append((label, types, bool(resp.get(key))))
        except (botocore.exceptions.EndpointConnectionError, botocore.exceptions.UnknownEndpointError):
            out.append((label, types, False))
        except Exception as e:
            out.append((label, types, errCode(e)))
    return out


def agentcoreCoverage(selectors, matchesValue):
    """(complete, partial) AgentCore data event types an advanced selector set logs.
    complete: every event of the type; partial: a narrowing field selector
    (resources.ARN, eventName, readOnly, ...) limits it. Basic event selectors
    cannot select AgentCore data events."""
    complete, partial = set(), set()
    for sel in (selectors or {}).get('AdvancedEventSelectors') or []:
        fields = sel.get('FieldSelectors', []) or []
        cat = [fs for fs in fields if fs.get('Field') == 'eventCategory']
        if not cat or not all(matchesValue(fs, 'Data') for fs in cat):
            continue
        typeSel = [fs for fs in fields if fs.get('Field') == 'resources.type']
        if not typeSel:
            continue
        types = {t for t in AGENTCORE_TYPES if all(matchesValue(fs, t) for fs in typeSel)}
        if any(fs.get('Field') not in _NON_NARROWING_FIELDS for fs in fields):
            partial |= types
        else:
            complete |= types
    return complete, partial - complete
