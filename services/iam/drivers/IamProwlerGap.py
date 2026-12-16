"""
Pure policy-document helpers for IAM rules ported from Prowler (lane L3 of the
Prowler gap work). No boto3 here, so every helper is unit tested directly.

Each helper keeps the exceptions of the Prowler check it ports (noted in its
docstring) so the SSv2 rule does not report more than Prowler does.
"""
import fnmatch
import json
import re
import urllib.parse


def asList(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def parseDoc(doc):
    """Policy document as a dict (JSON / URL-encoded JSON strings accepted),
    or None when it cannot be parsed."""
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, (str, bytes)):
        if isinstance(doc, bytes):
            doc = doc.decode('utf-8', 'replace')
        for text in (doc, urllib.parse.unquote(doc)):
            try:
                parsed = json.loads(text)
            except (ValueError, TypeError):
                continue
            if isinstance(parsed, dict):
                return parsed
    return None


def statements(doc):
    doc = parseDoc(doc)
    if not isinstance(doc, dict):
        return []
    st = doc.get('Statement', [])
    if isinstance(st, dict):
        st = [st]
    if not isinstance(st, list):
        return []
    return [s for s in st if isinstance(s, dict)]


def effect(stmt):
    e = stmt.get('Effect', '')
    return e.strip().lower() if isinstance(e, str) else ''


def patternMatches(pattern, value):
    """IAM wildcard match (* and ?), case-insensitive. '[' has no meaning in IAM."""
    if not isinstance(pattern, str) or not isinstance(value, str):
        return False
    return fnmatch.fnmatchcase(value.lower(), pattern.strip().lower().replace('[', '[[]'))


def _splitAction(action):
    service, sep, operation = action.strip().partition(':')
    return service, sep == ':', operation


def actionCovers(pattern, action):
    """True if an Action pattern (e.g. 'bedrock:Invoke*', '*') covers action."""
    if not isinstance(pattern, str):
        return False
    return patternMatches(pattern, action)


def statementNamesAction(stmt, action):
    """Action covers action, or NotAction does not exclude it."""
    if 'NotAction' in stmt:
        return not any(actionCovers(p, action) for p in asList(stmt.get('NotAction')))
    return any(actionCovers(p, action) for p in asList(stmt.get('Action')))


def _resourceIsStar(stmt):
    return any(isinstance(r, str) and r.strip() == '*' for r in asList(stmt.get('Resource')))


# --------------------------------------------------------------------------- #
# Policy sources from get_account_authorization_details
# --------------------------------------------------------------------------- #
def isAwsManagedArn(arn):
    return ':iam::aws:policy/' in str(arn or '')


def customManagedPolicies(authDetails, policyDocumentMap=None):
    """[(name, arn, doc)] for attached customer managed policies (Prowler
    'Custom' policies with scan_unused_services off: unattached are skipped).
    doc is None when the default version carries no Document."""
    out = []
    policyDocumentMap = policyDocumentMap or {}
    for policy in (authDetails or {}).get('policies', []) or []:
        arn = policy.get('Arn', '')
        if isAwsManagedArn(arn) or policy.get('AttachmentCount', 0) == 0:
            continue
        doc = policyDocumentMap.get(arn)
        if doc is None:
            for ver in policy.get('PolicyVersionList', []) or []:
                if ver.get('IsDefaultVersion'):
                    doc = ver.get('Document')
        out.append((policy.get('PolicyName', arn), arn, doc))
    return out


def inlinePolicies(authDetails):
    """[(label, doc)] for inline policies of users, groups and roles.
    Service-linked roles are skipped (their policies cannot be edited)."""
    out = []
    sources = (('users', 'UserName', 'UserPolicyList', 'user'),
               ('groups', 'GroupName', 'GroupPolicyList', 'group'),
               ('roles', 'RoleName', 'RolePolicyList', 'role'))
    for key, nameField, listField, label in sources:
        for entity in (authDetails or {}).get(key, []) or []:
            if key == 'roles' and str(entity.get('Path', '')).startswith('/aws-service-role/'):
                continue
            for p in entity.get(listField, []) or []:
                out.append(('{} {} inline policy {}'.format(label, entity.get(nameField, '?'), p.get('PolicyName', '?')),
                            p.get('PolicyDocument')))
    return out


# --------------------------------------------------------------------------- #
# iam_no_custom_policy_permissive_role_assumption
# --------------------------------------------------------------------------- #
def allowsPermissiveRoleAssumption(doc):
    """Allow of sts:AssumeRole / sts:* / * on a Resource containing '*'.
    Same literal action list as Prowler (no pattern expansion)."""
    for s in statements(doc):
        if effect(s) != 'allow' or 'Action' not in s or 'Resource' not in s:
            continue
        if not any(isinstance(r, str) and '*' in r for r in asList(s.get('Resource'))):
            continue
        acts = [a.strip().lower() for a in asList(s.get('Action')) if isinstance(a, str)]
        if any(a in ('sts:assumerole', 'sts:*', '*') for a in acts):
            return True
    return False


# --------------------------------------------------------------------------- #
# iam_policy_no_wildcard_marketplace_subscribe (+ inline variant)
# --------------------------------------------------------------------------- #
MARKETPLACE_SUBSCRIBE = 'aws-marketplace:Subscribe'


def allowsMarketplaceSubscribeOnAll(doc):
    """Allow of aws-marketplace:Subscribe (Action or NotAction) on Resource '*'
    not removed by an unconditional Deny on Resource '*'. A conditional Allow
    still counts (the wildcard scope stays risky), as in Prowler."""
    allowed = denied = False
    for s in statements(doc):
        if not _resourceIsStar(s) or not statementNamesAction(s, MARKETPLACE_SUBSCRIBE):
            continue
        if effect(s) == 'allow':
            allowed = True
        elif effect(s) == 'deny' and not s.get('Condition'):
            denied = True
    return allowed and not denied


# --------------------------------------------------------------------------- #
# bedrock_guardrail_iam_condition_enforcement_enabled
# --------------------------------------------------------------------------- #
GUARDRAIL_KEY = 'bedrock:guardrailidentifier'
GUARDRAIL_OPERATIONS = ('InvokeModel', 'InvokeModelWithResponseStream')
_GUARDRAIL_ALLOW_OPS = frozenset(q + o for q in ('', 'foranyvalue:') for o in (
    'stringequals', 'stringequalsignorecase', 'stringlike', 'arnequals', 'arnlike'))
_GUARDRAIL_DENY_OPS = frozenset(('stringnotequals', 'stringnotequalsignorecase', 'stringnotlike',
                                 'arnnotequals', 'arnnotlike'))


def _bedrockOpsNamed(patterns):
    named = set()
    for action in patterns:
        if not isinstance(action, str):
            continue
        service, hasSep, operation = _splitAction(action)
        if not hasSep:
            if service == '*':
                named.update(GUARDRAIL_OPERATIONS)
            continue
        if not patternMatches(service, 'bedrock'):
            continue
        named.update(op for op in GUARDRAIL_OPERATIONS if patternMatches(operation, op))
    return named


def _bedrockOpsGranted(stmt):
    if 'NotAction' in stmt:
        return set(GUARDRAIL_OPERATIONS) - _bedrockOpsNamed(asList(stmt.get('NotAction')))
    return _bedrockOpsNamed(asList(stmt.get('Action')))


def _resourceReachesService(resource, service):
    resource = resource.strip()
    if resource == '*':
        return True
    fields = resource.split(':', 5)
    if not patternMatches(fields[0], 'arn'):
        return False
    if len(fields) < 6 and '*' not in fields[-1]:
        return False
    if len(fields) < 3:
        return True
    return patternMatches(fields[2], service)


def _reachesBedrock(stmt):
    if 'NotResource' in stmt:
        return True
    return any(isinstance(r, str) and _resourceReachesService(r, 'bedrock') for r in asList(stmt.get('Resource')))


def _keysByOperator(stmt):
    cond = stmt.get('Condition')
    if not isinstance(cond, dict):
        return {}
    out = {}
    for op, block in cond.items():
        if isinstance(op, str) and isinstance(block, dict):
            out[op.strip().lower()] = {k.strip().lower() for k in block if isinstance(k, str)}
    return out


def _nullValues(stmt, key):
    cond = stmt.get('Condition')
    if not isinstance(cond, dict):
        return []
    for op, block in cond.items():
        if isinstance(op, str) and op.strip().lower() == 'null' and isinstance(block, dict):
            for k, v in block.items():
                if isinstance(k, str) and k.strip().lower() == key:
                    return [str(i).strip().lower() for i in asList(v)]
    return []


def _allowRequiresGuardrail(stmt):
    for op, keys in _keysByOperator(stmt).items():
        if op in _GUARDRAIL_ALLOW_OPS and GUARDRAIL_KEY in keys:
            return True
    return _nullValues(stmt, GUARDRAIL_KEY) == ['false']


def _denyBlocksMissingGuardrail(stmt):
    kbo = _keysByOperator(stmt)
    if len(kbo) != 1 or any(keys != {GUARDRAIL_KEY} for keys in kbo.values()):
        return False
    op = next(iter(kbo))
    if op == 'null':
        return _nullValues(stmt, GUARDRAIL_KEY) == ['true']
    return op in _GUARDRAIL_DENY_OPS


def _denyResourceCovers(deny, allow):
    deny, allow = deny.strip(), allow.strip()
    if deny in ('*', allow):
        return True
    if '*' in allow or '?' in allow:
        return False
    return patternMatches(deny, allow)


def _denyCoversStatement(denyResources, stmt):
    denyResources = [r for r in denyResources if isinstance(r, str)]
    if 'NotResource' in stmt:
        return any(r.strip() == '*' for r in denyResources)
    allows = [r for r in asList(stmt.get('Resource')) if isinstance(r, str) and _resourceReachesService(r, 'bedrock')]
    return all(any(_denyResourceCovers(d, a) for d in denyResources) for a in allows)


def guardrailEnforcement(doc):
    """(granted, unenforced) sets of Bedrock invoke operations. An Allow is
    enforced when its Condition requires bedrock:GuardrailIdentifier, or a Deny
    in the same policy covering its resources applies unconditionally or
    exactly when the guardrail key is missing (Prowler logic)."""
    denies = []
    for s in statements(doc):
        if effect(s) != 'deny' or 'NotResource' in s:
            continue
        if s.get('Condition') and not _denyBlocksMissingGuardrail(s):
            continue
        ops = _bedrockOpsGranted(s)
        if ops:
            denies.append((ops, asList(s.get('Resource'))))
    granted, unenforced = set(), set()
    for s in statements(doc):
        if effect(s) != 'allow' or not _reachesBedrock(s):
            continue
        ops = _bedrockOpsGranted(s)
        granted.update(ops)
        if _allowRequiresGuardrail(s):
            continue
        covered = set()
        for denyOps, denyRes in denies:
            if _denyCoversStatement(denyRes, s):
                covered.update(denyOps)
        unenforced.update(ops - covered)
    return granted, unenforced


# --------------------------------------------------------------------------- #
# iam_policy_no_agentcore_workload_access_token_wildcard
# --------------------------------------------------------------------------- #
AGENTCORE = 'bedrock-agentcore'
TOKEN_OPERATIONS = ('GetWorkloadAccessToken', 'GetWorkloadAccessTokenForJWT', 'GetWorkloadAccessTokenForUserId')
_WORKLOAD_SEGMENT = 'workload-identity-directory'
_NON_WORKLOAD_SEGMENTS = (
    'ab-test', 'batch-evaluate', 'browser', 'browser-custom', 'browser-profile', 'capacity-provider',
    'code-interpreter', 'code-interpreter-custom', 'configuration-bundle', 'dataset', 'evaluator', 'gateway',
    'harness', 'memory', 'online-evaluation-config', 'payment-manager', 'policy-engine', 'recommendation',
    'registry', 'runtime', 'token-vault', 'tool')


def hasAllowNotAction(doc):
    return any(effect(s) == 'allow' and 'NotAction' in s for s in statements(doc))


def _tokenOpsCovered(stmt):
    """Token operations an Allow names. '*' / '*:*' are left to the
    administrator checks, as in Prowler."""
    covered = set()
    for action in asList(stmt.get('Action')):
        if not isinstance(action, str):
            continue
        service, hasSep, operation = _splitAction(action)
        if not hasSep or (service == '*' and operation == '*'):
            continue
        if patternMatches(service, AGENTCORE):
            covered.update(op for op in TOKEN_OPERATIONS if patternMatches(operation, op))
    return covered


def _tokenOpsRemoved(stmt):
    removed = set()
    for action in asList(stmt.get('Action')):
        if not isinstance(action, str):
            continue
        service, hasSep, operation = _splitAction(action)
        if not hasSep:
            if service == '*':
                removed.update(TOKEN_OPERATIONS)
            continue
        if patternMatches(service, AGENTCORE):
            removed.update(op for op in TOKEN_OPERATIONS if patternMatches(operation, op))
    return removed


def _mayReachSegment(field, segment):
    head, spans = field.split('*', 1)[0], '*' in field
    for i in range(min(len(head), len(segment))):
        if head[i] != '?' and head[i] != segment[i]:
            return False
    return True if len(head) >= len(segment) else spans


def _reachesOtherWorkloadIdentities(resource):
    resource = resource.strip()
    if resource == '*':
        return True
    fields = resource.split(':', 5)
    if len(fields) < 6:
        if '*' not in fields[-1] or not patternMatches(fields[0], 'arn'):
            return False
        return len(fields) < 3 or patternMatches(fields[2], AGENTCORE)
    if not patternMatches(fields[0], 'arn') or not patternMatches(fields[2], AGENTCORE):
        return False
    if not any(_mayReachSegment(fields[5], seg) for seg in _NON_WORKLOAD_SEGMENTS):
        return False
    return _mayReachSegment(fields[5], _WORKLOAD_SEGMENT)


def unscopedWorkloadTokenOps(doc):
    """Token retrieval operations an Allow grants on resources outside a
    workload identity ARN (and not removed by an unconditional Deny on *)."""
    denied = set()
    for s in statements(doc):
        if effect(s) == 'deny' and not s.get('Condition') and _resourceIsStar(s):
            denied.update(_tokenOpsRemoved(s))
    unscoped = set()
    for s in statements(doc):
        if effect(s) != 'allow':
            continue
        resources = asList(s.get('Resource'))
        if not resources:
            if 'NotResource' not in s:
                continue
        elif not any(isinstance(r, str) and _reachesOtherWorkloadIdentities(r) for r in resources):
            continue
        unscoped.update(_tokenOpsCovered(s) - denied)
    return sorted(unscoped)


# --------------------------------------------------------------------------- #
# iam_policy_passrole_to_bedrock_agentcore_restricted
# --------------------------------------------------------------------------- #
_AGENTCORE_PRINCIPAL_RE = re.compile(r'^([a-z0-9-]+\.)?bedrock-agentcore(-[a-z0-9-]+)?\.amazonaws\.com$', re.I)
_AGENTCORE_PRINCIPAL_PROBES = ('bedrock-agentcore.amazonaws.com', 'runtime-identity.bedrock-agentcore.amazonaws.com')
_ROLE_PROBES = ('role/a', 'role/' + 'r0le-name-' * 6 + 'abcd')
_PASSED_TO_OPS = frozenset(q + o + s for q in ('', 'foranyvalue:', 'forallvalues:')
                           for o in ('stringequals', 'stringequalsignorecase', 'stringlike') for s in ('', 'ifexists'))


def _coversPassRole(stmt):
    for action in asList(stmt.get('Action')):
        if not isinstance(action, str):
            continue
        service, hasSep, operation = _splitAction(action)
        if not hasSep or (service == '*' and operation == '*'):
            continue
        if patternMatches(service, 'iam') and patternMatches(operation, 'PassRole'):
            return True
    return False


def _denyRemovesPassRole(stmt):
    for action in asList(stmt.get('Action')):
        if not isinstance(action, str):
            continue
        service, hasSep, operation = _splitAction(action)
        if not hasSep:
            if service == '*':
                return True
            continue
        if patternMatches(service, 'iam') and patternMatches(operation, 'PassRole'):
            return True
    return False


def _grantsAgentcoreAction(doc):
    for s in statements(doc):
        if effect(s) != 'allow':
            continue
        for action in asList(s.get('Action')):
            if isinstance(action, str):
                service, hasSep, _ = _splitAction(action)
                if hasSep and patternMatches(service, AGENTCORE):
                    return True
    return False


def nullGuardedKeys(condition):
    """Lower-case keys a Null: "false" test forces to be present (every
    listed value must be "false")."""
    guarded = set()
    for op, block in (condition or {}).items():
        if not isinstance(op, str) or op.lower() != 'null' or not isinstance(block, dict):
            continue
        for k, v in block.items():
            vals = v if isinstance(v, list) else [v]
            if isinstance(k, str) and vals and all(
                    isinstance(c, (str, bool)) and str(c).strip().lower() == 'false' for c in vals):
                guarded.add(k.lower())
    return guarded


def _passedToService(stmt):
    """(values, defeasible) of iam:PassedToService pins in the statement."""
    cond = stmt.get('Condition', {})
    if not isinstance(cond, dict):
        return [], False
    guarded = 'iam:passedtoservice' in nullGuardedKeys(cond)
    values, weak = [], []
    for op, block in cond.items():
        if not isinstance(op, str) or not isinstance(block, dict) or op.lower() not in _PASSED_TO_OPS:
            continue
        hit = False
        for k, v in block.items():
            if isinstance(k, str) and k.lower() == 'iam:passedtoservice':
                values.extend(asList(v))
                hit = True
        if hit:
            lo = op.lower()
            weak.append((lo.endswith('ifexists') or lo.startswith('forallvalues:')) and not guarded)
    return values, bool(weak) and all(weak)


def _namesAgentcore(values):
    return any(isinstance(v, str) and (_AGENTCORE_PRINCIPAL_RE.match(v.strip())
               or any(patternMatches(v, p) for p in _AGENTCORE_PRINCIPAL_PROBES)) for v in values)


def _targetsAgentcore(stmt, doc):
    values, defeasible = _passedToService(stmt)
    if _namesAgentcore(values):
        return True
    if values and not defeasible:
        return False
    return _grantsAgentcoreAction(doc)


def _namesEveryRole(resource):
    c = resource.strip()
    if c == '*':
        return True
    f = c.split(':', 5)
    if len(f) < 6:
        if '*' not in f[-1] or not patternMatches(f[0], 'arn'):
            return False
        if len(f) > 2 and not patternMatches(f[2], 'iam'):
            return False
        if len(f) == 4 and f[3].split('*', 1)[0].replace('?', ''):
            return False
        if len(f) == 5:
            head = f[4].split('*', 1)[0].replace('?', '')
            if head and not head.isdigit():
                return False
        return True
    if not patternMatches(f[0], 'arn') or not patternMatches(f[2], 'iam') or not patternMatches(f[3], ''):
        return False
    head = f[4].split('*', 1)[0].replace('?', '')
    if head and not head.isdigit():
        return False
    if '*' not in f[4] and len(f[4]) != 12:
        return False
    return all(patternMatches(f[5], p) for p in _ROLE_PROBES)


def _allowsAnyRole(stmt):
    resources = asList(stmt.get('Resource'))
    if not resources:
        return 'NotResource' in stmt
    return any(isinstance(r, str) and _namesEveryRole(r) for r in resources)


def passRoleToAgentcoreUnrestricted(doc):
    """Allow of iam:PassRole on every role, aimed at Bedrock AgentCore (via
    iam:PassedToService or, without a pin, a policy that grants AgentCore
    actions). An unconditional Deny of PassRole on * removes it."""
    for s in statements(doc):
        if effect(s) == 'deny' and not s.get('Condition') and _denyRemovesPassRole(s) and _resourceIsStar(s):
            return False
    return any(effect(s) == 'allow' and _coversPassRole(s) and _allowsAnyRole(s) and _targetsAgentcore(s, doc)
               for s in statements(doc))


# --------------------------------------------------------------------------- #
# bedrockagentcore_payments_process_payment_role_separation
# --------------------------------------------------------------------------- #
PAYMENT_ACTIONS = ('bedrock-agentcore:CreatePaymentSession', 'bedrock-agentcore:ProcessPayment')


def grantedPaymentActions(docs):
    """Payment actions allowed by the combined policies and not removed by an
    unconditional Deny on Resource '*'."""
    stmts = [s for d in docs for s in statements(d)]
    allows = [s for s in stmts if effect(s) == 'allow']
    denies = [s for s in stmts if effect(s) == 'deny' and 'Condition' not in s
              and 'NotResource' not in s and _resourceIsStar(s)]
    return [a for a in PAYMENT_ACTIONS
            if any(statementNamesAction(s, a) for s in allows)
            and not any(statementNamesAction(s, a) for s in denies)]


# --------------------------------------------------------------------------- #
# Role trust: service roles and confused deputy
# --------------------------------------------------------------------------- #
def isServiceRole(trustDoc):
    """Prowler is_service_role: every statement is an Allow of
    sts:AssumeRole / sts:* / * to Service principals only."""
    stmts = statements(trustDoc)
    if not stmts:
        return False
    for s in stmts:
        acts = [a for a in asList(s.get('Action')) if isinstance(a, str)]
        if effect(s) != 'allow' or not any(a in ('sts:AssumeRole', 'sts:*', '*') for a in acts):
            return False
        principal = s.get('Principal')
        if not isinstance(principal, dict) or set(principal.keys()) != {'Service'}:
            return False
    return True


# Services AWS documents as always acting in the role's own account.
CONFUSED_DEPUTY_EXEMPT_SERVICES = frozenset(('secretsmanager.amazonaws.com', 'eks.amazonaws.com'))

# Deviation from Prowler (which flags every *.amazonaws.com principal): only
# service principals whose own AWS docs show aws:SourceAccount / aws:SourceArn
# in the trust policy of a role that service assumes. For other services the
# keys are not documented for AssumeRole (e.g. Lambda execution roles:
# docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html; EC2
# instance roles: docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html
# show only a bare ec2.amazonaws.com trust), so adding them can break the role,
# and the IAM guide says to check each service's docs for support
# (docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html). Flagging
# them would put most Lambda / EC2 roles in every report.
# shortcut: hand-kept list; add a service when its docs show the trust-policy keys.
_DOCS = 'https://docs.aws.amazon.com/'
SOURCE_KEY_TRUST_SERVICES = {
    'states.amazonaws.com': _DOCS + 'step-functions/latest/dg/procedure-create-iam-role.html',
    'codedeploy.amazonaws.com': _DOCS + 'codedeploy/latest/userguide/security_confused_deputy.html',
    'frauddetector.amazonaws.com': _DOCS + 'frauddetector/latest/ug/confused-deputy-prevention.html',
    'airflow.amazonaws.com': _DOCS + 'mwaa/latest/userguide/cross-service-confused-deputy-prevention.html',
    'airflow-env.amazonaws.com': _DOCS + 'mwaa/latest/userguide/cross-service-confused-deputy-prevention.html',
    'bedrock.amazonaws.com': _DOCS + 'bedrock/latest/userguide/cross-service-confused-deputy-prevention.html',
    'bedrock-agentcore.amazonaws.com': _DOCS + 'bedrock-agentcore/latest/devguide/cross-service-confused-deputy-prevention.html',
    'datasync.amazonaws.com': _DOCS + 'datasync/latest/userguide/cross-service-confused-deputy-prevention.html',
    'scheduler.amazonaws.com': _DOCS + 'scheduler/latest/UserGuide/cross-service-confused-deputy-prevention.html',
    'transfer.amazonaws.com': _DOCS + 'transfer/latest/userguide/confused-deputy.html',
    'autoscaling.amazonaws.com': _DOCS + 'autoscaling/ec2/userguide/cross-service-confused-deputy-prevention.html',
    'sagemaker.amazonaws.com': _DOCS + 'sagemaker/latest/dg/security-confused-deputy-prevention.html',
    'appstream.amazonaws.com': _DOCS + 'appstream2/latest/developerguide/example-fleet-machine.html',
    'dms.amazonaws.com': _DOCS + 'dms/latest/userguide/cross-service-confused-deputy-prevention.html',
}


def _scopableServices(services):
    """Principals the source-scoping rules judge: '*' and the services above."""
    return [x for x in services if x == '*' or x.strip().lower() in SOURCE_KEY_TRUST_SERVICES]

# Keys under a positive operator that Prowler accepts as restricting the
# caller (is_condition_block_restrictive, cross-account allowed).
_RESTRICTIVE_KEYS = frozenset((
    'aws:sourceaccount', 'aws:sourceowner', 'aws:sourcearn', 'aws:principalaccount', 'aws:principalarn',
    'aws:principalorgid', 'aws:principalorgpaths', 'aws:resourceaccount', 'aws:sourcevpc', 'aws:sourcevpce',
    'aws:sourceorgid', 'aws:sourceorgpaths', 'aws:userid', 'aws:username', 'aws:calledvia',
    'aws:calledviafirst', 'aws:calledvialast', 's3:resourceaccount'))
_RESTRICTIVE_OPS = frozenset(q + o for q in ('', 'foranyvalue:') for o in (
    'stringequals', 'stringequalsignorecase', 'stringlike', 'arnequals', 'arnlike'))


def _servicePrincipals(stmt):
    principal = stmt.get('Principal')
    if principal == '*':
        return ['*']
    if not isinstance(principal, dict):
        return []
    return [s for s in asList(principal.get('Service')) if isinstance(s, str) and s]


def _conditionRestrictsCaller(stmt):
    cond = stmt.get('Condition')
    if not isinstance(cond, dict):
        return False
    for op, block in cond.items():
        if not isinstance(op, str) or not isinstance(block, dict) or op.lower() not in _RESTRICTIVE_OPS:
            continue
        for k, v in block.items():
            if isinstance(k, str) and k.lower() in _RESTRICTIVE_KEYS:
                vals = [x for x in asList(v) if isinstance(x, str)]
                if vals and not any(x.strip() == '*' for x in vals):
                    return True
    return False


def hasScopableServiceTrust(trustDoc):
    """True if an Allow statement trusts '*' or a SOURCE_KEY_TRUST_SERVICES
    principal (roles trusting only other services get no result)."""
    return any(effect(s) == 'allow' and _scopableServices(_servicePrincipals(s)) for s in statements(trustDoc))


def confusedDeputyStatements(trustDoc):
    """Service principals of Allow assume-role statements with no condition
    that restricts the calling account / source (Prowler
    iam_role_cross_service_confused_deputy_prevention). Actions are matched
    literally (sts:AssumeRole / sts:* / *) as in Prowler."""
    found = []
    for s in statements(trustDoc):
        if effect(s) != 'allow':
            continue
        acts = [a for a in asList(s.get('Action')) if isinstance(a, str)]
        if not any(a in ('sts:AssumeRole', 'sts:*', '*') for a in acts):
            continue
        services = _servicePrincipals(s)
        crossService = _scopableServices(services)
        if not crossService or any(x in CONFUSED_DEPUTY_EXEMPT_SERVICES for x in services):
            continue
        if not _conditionRestrictsCaller(s):
            found.extend(crossService)
    return sorted(set(found))


# --- iam_role_service_trust_restricts_source_to_account ------------------- #
_ACCOUNT_RE = re.compile(r'^\d{12}$')
_ORG_ID_RE = re.compile(r'^o-[a-z0-9]{10,32}$')
_ORG_PATH_RE = re.compile(r'^o-[a-z0-9]{10,32}/')
_COMPARING_OPS = frozenset(q + o + s for q in ('', 'foranyvalue:', 'forallvalues:') for s in ('', 'ifexists')
                           for o in ('stringequals', 'stringequalsignorecase', 'stringlike', 'arnequals', 'arnlike'))


def _grantsAssumeRole(stmt):
    return any(isinstance(a, str) and patternMatches(a, 'sts:AssumeRole') for a in asList(stmt.get('Action')))


def _valueGroups(stmt, key):
    """Values pinned to key, one group per comparing operator. ForAllValues /
    IfExists count only with a Null: "false" guard on the same key."""
    cond = stmt.get('Condition', {})
    if not isinstance(cond, dict):
        return []
    guarded = {k for k in nullGuardedKeys(cond)}
    groups = []
    for op, block in cond.items():
        if not isinstance(op, str) or not isinstance(block, dict) or op.lower() not in _COMPARING_OPS:
            continue
        lo = op.lower()
        group = []
        for k, v in block.items():
            if not isinstance(k, str) or k.lower() != key:
                continue
            if (lo.startswith('forallvalues:') or lo.endswith('ifexists')) and key not in guarded:
                continue
            group.extend(asList(v))
        if group:
            groups.append(group)
    return groups


def _pins(stmt, key, ok):
    return any(all(ok(v) for v in g) for g in _valueGroups(stmt, key))


def _isAccount(v):
    return isinstance(v, str) and bool(_ACCOUNT_RE.match(v))


def _arnHasAccount(v):
    if not isinstance(v, str):
        return False
    f = v.split(':')
    return len(f) >= 5 and _isAccount(f[4])


def pinsSourceAccount(stmt):
    return _pins(stmt, 'aws:sourceaccount', _isAccount) or _pins(stmt, 'aws:sourcearn', _arnHasAccount)


def pinsSourceOrg(stmt):
    return (_pins(stmt, 'aws:sourceorgid', lambda v: isinstance(v, str) and bool(_ORG_ID_RE.match(v)))
            or _pins(stmt, 'aws:sourceorgpaths', lambda v: isinstance(v, str) and bool(_ORG_PATH_RE.match(v))))


def _hasEnforcedCondition(stmt):
    cond = stmt.get('Condition', {})
    if not isinstance(cond, dict):
        return False
    for op, block in cond.items():
        if not isinstance(op, str) or not isinstance(block, dict):
            continue
        lo = op.lower()
        if 'not' in lo or lo.endswith('ifexists'):
            continue
        if any(isinstance(k, str) for k in block):
            return True
    return False


def _isPlainServiceTrust(stmts):
    for s in stmts:
        if s.get('Effect') != 'Allow' or not _grantsAssumeRole(s):
            return False
        p = s.get('Principal', {})
        if not isinstance(p, dict) or set(p.keys()) != {'Service'}:
            return False
    return True


def serviceTrustSourceScope(trustDoc):
    """Prowler iam_role_service_trust_restricts_source_to_account.
    Returns None (not in scope), 'manual' (Allow with NotAction), 'fail',
    'pass-account' or 'pass-org'. A wholly unconditional statement on a plain
    service role is left to confusedDeputyStatements()."""
    stmts = statements(trustDoc)
    if any(s.get('Effect') == 'Allow' and 'NotAction' in s for s in stmts):
        return 'manual'
    # Same principal scope as confusedDeputyStatements (SOURCE_KEY_TRUST_SERVICES).
    service = [s for s in stmts if s.get('Effect') == 'Allow' and _grantsAssumeRole(s)
               and _scopableServices(_servicePrincipals(s))]
    if not service:
        return None
    plain = _isPlainServiceTrust(stmts)
    inScope = [s for s in service if _hasEnforcedCondition(s) or not plain]
    if not inScope:
        return None
    if any(not (pinsSourceAccount(s) or pinsSourceOrg(s)) for s in inScope):
        return 'fail'
    return 'pass-account' if all(pinsSourceAccount(s) for s in inScope) else 'pass-org'


# --------------------------------------------------------------------------- #
# Full service access (Prowler check_full_service_access, simplified)
# --------------------------------------------------------------------------- #
def allowsFullServiceAccess(doc, service):
    """Unconditional Allow of '<service>:*' (or '*' / '*:*') on Resource '*',
    not removed by an unconditional Deny of the same on '*'."""
    wanted = ('*', '*:*', '{}:*'.format(service))
    allowed = denied = False
    for s in statements(doc):
        if s.get('Condition') or not _resourceIsStar(s):
            continue
        acts = [a.strip().lower() for a in asList(s.get('Action')) if isinstance(a, str)]
        if not any(a in wanted for a in acts):
            continue
        if effect(s) == 'allow':
            allowed = True
        elif effect(s) == 'deny':
            denied = True
    return allowed and not denied


# --------------------------------------------------------------------------- #
# organizations_opt_out_ai_services_policy
# --------------------------------------------------------------------------- #
def aiOptOutPolicyStatus(content):
    """(optedOut, childLocked) for an AI services opt-out policy document."""
    if not isinstance(content, dict):
        return False, False
    services = content.get('services', {})
    default = services.get('default', {}) if isinstance(services, dict) else {}
    pol = default.get('opt_out_policy', {}) if isinstance(default, dict) else {}
    if not isinstance(pol, dict):
        return False, False
    return pol.get('@@assign') == 'optOut', pol.get('@@operators_allowed_for_child_policies') == ['@@none']
