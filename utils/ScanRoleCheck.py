"""Check the identity the scan runs as, once per account, at scan start.

It warns when the identity can do more than the scan needs (over-permissive)
and when it may lack reads the scan makes (those checks are then skipped).
The recommended scan role is SecurityAudit + ViewOnlyAccess +
docs/iam/ServiceScreenerExtraRead.json (see README, prerequisites).

Read-only IAM calls only (iam:List*, iam:Get*, iam:SimulatePrincipalPolicy,
all in SecurityAudit). The whole check has a time budget. Any error ends the
check quietly; it never stops or fails the scan. --skip-role-check 1 turns it off.
"""
import fnmatch
import json
import os
import time
import urllib.parse

import botocore
from botocore.config import Config as bConfig

from scripts import iam_policy_sync as ips

RECOMMENDED = 'SecurityAudit + ViewOnlyAccess + docs/iam/ServiceScreenerExtraRead.json'
BUDGET_S = 10
SIM_BATCH = 50
MAX_EXAMPLES = 5

# AWS managed policies judged by name, without reading their documents.
FLAGGED_MANAGED = {
    'AdministratorAccess': 'full access to every service',
    'PowerUserAccess': 'write access to every service except IAM',
    'IAMFullAccess': 'can change any IAM user, role or policy',
    'ReadOnlyAccess': 'can read data, not just settings (S3 objects, DynamoDB items, ...)',
}
# AWSCloudShellFullAccess: the README asks for it to run the scan in CloudShell.
OK_MANAGED = {'SecurityAudit', 'ViewOnlyAccess', 'AWSCloudShellFullAccess'}

# Writes the tool itself needs (marker stack, cross-account), and writes the
# scheduler (usecases/scheduler) needs when scoped to its own resources.
ALLOWED_WRITES = set(ips.NON_READ)
SCOPED_WRITES = {'s3:PutObject': 'scheduler report upload'}

# Action names that read settings. Anything else counts as a write.
# shortcut: a verb list, not IAM's access levels (not in botocore); upgrade if
# the action map ever stores the Service Authorization Reference access level.
READ_VERBS = ('Get', 'List', 'Describe', 'View', 'Search', 'Lookup', 'BatchGet', 'BatchDescribe', 'Simulate')


class _OutOfTime(Exception):
    pass


def parseArn(arn):
    """(kind, name) from a GetCallerIdentity ARN. kind: root, user, role, federated, unknown."""
    try:
        parts = arn.split(':', 5)
        svc, res = parts[2], parts[5]
    except (AttributeError, IndexError):
        return 'unknown', ''
    if res == 'root':
        return 'root', 'root'
    if svc == 'iam' and res.startswith('user/'):
        return 'user', res.rsplit('/', 1)[-1]
    if svc == 'iam' and res.startswith('role/'):
        return 'role', res.rsplit('/', 1)[-1]
    if svc == 'sts' and res.startswith('assumed-role/'):
        bits = res.split('/')
        return ('role', bits[1]) if len(bits) >= 2 and bits[1] else ('unknown', '')
    if svc == 'sts' and res.startswith('federated-user/'):
        return 'federated', res.split('/', 1)[1]
    return 'unknown', ''


def _asList(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _doc(raw):
    """Policy document as a dict; IAM may return URL-encoded JSON text."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        return json.loads(urllib.parse.unquote(raw))
    return {}


def _isDataRead(action):
    a = action.lower()
    for d in ips.DATA_READS:
        d = d.lower()
        if fnmatch.fnmatchcase(d.rstrip('*'), a) or fnmatch.fnmatchcase(a, d):
            return True
    return False


def _isRead(action):
    name = action.split(':', 1)[-1]
    if action == '*' or name == '*':
        return False
    if '*' in name:
        name = name.split('*', 1)[0]
    return any(name.startswith(v) for v in READ_VERBS)


class ScanRoleCheck:
    def __init__(self, ssBoto, stsInfo, budget=BUDGET_S, clock=time.monotonic):
        self.ssBoto = ssBoto
        self.arn = (stsInfo or {}).get('Arn') or ''
        self.clock = clock
        self.start = clock()
        self.deadline = self.start + budget
        self.kind, self.name = parseArn(self.arn)
        self.result = {'arn': self.arn, 'kind': self.kind, 'name': self.name, 'policies': [],
                       'over': [], 'missing': {}, 'missingChecked': False, 'error': None, 'seconds': 0}
        managed = ips.load(ips.MANAGED_FILE)
        self.managedActions = {n: managed[n]['actions'] for n in ips.MANAGED}
        self.exempt = set()
        for f in set(ips.OPTIONAL.values()) | {'ServiceScreenerOptionalDataRead.json'}:
            self.exempt.update(ips.extraActions(os.path.join(ips.DATA, f)))
        self.extra = set(ips.extraActions())
        self.allowedGrants = []   # (actions, resources) of Allow statements, for static coverage

    # ------------------------------------------------------------ calls
    def _call(self, op, **kw):
        if self.clock() > self.deadline:
            raise _OutOfTime()
        return getattr(self.iam, op)(**kw)

    def _pages(self, op, key, **kw):
        out, marker = [], None
        while True:
            args = dict(kw, Marker=marker) if marker else kw
            resp = self._call(op, **args)
            out += resp.get(key, []) or []
            marker = resp.get('Marker')
            if not resp.get('IsTruncated') or not marker:
                return out

    # ------------------------------------------------------------ run
    def run(self):
        r = self.result
        try:
            if self.kind == 'root':
                r['over'].append('root user: full access to the account; IAM policies cannot limit it')
                r['missingChecked'] = True
                return r
            if self.kind not in ('user', 'role'):
                r['error'] = 'identity type not supported ({})'.format(self.kind)
                return r
            self.iam = self.ssBoto.client('iam', config=bConfig(
                connect_timeout=3, read_timeout=5, retries={'total_max_attempts': 2, 'mode': 'standard'}))
            managedArns, inline = self._attached()
            for arn in managedArns:
                self._judgeManaged(arn)
            for label, doc in inline:
                self._judgeDoc(label, doc)
            self._missing(managedArns)
        except _OutOfTime:
            r['error'] = r['error'] or 'stopped at the {}s time limit'.format(BUDGET_S)
        except botocore.exceptions.ClientError as e:
            op = getattr(e, 'operation_name', '') or '?'
            r['error'] = '{} on iam:{}'.format(e.response.get('Error', {}).get('Code', 'Error'), op)
        except Exception as e:  # never break the scan
            r['error'] = 'check failed ({})'.format(type(e).__name__)
        finally:
            r['seconds'] = round(self.clock() - self.start, 2)
        return r

    def _attached(self):
        """(managed policy ARNs, [(label, document)] inline) for the user/role and its groups."""
        n = self.name
        if self.kind == 'role':
            arns = [p['PolicyArn'] for p in self._pages('list_attached_role_policies', 'AttachedPolicies', RoleName=n)]
            inline = [('inline ' + p, self._call('get_role_policy', RoleName=n, PolicyName=p)['PolicyDocument'])
                      for p in self._pages('list_role_policies', 'PolicyNames', RoleName=n)]
            return arns, inline
        arns = [p['PolicyArn'] for p in self._pages('list_attached_user_policies', 'AttachedPolicies', UserName=n)]
        inline = [('inline ' + p, self._call('get_user_policy', UserName=n, PolicyName=p)['PolicyDocument'])
                  for p in self._pages('list_user_policies', 'PolicyNames', UserName=n)]
        for g in self._pages('list_groups_for_user', 'Groups', UserName=n):
            gn = g['GroupName']
            arns += [p['PolicyArn'] for p in self._pages('list_attached_group_policies', 'AttachedPolicies', GroupName=gn)]
            inline += [('group {} inline {}'.format(gn, p),
                        self._call('get_group_policy', GroupName=gn, PolicyName=p)['PolicyDocument'])
                       for p in self._pages('list_group_policies', 'PolicyNames', GroupName=gn)]
        return list(dict.fromkeys(arns)), inline

    def _judgeManaged(self, arn):
        name = arn.rsplit('/', 1)[-1]
        awsManaged = ':iam::aws:policy/' in arn
        label = '{} ({})'.format(name, 'AWS managed' if awsManaged else 'customer managed')
        self.result['policies'].append(name)
        if awsManaged:
            if name in OK_MANAGED:
                return
            if name in FLAGGED_MANAGED:
                self.result['over'].append('{}: {}'.format(label, FLAGGED_MANAGED[name]))
                return
            if name.endswith('FullAccess'):
                self.result['over'].append('{}: full access to a service'.format(label))
                return
        pol = self._call('get_policy', PolicyArn=arn)['Policy']
        ver = self._call('get_policy_version', PolicyArn=arn, VersionId=pol['DefaultVersionId'])
        self._judgeDoc(label, (ver.get('PolicyVersion') or {}).get('Document'))

    def _judgeDoc(self, label, raw):
        try:
            doc = _doc(raw)
        except ValueError:
            return
        writes, data, notAction = [], [], False
        for st in _asList(doc.get('Statement')):
            if not isinstance(st, dict) or st.get('Effect') != 'Allow':
                continue
            if 'NotAction' in st:
                notAction = True
                continue
            acts = [a for a in _asList(st.get('Action')) if isinstance(a, str)]
            res = [x for x in _asList(st.get('Resource')) if isinstance(x, str)]
            self.allowedGrants.append((acts, res))
            for a in acts:
                kind = self._classify(a, res)
                if kind == 'write' and a not in writes:
                    writes.append(a)
                elif kind == 'data' and a not in data:
                    data.append(a)
        if notAction:
            self.result['over'].append('{}: Allow with NotAction (allows every action not listed)'.format(label))
        if writes:
            self.result['over'].append('{}: allows writes: {}'.format(label, self._examples(writes)))
        if data:
            self.result['over'].append('{}: can read data: {}'.format(label, self._examples(data)))

    def _classify(self, action, resources):
        """'write', 'data' or '' (fine for a scan role)."""
        if action in ALLOWED_WRITES or action in self.exempt:
            return ''
        if action in SCOPED_WRITES and resources and '*' not in resources:
            return ''
        if action == '*' or action.endswith(':*'):
            return 'write'   # every action of a service also matches its data reads
        if _isDataRead(action):
            scoped = ips.SCOPED_READS.get(action)
            return '' if scoped and resources and all(x == scoped for x in resources) else 'data'
        if action in self.extra or any(ips.matches(action, self.managedActions[n]) for n in ips.MANAGED):
            return ''
        return '' if _isRead(action) else 'write'

    @staticmethod
    def _examples(items):
        more = len(items) - MAX_EXAMPLES
        return ', '.join(items[:MAX_EXAMPLES]) + (' (+{} more)'.format(more) if more > 0 else '')

    # ------------------------------------------------------------ missing
    def neededActions(self):
        """{action: [boto3 services]} the scan calls that need an IAM permission and
        that the recommended role grants on any resource."""
        scopedOnly = set()
        for st in ips.load(ips.EXTRA_FILE)['Statement']:
            if st.get('Resource') != '*':
                scopedOnly.update(_asList(st['Action']))
        skip = ips.NO_AUTH | set(ips.NON_READ) | set(ips.HELD_BACK) | self.exempt | scopedOnly
        out = {}
        for svc, methods in ips.load(ips.MAP_FILE)['map'].items():
            for acts in methods.values():
                for a in acts:
                    if a not in skip:
                        out.setdefault(a, set()).add(svc)
        return {a: sorted(s) for a, s in out.items()}

    def _missing(self, managedArns):
        names = {a.rsplit('/', 1)[-1] for a in managedArns if ':iam::aws:policy/' in a}
        if 'AdministratorAccess' in names:
            self.result['missingChecked'] = True
            return
        needed = self.neededActions()
        todo = []
        for a in sorted(needed):
            if any(ips.matches(a, self.managedActions[n]) for n in ips.MANAGED if n in names):
                continue
            if any('*' in res and ips.matches(a, acts) for acts, res in self.allowedGrants):
                continue
            todo.append(a)
        if not todo:
            self.result['missingChecked'] = True
            return
        # The simulator needs the role ARN with its path; GetCallerIdentity drops it.
        try:
            if self.kind == 'role':
                src = self._call('get_role', RoleName=self.name)['Role']['Arn']
            else:
                src = self.arn
            denied = []
            for i in range(0, len(todo), SIM_BATCH):
                for ev in self._pages('simulate_principal_policy', 'EvaluationResults',
                                      PolicySourceArn=src, ActionNames=todo[i:i + SIM_BATCH]):
                    if ev.get('EvalDecision') != 'allowed':
                        denied.append(ev.get('EvalActionName'))
        except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError, _OutOfTime, KeyError):
            return  # simulator not allowed, or out of time: skip quietly
        self.result['missingChecked'] = True
        self.result['missing'] = {a: needed[a] for a in denied if a in needed}


def missingLines(missing, limit=8):
    """'service: Action, Action' lines, grouped by IAM prefix."""
    byPrefix = {}
    for a in sorted(missing):
        p, _, n = a.partition(':')
        byPrefix.setdefault(p, []).append(n)
    lines = ['{}: {}'.format(p, ScanRoleCheck._examples(ns)) for p, ns in sorted(byPrefix.items())]
    if len(lines) > limit:
        lines = lines[:limit] + ['... and {} more services'.format(len(lines) - limit)]
    return lines


def consoleBlock(r):
    """Lines to print at scan start."""
    head = 'Scan role check ({}, {}s)'.format(r['arn'] or 'unknown identity', r['seconds'])
    if not r['over'] and not r['missing']:
        if r['error']:
            return ['[info] {}: skipped, {}'.format(head, r['error'])]
        return ['[info] {}: OK'.format(head)]
    out = ['\033[1;41m__!! WARNING !!__\033[0m ' + head]
    if r['over']:
        out.append('  Over-permissive: this identity can do more than the scan needs.')
        out += ['    - ' + x for x in r['over']]
    if r['missing']:
        out.append('  May be missing {} permission(s); checks that need them will be skipped:'.format(len(r['missing'])))
        out += ['    - ' + x for x in missingLines(r['missing'])]
    if r['error']:
        out.append('  Check incomplete: ' + r['error'])
    out.append('  Recommended: ' + RECOMMENDED)
    out.append('  The scan goes on. To turn this check off: --skip-role-check 1')
    return out


def runCheck(ssBoto, stsInfo):
    """Run the check and print its block. Returns the result dict, or None on any failure."""
    try:
        r = ScanRoleCheck(ssBoto, stsInfo).run()
        print('\n'.join(consoleBlock(r)))
        return r
    except Exception as e:  # never break the scan
        print('[info] Scan role check skipped ({})'.format(type(e).__name__))
        return None
