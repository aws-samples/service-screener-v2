#!/usr/bin/env python3
"""Keep the scanner's IAM policy in sync with the AWS calls it makes.

The recommended scanning role is the AWS managed SecurityAudit and
ViewOnlyAccess policies plus one small inline policy,
docs/iam/ServiceScreenerExtraRead.json, for the read calls those two do not
cover. This script finds every boto3 call in the scanner code and checks that
each one is allowed by that set.

  python3 scripts/iam_policy_sync.py               # check, exit 1 on a gap
  python3 scripts/iam_policy_sync.py --csv out.csv # also write the call list
  python3 scripts/iam_policy_sync.py --refresh-map # update the action map
  python3 scripts/iam_policy_sync.py --refresh-managed

How it finds calls: it parses the scanner code (no import, no AWS call) and
collects every method name called on an object and every string literal.
A name counts as a boto3 call when it is an operation of a service the code
names as a string ('ec2', 's3', ...). When several services have the same
operation, it picks the services named in the same service folder
(services/<name>/) or file; with none there, it takes all of them.

How it maps calls to IAM actions: docs/iam/action-map.json, made from the
AWS Service Authorization Reference (servicereference.us-east-1.amazonaws.com),
which lists the IAM actions each boto3 method needs. --refresh-map rebuilds
it (needs internet). A call that is not in the map fails the check.

docs/iam/managed-policies.json is a dated copy of the actions in
SecurityAudit and ViewOnlyAccess; --refresh-managed updates it from the
AWS Managed Policy Reference pages.
"""
import argparse
import ast
import csv
import fnmatch
import functools
import html
import json
import os
import re
import sys
import urllib.request
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, 'docs', 'iam')
MAP_FILE = os.path.join(DATA, 'action-map.json')
MANAGED_FILE = os.path.join(DATA, 'managed-policies.json')
EXTRA_FILE = os.path.join(DATA, 'ServiceScreenerExtraRead.json')

# Scanner code: what main.py runs. Tests, simulations (they create test
# resources on purpose), use-case tools and setup scripts are not scanned.
SCAN = ['main.py', 'Screener.py', 'run_check.py', 'constants.py', 'services', 'utils', 'frameworks']
SKIP_DIRS = {'tests', 'simulation', '__pycache__', 'node_modules'}

MANAGED = ('SecurityAudit', 'ViewOnlyAccess')
SREF = 'https://servicereference.us-east-1.amazonaws.com/'
MPREF = 'https://docs.aws.amazon.com/aws-managed-policy/latest/reference/{}.html'

# Calls that are not reads. The role templates grant them in their own,
# scoped statements, so they stay out of the read-only inline policy.
NON_READ = {
    'cloudformation:CreateStack': 'empty ssv2-* marker stack (utils/CfnTrail.py), scoped to ssv2-*',
    'cloudformation:DeleteStack': 'empty ssv2-* marker stack (utils/CfnTrail.py), scoped to ssv2-*',
    'iam:SetSecurityTokenServicePreferences': 'cross-account runs only, on the scanning account',
    'sts:AssumeRole': 'cross-account runs only, on the scanning account',
}
# Need no IAM permission.
NO_AUTH = {'sts:GetCallerIdentity'}

# Reads the scanner makes that are not granted, on purpose: they can return
# data or secrets, not just settings. Without them the check that uses one
# answers 'Unable to evaluate' or is skipped; the scan itself goes on.
# docs/iam/ServiceScreenerOptionalDataRead.json lists them for users who opt in.
OPTIONAL_DATA_FILE = os.path.join(DATA, 'ServiceScreenerOptionalDataRead.json')
HELD_BACK = {
    'logs:StartQuery': 'log contents; Lambda memory check reads REPORT lines',
    'logs:GetQueryResults': 'log contents; Lambda memory check reads REPORT lines',
    'glue:GetConnections': 'can return connection passwords; the scanner sends HidePassword=True, '
                           'but IAM cannot enforce that',
    'ssm:GetMaintenanceWindowTask': 'can return task parameter values; the automated patching '
                                    'check reads the Operation parameter',
}

# Opt-in features that write, with their own documented policy.
OPTIONAL = {
    os.path.join('frameworks', 'helper', 'WATools.py'): 'ServiceScreenerWAToolSync.json',
    os.path.join('frameworks', 'WAFS2027', 'WATools2027.py'): 'ServiceScreenerWAToolSync.json',
}

# Names that match a boto3 method but are called on something else here.
NOT_BOTO3 = {
    'get_session': 'botocore.session.get_session()',
    'search': 're.search()',
}

# Words in client variable names (self.cwClient) that point to a service.
# Used only to choose between services that share a method name.
CLIENT_ALIASES = {
    'accessanalyzer': {'aa', 'analyzer'}, 'acm-pca': {'pca'}, 'apigateway': {'apigw', 'api'},
    'application-autoscaling': {'aas', 'scaling'}, 'application-signals': {'signals'},
    'arc-region-switch': {'switch', 'rs'}, 'autoscaling': {'asg'}, 'bedrock-agent': {'agent'},
    'bedrock-agentcore-control': {'agentcore'}, 'budgets': {'budget'},
    'cloudformation': {'cf', 'cfn'}, 'cloudtrail': {'ct', 'trail'}, 'cloudwatch': {'cw'},
    'codeartifact': {'ca'}, 'codebuild': {'cb'}, 'codecommit': {'cc'}, 'codedeploy': {'cd'},
    'codepipeline': {'cp'}, 'codestar-notifications': {'csn'}, 'cognito-identity': {'identity'},
    'cognito-idp': {'cognito', 'idp'}, 'compute-optimizer': {'comp', 'opt'}, 'config': {'cfg'},
    'dynamodb': {'ddb', 'dynamo'}, 'elasticbeanstalk': {'eb'}, 'elbv2': {'elb'}, 'elb': {'classic'},
    'events': {'ev', 'eb'}, 'guardduty': {'gd'}, 'imagebuilder': {'ib'},
    'inspector2': {'ins', 'inspector'}, 'lakeformation': {'lf'}, 'logs': {'log'},
    'network-firewall': {'nfw'}, 'observabilityadmin': {'oa'}, 'organizations': {'org'},
    'resiliencehub': {'rh'}, 'route53-recovery-control-config': {'rc'},
    'route53domains': {'domains'}, 'route53resolver': {'resolver'},
    's3control': {'control', 'mrap'}, 'secretsmanager': {'secrets', 'sm'}, 'securityhub': {'sh'},
    'service-quotas': {'quota', 'quotas', 'sq'}, 'ssm-quicksetup': {'quick', 'setup'},
    'stepfunctions': {'sfn'}, 'trustedadvisor': {'ta'}, 'verifiedpermissions': {'avp'},
    'vpc-lattice': {'lattice'}, 'wafv2': {'waf'}, 'wellarchitected': {'wa'},
    'redshift': {'rs'}, 'cost-optimization-hub': {'coh'},
}

# Calls whose client the variable name does not show, read from the code.
CALL_OWNER = {
    (os.path.join('services', 'iam', 'drivers', 'IamAccount.py'), 'list_projects'): 'codebuild',
    (os.path.join('services', 'iam', 'drivers', 'IamOrgData.py'), 'list_tags_for_resource'): 'organizations',
    (os.path.join('utils', 'CustomPage', 'Pages', 'COH', 'sources', 'cost_optimization_hub_client.py'),
     'list_recommendations'): 'cost-optimization-hub',
    (os.path.join('utils', 'CustomPage', 'Pages', 'COH', 'sources', 'cost_optimization_hub_client.py'),
     'get_recommendation'): 'cost-optimization-hub',
}

# Helpers that take a method name only as a label for an error message.
LABEL_FUNCS = {'_logClientError', '_logACClientError'}

# The inline policy must never allow these: they read customer data, not
# configuration. A check that needs one must be discussed first.
DATA_READS = [
    's3:GetObject*', 's3:GetObjectVersion*',
    'dynamodb:GetItem', 'dynamodb:BatchGetItem', 'dynamodb:Scan', 'dynamodb:Query',
    'dynamodb:GetRecords', 'dynamodb:ExecuteStatement', 'dynamodb:PartiQLSelect',
    'secretsmanager:GetSecretValue', 'secretsmanager:BatchGetSecretValue',
    'ssm:GetParameter', 'ssm:GetParameters', 'ssm:GetParametersByPath', 'ssm:GetParameterHistory',
    'kms:Decrypt', 'kms:GenerateDataKey*',
    'sqs:ReceiveMessage', 'kinesis:GetRecords', 'logs:GetLogEvents', 'logs:FilterLogEvents',
    'logs:StartQuery', 'athena:GetQueryResults', 'glacier:GetJobOutput',
    'lambda:GetFunction', 'codecommit:GetFile', 'codecommit:GetBlob',
    'ecr:GetDownloadUrlForLayer', 'ecr:BatchGetImage', 'glue:GetConnections',
]

# Data reads the inline policy may grant, but only on this resource: AWS
# public parameters (ECS agent version, EKS AMI release, Compute Optimizer
# regions). Customer parameters stay denied.
SCOPED_READS = {
    'ssm:GetParameter': 'arn:aws:ssm:*::parameter/aws/service/*',
    'ssm:GetParametersByPath': 'arn:aws:ssm:*::parameter/aws/service/*',
}


# ---------------------------------------------------------------- code scan

def iterFiles():
    for entry in SCAN:
        path = os.path.join(ROOT, entry)
        if os.path.isfile(path):
            yield path
            continue
        for d, dirs, files in os.walk(path):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
            for f in sorted(files):
                if f.endswith('.py') and not f.startswith('test_') and not f.endswith('_test.py'):
                    yield os.path.join(d, f)


def fileFacts(path):
    """Method names called on objects, and string literals, in one file."""
    with open(path, encoding='utf-8') as fh:
        tree = ast.parse(fh.read(), filename=path)
    calls, strings, labels = {}, set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = getattr(node.func, 'attr', getattr(node.func, 'id', ''))
            if func in LABEL_FUNCS:
                labels.update(a.value for a in node.args if isinstance(a, ast.Constant))
                continue
            if isinstance(node.func, ast.Attribute):
                # self.ec2Client.describe_x() -> hint 'self.ec2Client'
                calls.setdefault(node.func.attr, set()).add(ast.unparse(node.func.value))
            for arg in node.args:
                # Method names passed as text, e.g. get_paginator('list_x')
                # or _pages(client, 'list_x'); the call text is the hint.
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and '_' in arg.value:
                    calls.setdefault(arg.value, set()).add(ast.unparse(node))
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 80:
            strings.add(node.value)
    # Other text with '_' (tables of ('ec2', 'describe_x') probes); text
    # without '_' ('scan', 'search') is nearly always a word, not a method.
    for s in strings - labels:
        if '_' in s and s not in calls:
            calls[s] = {''}
    return calls, strings


def scopeOf(rel):
    """Files that share clients: one folder under services/, utils/ or frameworks/."""
    parts = rel.split(os.sep)
    if len(parts) > 2:
        return os.sep.join(parts[:2])
    return rel


def botoServiceOps(names):
    """{service: set(boto3 method names)} from the installed botocore models."""
    import botocore.session
    from botocore import xform_name
    sess = botocore.session.get_session()
    available = set(sess.get_available_services())
    out = {}
    for svc in sorted(names & available):
        model = sess.get_service_model(svc)
        out[svc] = {xform_name(op) for op in model.operation_names}
    return out


def findCalls():
    """[(service, method, relfile, how)] for every boto3 call found."""
    facts = {}
    for path in iterFiles():
        rel = os.path.relpath(path, ROOT)
        facts[rel] = fileFacts(path)
    allStrings = set().union(*(s for _, s in facts.values()))
    ops = botoServiceOps(allStrings)
    scopeSvcs = {}
    for rel, (_, strings) in facts.items():
        scopeSvcs.setdefault(scopeOf(rel), set()).update(strings & set(ops))
    found = set()
    for rel, (calls, strings) in sorted(facts.items()):
        local = scopeSvcs[scopeOf(rel)] | (strings & set(ops))
        for name, hints in sorted(calls.items()):
            if name in NOT_BOTO3:
                continue
            cands = sorted(s for s in ops if name in ops[s])
            if not cands:
                continue
            near = [s for s in cands if s in local]
            how = 'same folder' if near else 'any service'
            near = near or cands
            for hint in hints:
                # 'self.cwLogClient' -> {'self', 'cw', 'log', 'client'}
                words = {w.lower() for w in re.findall(r'[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])', hint)}
                named = [s for s in near if aliases(s) & words]
                pick = [CALL_OWNER[(rel, name)]] if (rel, name) in CALL_OWNER else (named or near)
                tag = how + (' (several, all kept)' if len(pick) > 1 else '')
                found.update((s, name, rel, tag) for s in pick)
    return sorted(found)


def aliases(svc):
    return {svc.replace('-', '')} | CLIENT_ALIASES.get(svc, set())


# ---------------------------------------------------------------- data

def load(path):
    with open(path, encoding='utf-8') as fh:
        return json.load(fh)


def save(path, obj):
    with open(path, 'w', encoding='utf-8') as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write('\n')


def extraActions(path=EXTRA_FILE):
    doc = load(path)
    acts = []
    for st in doc['Statement']:
        if st.get('Effect') != 'Allow' or 'NotAction' in st:
            raise ValueError('{}: only Allow statements with Action'.format(path))
        a = st['Action']
        acts += a if isinstance(a, list) else [a]
    return acts


def dataReadProblems(path=EXTRA_FILE):
    """A data read in the inline policy is allowed only as a SCOPED_READS statement."""
    out = []
    for st in load(path)['Statement']:
        acts = st['Action'] if isinstance(st['Action'], list) else [st['Action']]
        for act in acts:
            if not matches(act, DATA_READS):
                continue
            if act in SCOPED_READS and st.get('Resource') == SCOPED_READS[act]:
                continue
            out.append('{} reads customer data; it must not be in the inline policy'
                       '{}'.format(act, ' except on ' + SCOPED_READS[act] if act in SCOPED_READS else ''))
    return out


@functools.lru_cache(maxsize=None)
def _pattern(p):
    # fnmatch caches only 256 compiled patterns on Python 3.10 (3.12 caches 32,768); SecurityAudit has
    # about 1,500, so fnmatchcase recompiled each one on every call (37 s, not 0.2 s).
    return re.compile(fnmatch.translate(p.lower())).match


def matches(action, patterns):
    a = action.lower()
    return any(_pattern(p)(a) for p in patterns)


def coverage(action, managed, extra, optional):
    """Name of what allows action, or '' when nothing does."""
    if action in NO_AUTH:
        return 'no permission needed'
    if action in NON_READ:
        return 'template statement'
    for name in MANAGED:
        if matches(action, managed[name]['actions']):
            return name
    if action in extra:
        return 'inline'
    if action in HELD_BACK:
        return 'held back'
    for fname, acts in optional.items():
        if action in acts:
            return 'optional ' + fname
    return ''


def check(found, csvPath=None):
    amap = load(MAP_FILE)['map']
    managed = load(MANAGED_FILE)
    extra = set(extraActions())
    optional = {f: set(extraActions(os.path.join(DATA, f))) for f in set(OPTIONAL.values())}
    problems, rows, needed, optNeeded = [], {}, set(), set()
    for svc, method, rel, how in found:
        acts = amap.get(svc, {}).get(method)
        if acts is None:
            problems.append('{}.{} ({}) is not in docs/iam/action-map.json; run --refresh-map'.format(svc, method, rel))
            continue
        for act in acts:
            (optNeeded if rel in OPTIONAL else needed).add(act)
            row = rows.setdefault(act, {'action': act, 'calls': set(), 'files': set(), 'how': set()})
            row['calls'].add('{}.{}'.format(svc, method))
            row['files'].add(rel)
            row['how'].add(how)
    for act in sorted(needed | optNeeded):
        # An optional feature's call must not lean on the scan role's inline policy.
        cov = coverage(act, managed, extra if act in needed else set(), optional)
        rows[act]['covered'] = cov
        if not cov:
            problems.append('{} (from {}) is in neither SecurityAudit, ViewOnlyAccess nor {}'.format(
                act, ', '.join(sorted(rows[act]['calls'])), os.path.relpath(EXTRA_FILE, ROOT)))
    for fname, acts in sorted(optional.items()):
        for act in sorted(acts - optNeeded):
            problems.append('{} is in {} but no call of that feature needs it'.format(act, fname))
    problems += dataReadProblems()
    if set(extraActions(OPTIONAL_DATA_FILE)) != set(HELD_BACK):
        problems.append('{} must list exactly the HELD_BACK actions'.format(os.path.relpath(OPTIONAL_DATA_FILE, ROOT)))
    for act in sorted(extra):
        if '*' in act:
            problems.append('{}: list actions one by one in the inline policy'.format(act))
        elif any(matches(act, managed[n]['actions']) for n in MANAGED):
            problems.append('{} is already in SecurityAudit or ViewOnlyAccess; remove it from the inline policy'.format(act))
        elif act not in needed:
            problems.append('{} is in the inline policy but no scanner call needs it'.format(act))
    if csvPath:
        with open(csvPath, 'w', newline='', encoding='utf-8') as fh:
            w = csv.writer(fh)
            w.writerow(['action', 'boto3_calls', 'used_in_files', 'service_match', 'covered_by'])
            for act in sorted(rows):
                r = rows[act]
                w.writerow([act, ' '.join(sorted(r['calls'])), ' '.join(sorted(r['files'])),
                            '/'.join(sorted(r['how'])), r.get('covered', '')])
    return problems, rows


# ---------------------------------------------------------------- refresh

def fetch(url):
    if not url.startswith('https://'):
        raise ValueError(url)
    with urllib.request.urlopen(url, timeout=60) as resp:  # nosec B310 - fixed https AWS URLs
        return resp.read().decode('utf-8')


def refreshMap(found, srefDir=None):
    """Rebuild action-map.json for the calls found, from the service reference."""
    if srefDir:
        docs = [load(os.path.join(srefDir, f)) for f in sorted(os.listdir(srefDir))
                if f.endswith('.json') and f != 'index.json']
    else:
        docs = [json.loads(fetch(x['url'])) for x in json.loads(fetch(SREF))]
    bySdk, prefix = {}, {}
    for d in docs:
        for op in d.get('Operations', []):
            for sdk in op.get('SDK', []):
                if sdk.get('Package') == 'Boto3':
                    prefix.setdefault(sdk['Name'], d['Name'])
    for d in docs:
        for op in d.get('Operations', []):
            auth = op.get('AuthorizedActions', [])
            # The reference also lists actions that only apply in some cases
            # (session tags, bearer tokens, s3express buckets, ...). When an
            # action has the operation's own name, that is the one needed.
            # Otherwise prefer the actions of the service itself.
            same = [a for a in auth if a['Service'] == d['Name']]
            own = [a for a in auth if a['Name'].lower() == op['Name'].lower()]
            pick = [a for a in own if a in same] or own or same or auth
            acts = ['{}:{}'.format(a['Service'], a['Name']) for a in pick]
            for sdk in op.get('SDK', []):
                if sdk.get('Package') == 'Boto3':
                    bySdk.setdefault(sdk['Name'], {}).setdefault(sdk['Method'], set()).update(acts)
    amap, guessed = {}, set()
    for svc, method, rel, _ in found:
        acts = bySdk.get(svc, {}).get(method)
        if not acts:
            # Newer than the reference: assume <prefix>:<OperationName>.
            acts = ['{}:{}'.format(prefix.get(svc, svc), opName(svc, method))]
            guessed.add('{}.{}'.format(svc, method))
        amap.setdefault(svc, {})[method] = sorted(acts)
    save(MAP_FILE, {'source': SREF, 'retrieved': date.today().isoformat(),
                    'guessed': sorted(guessed), 'map': amap})
    return sorted(guessed)


def opName(svc, method):
    import botocore.session
    from botocore import xform_name
    model = botocore.session.get_session().get_service_model(svc)
    return next(op for op in model.operation_names if xform_name(op) == method)


def refreshManaged():
    out = {'source': MPREF.format('<name>'), 'retrieved': date.today().isoformat()}
    for name in MANAGED:
        page = fetch(MPREF.format(name))
        body = page[page.find(name + '-json'):]
        pre = re.search(r'<pre[^>]*>(.*?)</pre>', body, re.S).group(1)
        doc = json.loads(html.unescape(re.sub(r'<[^>]+>', '', pre)))
        acts = set()
        for st in doc['Statement']:
            if st.get('Effect') != 'Allow' or 'NotAction' in st:
                raise ValueError('unexpected statement in ' + name)
            a = st['Action']
            acts.update(a if isinstance(a, list) else [a])
        ver = re.search(r'Policy version:?</b>\s*(v\d+)', page)
        edited = re.search(r'Edited time:?</b>\s*([^<]+)', page)
        out[name] = {'version': ver.group(1) if ver else '',
                     'edited': edited.group(1).strip() if edited else '',
                     'actions': sorted(acts)}
    save(MANAGED_FILE, out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--csv', help='write every needed action and what covers it')
    ap.add_argument('--refresh-map', action='store_true', help='rebuild docs/iam/action-map.json')
    ap.add_argument('--sref-dir', help='local copy of the service reference JSON files')
    ap.add_argument('--refresh-managed', action='store_true', help='rebuild docs/iam/managed-policies.json')
    args = ap.parse_args(argv)
    found = findCalls()
    if args.refresh_managed:
        refreshManaged()
    if args.refresh_map:
        for m in refreshMap(found, args.sref_dir):
            print('not in the service reference, action name guessed:', m)
    problems, rows = check(found, args.csv)
    for p in problems:
        print('FAIL:', p)
    print('{} actions needed, {} in the inline policy, {} problems'.format(
        len(rows), len(extraActions()), len(problems)))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
