"""Cost Explorer (boto3 'ce') calls: each request costs USD 0.01.

A scan sends each Cost Explorer query once per account: call() keeps the
answer (or the error) in this process, so a service that runs in every
region reuses the first region's result. --skip-cost-explorer 1 turns all
Cost Explorer reads off; enabled() is the switch each caller checks.
docs/COST.md lists every call.
"""
import json
import threading

import botocore.exceptions

from utils.Config import Config
from utils.RunOptions import isTrue

PRICE_PER_CALL = 0.01   # USD per request, https://aws.amazon.com/aws-cost-management/pricing/
MAX_PAGES = 5           # shortcut: get_cost_and_usage stops after 5 pages; raise it if charts miss groups

# Requests per account when the service (or the COH custom page) is scanned.
# Keep in step with docs/COST.md and tests/test_cost_explorer_calls.py.
CALLS_PER_ACCOUNT = {
    'ec2': 3,   # instance family chart, RI and Savings Plans purchase recommendations
    'rds': 4,   # cost by service, instance type, engine and deployment option
    'iam': 1,   # costAllocationTagsNotActivated: list_cost_allocation_tags
}
COH_CALLS = 1   # COH page: EC2 rightsizing recommendations

_lock = threading.Lock()
_cache = {}


def enabled():
    return not isTrue((Config.get('_SS_PARAMS', {}) or {}).get('skip_cost_explorer'))


def reset():
    with _lock:
        _cache.clear()


def _account():
    return str((Config.get('stsInfo', {}) or {}).get('Account') or 'default')


def call(client, api, **kwargs):
    """client.<api>(**kwargs), sent at most once per account in this process.

    A ClientError is kept too and raised again, so a denied query is not
    retried in every region. A transient error (throttling, 5xx) is raised
    but not kept, so the next region asks again, as each region did before.
    """
    # Lazy: services.Evaluator imports the custom pages, which import this module.
    from services.Evaluator import _isTransient
    key = (_account(), api, json.dumps(kwargs, sort_keys=True, default=str))
    with _lock:
        if key not in _cache:
            try:
                _cache[key] = (True, getattr(client, api)(**kwargs))
            except botocore.exceptions.ClientError as e:
                # LimitExceededException is Cost Explorer's rate-limit error.
                if _isTransient(e) or e.response.get('Error', {}).get('Code') == 'LimitExceededException':
                    raise
                # Keep only the response: a kept exception holds its traceback,
                # whose frames hold the calling Service, and Service.__del__
                # (which fills the charts) would then never run in time.
                _cache[key] = (False, (e.response, e.operation_name))
        ok, value = _cache[key]
    if ok:
        return value
    raise botocore.exceptions.ClientError(*value)


def costAndUsage(client, **kwargs):
    """get_cost_and_usage with its pages merged into one ResultsByTime list."""
    periods = {}
    token = None
    for _ in range(MAX_PAGES):
        args = dict(kwargs, NextPageToken=token) if token else kwargs
        resp = call(client, 'get_cost_and_usage', **args)
        for item in resp.get('ResultsByTime', []):
            start = item.get('TimePeriod', {}).get('Start')
            if start in periods:
                periods[start]['Groups'] = periods[start].get('Groups', []) + item.get('Groups', [])
            else:
                periods[start] = dict(item, Groups=list(item.get('Groups', [])))
        token = resp.get('NextPageToken')
        if not token:
            break
    return {'ResultsByTime': list(periods.values())}


def estimate(services, customPages):
    """Requests one account's scan sends."""
    names = {s.split('::')[0].strip().lower() for s in services}
    n = sum(c for s, c in CALLS_PER_ACCOUNT.items() if s in names)
    return n + (COH_CALLS if customPages else 0)


def startLine(services, customPages):
    """The scan-start notice, or None when no Cost Explorer call will run."""
    if not enabled():
        return "Cost Explorer: skipped (--skip-cost-explorer), no Cost Explorer charges"
    n = estimate(services, customPages)
    if n == 0:
        return None
    return ("Cost Explorer: ~{} calls for this account, about ${:.2f} (USD {} per call). "
            "Skip with --skip-cost-explorer 1".format(n, n * PRICE_PER_CALL, PRICE_PER_CALL))
