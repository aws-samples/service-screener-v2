"""Cost Explorer requests cost USD 0.01 each: count them per run with a stub client.

A run sends each Cost Explorer query once per account, whatever the number of
regions (EC2 and RDS used to send theirs in every region), and none at all
with --skip-cost-explorer 1. utils/CostExplorer.py and docs/COST.md hold the
per-service numbers this file checks.
"""
import os
import sys
from collections import Counter
from unittest import mock

import botocore.exceptions
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils import CostExplorer  # noqa: E402
from utils.Config import Config  # noqa: E402
from services.ec2.Ec2 import Ec2  # noqa: E402
from services.rds.Rds import Rds  # noqa: E402
from services.iam.drivers.IamAccount import IamAccount  # noqa: E402
from utils.CustomPage.Pages.COH.COH import COH  # noqa: E402

REGIONS = ['us-east-1', 'ap-southeast-1', 'eu-west-1']
RDS_PER_RUN = CostExplorer.CALLS_PER_ACCOUNT['rds']
EC2_CHART_PER_RUN = 1


class StubCE:
    """Answers every Cost Explorer read and counts each request."""

    def __init__(self, error=None):
        self.calls = Counter()
        self.error = error

    def _hit(self, api):
        self.calls[api] += 1
        if self.error:
            # A new exception per request, as botocore raises.
            raise botocore.exceptions.ClientError(self.error.response, self.error.operation_name)

    def get_cost_and_usage(self, **kw):
        self._hit('get_cost_and_usage')
        keys = [g['Key'] for g in kw.get('GroupBy', [])]
        groups = []
        for region in REGIONS:
            first = {'INSTANCE_TYPE': 'db.r5.large', 'SERVICE': 'Amazon Relational Database Service'}.get(keys[0], keys[0].lower())
            if kw.get('Filter', {}).get('Dimensions', {}).get('Values') == ['Amazon Elastic Compute Cloud - Compute']:
                first = 'm4.large'
            groups.append({'Keys': [first, region], 'Metrics': {'UnblendedCost': {'Amount': '10.5', 'Unit': 'USD'}}})
        return {'ResultsByTime': [{'TimePeriod': {'Start': '2026-11-21', 'End': '2026-12-01'}, 'Groups': groups}]}

    def get_rightsizing_recommendation(self, **kw):
        self._hit('get_rightsizing_recommendation')
        return {'RightsizingRecommendations': []}

    def get_savings_plans_purchase_recommendation(self, **kw):
        self._hit('get_savings_plans_purchase_recommendation')
        return {'SavingsPlansPurchaseRecommendation': {}}

    def get_reservation_purchase_recommendation(self, **kw):
        self._hit('get_reservation_purchase_recommendation')
        return {'Recommendations': []}

    def get_paginator(self, name):
        stub = self

        class _P:
            def paginate(self, **kw):
                stub._hit(name)
                yield {'CostAllocationTags': [{'TagKey': 'team'}]}
        return _P()


@pytest.fixture(autouse=True)
def run(monkeypatch):
    """A fresh run: empty cache, one account, Cost Explorer on."""
    saved = {k: Config.get(k, None) for k in ('stsInfo', '_SS_PARAMS')}
    Config.set('stsInfo', {'Account': '111111111111'})
    Config.set('_SS_PARAMS', {})
    CostExplorer.reset()
    yield
    CostExplorer.reset()
    for k, v in saved.items():
        Config.set(k, v)


def skip():
    Config.set('_SS_PARAMS', {'skip_cost_explorer': '1'})


_Ec2 = type('Ec2', (Ec2,), {'__del__': lambda self: None})
_Rds = type('Rds', (Rds,), {'__del__': lambda self: None})
_Iam = type('IamAccount', (IamAccount,), {'__del__': lambda self: None})


def ec2(region, ce):
    s = _Ec2.__new__(_Ec2)
    s.region = region
    s.ceClient = ce
    s.ec2Client = mock.Mock()
    s.ec2Client.describe_instance_types.return_value = {'InstanceTypes': [{'InstanceType': 'm4.large'}, {'InstanceType': 'm5.large'}]}
    return s


def rds(region, ce):
    s = _Rds.__new__(_Rds)
    s.region = region
    s.ceClient = ce
    s.hasCEPermission = True
    s.charts = {}
    s.setChartData = lambda data: s.charts.update(data)
    return s


def iam(ce):
    s = _Iam.__new__(_Iam)
    s.results = {}
    s.orgStateUnknown = False
    s.organizationIsEnabled = False
    s._regionalClient = lambda service, region: ce
    return s


def coh(ce):
    page = COH()
    page.coh_client.list_recommendations = lambda **kw: []
    page.cost_explorer_client._get_client = lambda region='us-east-1': ce
    page.savings_plans_client._get_client = lambda region='us-east-1': ce
    return page


def test_ec2_chart_once_per_run_for_all_regions():
    ce = StubCE()
    charts = [ec2(r, ce).getChartGenCost() for r in REGIONS]
    assert ce.calls == {'get_cost_and_usage': EC2_CHART_PER_RUN}
    assert charts == [{'[PREV GEN] m4': 10.5}] * len(REGIONS)


def test_rds_charts_four_calls_per_run_and_each_region_gets_its_own_cost():
    ce = StubCE()
    for r in REGIONS:
        s = rds(r, ce)
        s.setRDSChartData()
        assert s.charts['RDS Price'] == {'Amazon Relational Database Service': 10.5}
        assert s.charts['RDS Price per Instance Type'] == {'db.r5.large': 10.5}
    assert ce.calls == {'get_cost_and_usage': RDS_PER_RUN}


def test_rds_denied_query_is_not_retried_in_every_region():
    err = botocore.exceptions.ClientError({'Error': {'Code': 'AccessDeniedException', 'Message': 'no'}}, 'GetCostAndUsage')
    ce = StubCE(error=err)
    for r in REGIONS:
        s = rds(r, ce)
        s.setRDSChartData()
        assert s.charts == {}
        assert s.hasCEPermission is False
    assert ce.calls == {'get_cost_and_usage': 1}


def test_kept_error_does_not_keep_the_service_alive():
    """Service.__del__ fills the charts; a cached traceback would hold the
    first region's service, and its charts (EC2 Instance Utilization) would
    come out empty."""
    import gc
    import weakref
    err = botocore.exceptions.ClientError({'Error': {'Code': 'NotImplemented', 'Message': 'no'}}, 'GetCostAndUsage')
    ce = StubCE(error=err)
    s = ec2('us-east-1', ce)
    s.getChartGenCost()
    ref = weakref.ref(s)
    del s
    gc.collect()
    assert ref() is None
    with pytest.raises(botocore.exceptions.ClientError):
        CostExplorer.call(ce, 'get_cost_and_usage', Granularity='x')
    assert ce.calls['get_cost_and_usage'] == 2


def test_cost_and_usage_follows_pages_up_to_the_cap():
    client = mock.Mock()
    client.get_cost_and_usage.side_effect = lambda **kw: {
        'ResultsByTime': [{'TimePeriod': {'Start': 'a'}, 'Groups': [{'Keys': [kw.get('NextPageToken', 'p0')]}]}],
        'NextPageToken': 'p' + str(client.get_cost_and_usage.call_count)}
    resp = CostExplorer.costAndUsage(client, Granularity='MONTHLY')
    assert client.get_cost_and_usage.call_count == CostExplorer.MAX_PAGES
    assert len(resp['ResultsByTime']) == 1
    assert len(resp['ResultsByTime'][0]['Groups']) == CostExplorer.MAX_PAGES


def test_cache_is_per_account():
    ce = StubCE()
    ec2('us-east-1', ce).getChartGenCost()
    Config.set('stsInfo', {'Account': '222222222222'})
    ec2('us-east-1', ce).getChartGenCost()
    assert ce.calls['get_cost_and_usage'] == 2


def test_coh_page_sends_one_call_rightsizing_only():
    ce = StubCE()
    page = coh(ce)
    page.build()
    page.build()
    assert ce.calls == {'get_rightsizing_recommendation': CostExplorer.COH_CALLS}


def test_whole_run_stays_within_the_estimate():
    """EC2 and RDS in three regions, IAM, and the COH page: one account."""
    ce = StubCE()
    for r in REGIONS:
        ec2(r, ce).getChartGenCost()
        rds(r, ce).setRDSChartData()
    # EC2 RI and Savings Plans checks run once per account (EC2_HasRunRISP).
    from services.ec2.drivers.Ec2CostExplorerRecs import Ec2CostExplorerRecs
    recs = Ec2CostExplorerRecs(ce)
    recs._checkRIRecommendations()
    recs._checkSPRecommendations()
    i = iam(ce)
    i._checkCostAllocationTagsNotActivated()
    assert i.results['costAllocationTagsNotActivated'][0] == 1
    coh(ce).build()

    n = CostExplorer.estimate(['ec2', 'rds', 'iam', 's3'], customPages=True)
    assert n == 9
    assert sum(ce.calls.values()) == n
    assert CostExplorer.startLine(['ec2', 'rds', 'iam'], True).startswith('Cost Explorer: ~9 calls for this account, about $0.09')


def test_skip_flag_sends_no_call():
    skip()
    ce = StubCE()
    for r in REGIONS:
        assert ec2(r, ce).getChartGenCost() is None
        rds(r, ce).setRDSChartData()
    i = iam(ce)
    i._checkCostAllocationTagsNotActivated()
    # Skipped checks say so instead of passing, failing or vanishing.
    assert i.results['costAllocationTagsNotActivated'] == [0, 'Not evaluated (--skip-cost-explorer 1)']
    from services.ec2.drivers.Ec2CostExplorerRecs import Ec2CostExplorerRecs
    recs = Ec2CostExplorerRecs(ce)
    recs._checkRIRecommendations()
    recs._checkSPRecommendations()
    assert recs.results['CEReservedInstance'][0] == 0
    assert recs.results['CESavingsPlans'][0] == 0
    page = coh(ce)
    page.build()
    assert any('--skip-cost-explorer' in m for m in page.error_messages)
    assert sum(ce.calls.values()) == 0
    assert 'skipped' in CostExplorer.startLine(['ec2'], True)


def test_throttled_query_is_asked_again_in_the_next_region():
    """A throttle in the first region must not empty every later region's chart."""
    for code in ('ThrottlingException', 'LimitExceededException'):
        CostExplorer.reset()
        err = botocore.exceptions.ClientError({'Error': {'Code': code, 'Message': 'Rate exceeded'}}, 'GetCostAndUsage')
        ce = StubCE(error=err)
        assert ec2(REGIONS[0], ce).getChartGenCost() is None
        ce.error = None
        assert ec2(REGIONS[1], ce).getChartGenCost() == {'[PREV GEN] m4': 10.5}
        assert ce.calls['get_cost_and_usage'] == 2


def test_rds_each_region_reads_only_its_own_rows():
    """Region-distinct amounts: the account-wide query must split per region
    exactly as the old region-filtered query did."""
    amounts = {r: 100.0 + i for i, r in enumerate(REGIONS)}

    class RegionCE(StubCE):
        def get_cost_and_usage(self, **kw):
            self._hit('get_cost_and_usage')
            return {'ResultsByTime': [{'TimePeriod': {'Start': 's'}, 'Groups': [
                {'Keys': ['db.r5.large', r], 'Metrics': {'UnblendedCost': {'Amount': str(a)}}}
                for r, a in amounts.items()]}]}

    ce = RegionCE()
    for r in REGIONS:
        s = rds(r, ce)
        s.setRDSChartData()
        assert s.charts['RDS Price per Instance Type'] == {'db.r5.large': amounts[r]}
    assert ce.calls['get_cost_and_usage'] == RDS_PER_RUN


def test_no_line_when_no_cost_explorer_service():
    assert CostExplorer.startLine(['s3', 'lambda'], False) is None
    assert CostExplorer.estimate(['ec2::ec2InstanceIMDSv2'], False) == 3
