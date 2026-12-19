"""Prowler gap (L7): fms_policy_compliant, with a Stubber on a real fms
client. Also checks fmsNoNetworkPolicies still reads the shared calls once."""
import os
import sys

import boto3
import pytest
from botocore.stub import Stubber

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from services.wafv2.drivers.Wafv2Fms import Wafv2Fms  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ACCT = '111122223333'
PID = '11111111-2222-3333-4444-555555555555'
MEMBER = '444455556666'
KEY = 'fmsPolicyNonCompliant'


def client():
    return boto3.client('fms', region_name='us-east-1', aws_access_key_id='testing',
                        aws_secret_access_key='testing')  # nosec - dummy, Stubber only


def status(member, compliance):
    return {'PolicyOwner': ACCT, 'PolicyId': PID, 'PolicyName': 'waf-baseline', 'MemberAccount': member,
            'EvaluationResults': [{'ComplianceStatus': compliance, 'ViolatorCount': 1}]}


def driver(statuses, admin=ACCT, policies=True):
    c = client()
    st = Stubber(c)
    st.add_response('get_admin_account', {'AdminAccount': admin, 'RoleStatus': 'READY'})
    plist = [{'PolicyId': PID, 'PolicyName': 'waf-baseline', 'SecurityServiceType': 'WAFV2'}] if policies else []
    if admin == ACCT:
        st.add_response('list_policies', {'PolicyList': plist})
        if plist:
            st.add_response('list_compliance_status', {'PolicyComplianceStatusList': statuses}, {'PolicyId': PID})
    st.activate()
    return Wafv2Fms(c, 'us-east-1', ACCT), st


def test_non_compliant_member_flagged():
    d, st = driver([status(ACCT, 'COMPLIANT'), status(MEMBER, 'NON_COMPLIANT')])
    d._checkFmsPolicyNonCompliant()
    st.assert_no_pending_responses()
    r = d.results[KEY]
    assert r[0] == -1 and MEMBER in r[1]


def test_all_compliant_passes_and_shared_calls_read_once():
    d, st = driver([status(ACCT, 'COMPLIANT'), status(MEMBER, 'COMPLIANT')])
    d._checkFmsPolicyNonCompliant()
    d._checkFmsNoNetworkPolicies()   # reuses get_admin_account / list_policies
    st.assert_no_pending_responses()
    assert d.results[KEY][0] == 1
    assert d.results['fmsNoNetworkPolicies'][0] == 1


def test_not_admin_or_no_policy_not_judged():
    d, _ = driver([], admin=MEMBER)
    d._checkFmsPolicyNonCompliant()
    assert KEY not in d.results
    d, _ = driver([], policies=False)
    d._checkFmsPolicyNonCompliant()
    assert KEY not in d.results
