"""Prowler gap (L7): Network Firewall deletion protection, multi-AZ and
policy-without-rule-groups checks. Flagged + clean case per rule, driven
directly on NetworkfirewallFirewall with describe_firewall /
describe_firewall_policy response shapes."""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from services.networkfirewall.drivers.NetworkfirewallFirewall import NetworkfirewallFirewall  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

RG = 'arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/rg'


def fw(policy=None, **firewall):
    f = {'FirewallName': 'fw1', 'VpcId': 'vpc-1',
         'FirewallPolicyArn': 'arn:aws:network-firewall:us-east-1:111122223333:firewall-policy/p',
         'SubnetMappings': [{'SubnetId': 'subnet-a'}]}
    f.update(firewall)
    return {'FirewallName': 'fw1', 'FirewallArn': 'arn:aws:network-firewall:us-east-1:111122223333:firewall/fw1',
            'Firewall': f, 'FirewallStatus': {}, '_policy': policy or {}, '_policyError': None,
            '_logging': {}, '_loggingError': None}


def status(detail, method, key):
    d = NetworkfirewallFirewall(detail, None, None, set())
    getattr(d, method)()
    return d.results.get(key, [None])[0]


DP = ('_checkNetworkFirewallDeletionProtection', 'networkFirewallDeletionProtectionDisabled')
AZ = ('_checkNetworkFirewallMultiAz', 'networkFirewallSingleAz')
RGS = ('_checkNetworkFirewallPolicyRuleGroups', 'networkFirewallPolicyNoRuleGroups')


def test_deletion_protection():
    assert status(fw(DeleteProtection=False), *DP) == -1
    assert status(fw(), *DP) == -1
    assert status(fw(DeleteProtection=True), *DP) == 1


def test_multi_az():
    assert status(fw(), *AZ) == -1
    assert status(fw(SubnetMappings=[{'SubnetId': 'subnet-a'}, {'SubnetId': 'subnet-b'}]), *AZ) == 1


def test_multi_az_transit_gateway_uses_az_mappings():
    tgw = dict(SubnetMappings=[], VpcId=None, TransitGatewayId='tgw-1')
    assert status(fw(AvailabilityZoneMappings=[{'AvailabilityZone': 'use1-az1'}], **tgw), *AZ) == -1
    assert status(fw(AvailabilityZoneMappings=[{'AvailabilityZone': 'use1-az1'},
                                               {'AvailabilityZone': 'use1-az2'}], **tgw), *AZ) == 1


def test_policy_rule_groups():
    assert status(fw(policy={'StatelessDefaultActions': ['aws:forward_to_sfe']}), *RGS) == -1
    assert status(fw(policy={'StatefulRuleGroupReferences': [{'ResourceArn': RG}]}), *RGS) == 1
    assert status(fw(policy={'StatelessRuleGroupReferences': [{'ResourceArn': RG, 'Priority': 1}]}), *RGS) == 1


def test_unreadable_is_info():
    d = fw()
    d['_policyError'] = 'AccessDeniedException'
    assert status(d, *RGS) == 0
    assert status({'FirewallName': 'fw1', 'FirewallArn': 'a', '_error': 'AccessDeniedException'}, *DP) == 0
