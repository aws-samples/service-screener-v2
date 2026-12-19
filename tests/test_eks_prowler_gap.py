"""EKS rules ported from Prowler (lane L6). No network."""
import json
import os
import sys
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.eks.drivers.EksCommon import EksCommon  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_scan():
    Config.init()
    yield
    Config.init()


def _info(**kw):
    i = {'name': 'c1', 'arn': 'arn:aws:eks:us-east-1:111122223333:cluster/c1',
         'resourcesVpcConfig': {'clusterSecurityGroupId': 'sg-1', 'subnetIds': []}}
    i.update(kw)
    return i


def _driver(info, eks=None):
    eks = eks or MagicMock()
    return EksCommon('c1', info, eks, MagicMock(), MagicMock())


# ---- eksDeletionProtectionDisabled ----
def test_deletion_protection_off_flagged():
    d = _driver(_info(deletionProtection=False))
    d._checkDeletionProtection()
    assert d.results['eksDeletionProtectionDisabled'][0] == -1


def test_deletion_protection_on_clean():
    d = _driver(_info(deletionProtection=True))
    d._checkDeletionProtection()
    assert d.results['eksDeletionProtectionDisabled'][0] == 1


def test_deletion_protection_field_missing_not_evaluated():
    d = _driver(_info())
    d._checkDeletionProtection()
    assert 'eksDeletionProtectionDisabled' not in d.results


# ---- eksNoClusterSecurityGroup ----
def test_no_cluster_sg_flagged():
    d = _driver(_info(resourcesVpcConfig={'subnetIds': []}))
    d._checkClusterSecurityGroupMissing()
    assert d.results['eksNoClusterSecurityGroup'][0] == -1


def test_cluster_sg_clean():
    d = _driver(_info())
    d._checkClusterSecurityGroupMissing()
    assert 'eksNoClusterSecurityGroup' not in d.results


# ---- eksVpcCniNetworkPolicyDisabled ----
def _eks(addons, config=None, describe_error=False):
    eks = MagicMock()
    eks.list_addons.return_value = {'addons': addons}
    if describe_error:
        eks.describe_addon.side_effect = botocore.exceptions.ClientError(
            {'Error': {'Code': 'AccessDeniedException'}}, 'DescribeAddon')
    else:
        addon = {'addonName': 'vpc-cni'}
        if config is not None:
            addon['configurationValues'] = config
        eks.describe_addon.return_value = {'addon': addon}
    return eks


@pytest.mark.parametrize('value', ['false', False, ' FALSE '])
def test_cni_network_policy_false_flagged(value):
    d = _driver(_info(), _eks(['vpc-cni', 'coredns'], json.dumps({'enableNetworkPolicy': value})))
    d._checkVpcCniNetworkPolicy()
    assert d.results['eksVpcCniNetworkPolicyDisabled'][0] == -1


@pytest.mark.parametrize('value', ['true', True])
def test_cni_network_policy_true_clean(value):
    d = _driver(_info(), _eks(['vpc-cni'], json.dumps({'enableNetworkPolicy': value})))
    d._checkVpcCniNetworkPolicy()
    assert d.results['eksVpcCniNetworkPolicyDisabled'][0] == 1


@pytest.mark.parametrize('eks', [
    _eks(['coredns']),                           # no managed vpc-cni (Calico/Cilium/self-managed)
    _eks(['vpc-cni']),                           # no configurationValues
    _eks(['vpc-cni'], '{"env": {}}'),            # setting absent
    _eks(['vpc-cni'], 'enableNetworkPolicy: "false"'),  # YAML, not parsed
    _eks(['vpc-cni'], describe_error=True),
])
def test_cni_unknown_not_reported(eks):
    d = _driver(_info(), eks)
    d._checkVpcCniNetworkPolicy()
    assert 'eksVpcCniNetworkPolicyDisabled' not in d.results


def test_cni_no_addon_skips_describe():
    eks = _eks(['coredns'])
    _driver(_info(), eks)._checkVpcCniNetworkPolicy()
    eks.describe_addon.assert_not_called()
