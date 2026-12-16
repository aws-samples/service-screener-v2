"""Lambda rules ported from Prowler (lane L6). One flagged and one clean case
per rule, plus the exceptions kept to avoid false positives. No network."""
import os
import sys
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.lambda_.drivers.LambdaCommon import LambdaCommon  # noqa: E402

ACCT = '111122223333'
OTHER = '444455556666'
REGION = 'us-east-1'
FN_ARN = f'arn:aws:lambda:{REGION}:{ACCT}:function:fn1'


@pytest.fixture(autouse=True)
def _fresh_scan():
    Config.init()
    yield
    Config.init()


def _fn(**kw):
    f = {'FunctionName': 'fn1', 'FunctionArn': FN_ARN, 'Role': f'arn:aws:iam::{ACCT}:role/r',
         'PackageType': 'Zip', 'Runtime': 'python3.12', 'Architectures': ['x86_64']}
    f.update(kw)
    return f


def _client(region=REGION):
    c = MagicMock()
    c.meta.region_name = region
    return c


def _driver(fn, lam=None, ec2=None, ct=None):
    return LambdaCommon(fn, lam or _client(), None, {}, None, ec2_client=ec2, cloudtrail_client=ct)


def _err(op):
    return botocore.exceptions.ClientError({'Error': {'Code': 'AccessDeniedException'}}, op)


# ---- lambdaCrossAccountLayer ----
def test_cross_account_layer_flagged():
    d = _driver(_fn(Layers=[{'Arn': f'arn:aws:lambda:{REGION}:{OTHER}:layer:thirdparty:3'}]))
    d._check_cross_account_layers()
    assert d.results['lambdaCrossAccountLayer'][0] == -1
    assert OTHER in d.results['lambdaCrossAccountLayer'][1]


def test_same_account_layer_clean():
    d = _driver(_fn(Layers=[{'Arn': f'arn:aws:lambda:{REGION}:{ACCT}:layer:mine:1'}]))
    d._check_cross_account_layers()
    assert 'lambdaCrossAccountLayer' not in d.results


def test_no_layers_clean():
    d = _driver(_fn())
    d._check_cross_account_layers()
    assert 'lambdaCrossAccountLayer' not in d.results


def test_aws_published_layer_info_only():
    d = _driver(_fn(Layers=[{'Arn': f'arn:aws:lambda:{REGION}:580247275435:layer:LambdaInsightsExtension:53'}]))
    d._check_cross_account_layers()
    assert d.results['lambdaCrossAccountLayer'][0] == 0


def test_aws_published_plus_third_party_flagged():
    d = _driver(_fn(Layers=[
        {'Arn': f'arn:aws:lambda:{REGION}:580247275435:layer:LambdaInsightsExtension:53'},
        {'Arn': f'arn:aws:lambda:{REGION}:{OTHER}:layer:x:1'}]))
    d._check_cross_account_layers()
    assert d.results['lambdaCrossAccountLayer'][0] == -1


# ---- lambdaNotInVpc ----
def test_not_in_vpc_flagged():
    d = _driver(_fn(VpcConfig={'SubnetIds': [], 'SecurityGroupIds': [], 'VpcId': ''}))
    d._check_function_inside_vpc()
    assert d.results['lambdaNotInVpc'][0] == -1


def test_in_vpc_clean():
    d = _driver(_fn(VpcConfig={'SubnetIds': ['subnet-a'], 'VpcId': 'vpc-1'}))
    d._check_function_inside_vpc()
    assert 'lambdaNotInVpc' not in d.results


# ---- lambdaVpcSingleAz ----
def _ec2(azs):
    ec2 = _client()
    ec2.describe_subnets.return_value = {'Subnets': [
        {'SubnetId': f'subnet-{i}', 'AvailabilityZone': az} for i, az in enumerate(azs)]}
    return ec2


def test_single_az_flagged():
    ec2 = _ec2(['us-east-1a', 'us-east-1a'])
    d = _driver(_fn(VpcConfig={'SubnetIds': ['subnet-0', 'subnet-1'], 'VpcId': 'vpc-1'}), ec2=ec2)
    d._check_vpc_multi_az()
    assert d.results['lambdaVpcSingleAz'][0] == -1


def test_multi_az_clean():
    ec2 = _ec2(['us-east-1a', 'us-east-1b'])
    d = _driver(_fn(VpcConfig={'SubnetIds': ['subnet-0', 'subnet-1'], 'VpcId': 'vpc-1'}), ec2=ec2)
    d._check_vpc_multi_az()
    assert 'lambdaVpcSingleAz' not in d.results


def test_multi_az_not_in_vpc_not_reported():
    ec2 = _ec2([])
    d = _driver(_fn(), ec2=ec2)
    d._check_vpc_multi_az()
    assert 'lambdaVpcSingleAz' not in d.results
    ec2.describe_subnets.assert_not_called()


def test_multi_az_subnets_shared_across_functions():
    ec2 = _ec2(['us-east-1a', 'us-east-1b'])
    for name in ('a', 'b'):
        d = _driver(_fn(FunctionName=name, VpcConfig={'SubnetIds': ['subnet-1', 'subnet-0'], 'VpcId': 'vpc-1'}),
                    ec2=ec2)
        d._check_vpc_multi_az()
    assert ec2.describe_subnets.call_count == 1


def test_multi_az_error_not_reported():
    ec2 = _client()
    ec2.describe_subnets.side_effect = _err('DescribeSubnets')
    d = _driver(_fn(VpcConfig={'SubnetIds': ['subnet-0'], 'VpcId': 'vpc-1'}), ec2=ec2)
    d._check_vpc_multi_az()
    assert 'lambdaVpcSingleAz' not in d.results


# ---- lambdaURLCorsWildcard ----
def _lam_urls(configs):
    lam = _client()
    lam.list_function_url_configs.return_value = {'FunctionUrlConfigs': configs}
    return lam


def test_url_cors_wildcard_flagged():
    lam = _lam_urls([{'AuthType': 'AWS_IAM', 'Cors': {'AllowOrigins': ['*']}}])
    d = _driver(_fn(), lam=lam)
    d._check_function_url_cors()
    d._check_function_url_in_used_and_auth()
    assert d.results['lambdaURLCorsWildcard'][0] == -1
    assert lam.list_function_url_configs.call_count == 1  # shared with lambdaURLInUsed


def test_url_cors_specific_origin_clean():
    d = _driver(_fn(), lam=_lam_urls([{'AuthType': 'AWS_IAM', 'Cors': {'AllowOrigins': ['https://example.com']}}]))
    d._check_function_url_cors()
    assert 'lambdaURLCorsWildcard' not in d.results


def test_no_url_clean():
    d = _driver(_fn(), lam=_lam_urls([]))
    d._check_function_url_cors()
    assert 'lambdaURLCorsWildcard' not in d.results


# ---- lambdaInvokeNotLoggedByCloudTrail ----
TRAIL = f'arn:aws:cloudtrail:{REGION}:{ACCT}:trail/t1'


def _ct(selectors, trails=None):
    ct = _client()
    ct.describe_trails.return_value = {'trailList': trails if trails is not None else [{'TrailARN': TRAIL}]}
    if isinstance(selectors, Exception):
        ct.get_event_selectors.side_effect = selectors
    else:
        ct.get_event_selectors.return_value = selectors
    return ct


def test_no_lambda_data_events_flagged():
    ct = _ct({'EventSelectors': [{'ReadWriteType': 'All', 'IncludeManagementEvents': True, 'DataResources': []}]})
    d = _driver(_fn(), ct=ct)
    d._check_invoke_cloudtrail_logging()
    assert d.results['lambdaInvokeNotLoggedByCloudTrail'][0] == -1


def test_no_trails_flagged():
    d = _driver(_fn(), ct=_ct({}, trails=[]))
    d._check_invoke_cloudtrail_logging()
    assert d.results['lambdaInvokeNotLoggedByCloudTrail'][0] == -1


@pytest.mark.parametrize('values', [['arn:aws:lambda'], [FN_ARN]])
def test_classic_selector_clean(values):
    ct = _ct({'EventSelectors': [{'DataResources': [{'Type': 'AWS::Lambda::Function', 'Values': values}]}]})
    d = _driver(_fn(), ct=ct)
    d._check_invoke_cloudtrail_logging()
    assert 'lambdaInvokeNotLoggedByCloudTrail' not in d.results


def test_classic_selector_other_function_flagged():
    other = f'arn:aws:lambda:{REGION}:{ACCT}:function:other'
    ct = _ct({'EventSelectors': [{'DataResources': [{'Type': 'AWS::Lambda::Function', 'Values': [other]}]}]})
    d = _driver(_fn(), ct=ct)
    d._check_invoke_cloudtrail_logging()
    assert d.results['lambdaInvokeNotLoggedByCloudTrail'][0] == -1


def test_advanced_selector_clean():
    ct = _ct({'AdvancedEventSelectors': [{'FieldSelectors': [
        {'Field': 'eventCategory', 'Equals': ['Data']},
        {'Field': 'resources.type', 'Equals': ['AWS::Lambda::Function']}]}]})
    d = _driver(_fn(), ct=ct)
    d._check_invoke_cloudtrail_logging()
    assert 'lambdaInvokeNotLoggedByCloudTrail' not in d.results


def test_unreadable_trail_not_flagged():
    d = _driver(_fn(), ct=_ct(_err('GetEventSelectors')))
    d._check_invoke_cloudtrail_logging()
    assert d.results['lambdaInvokeNotLoggedByCloudTrail'][0] == 0


def test_trails_read_once_per_scan():
    ct = _ct({'EventSelectors': []})
    for name in ('a', 'b', 'c'):
        _driver(_fn(FunctionName=name), ct=ct)._check_invoke_cloudtrail_logging()
    assert ct.describe_trails.call_count == 1
    assert ct.get_event_selectors.call_count == 1


# ---- the new Lambda checks never read code, env vars or layer content ----
NEW_CHECKS = ('_check_cross_account_layers', '_check_function_inside_vpc', '_check_vpc_multi_az',
              '_check_function_url_cors', '_check_invoke_cloudtrail_logging')


def test_new_checks_read_only_metadata():
    lam, ec2 = _client(), _client()
    lam.list_function_url_configs.return_value = {'FunctionUrlConfigs': []}
    ec2.describe_subnets.return_value = {'Subnets': []}
    fn = _fn(Layers=[{'Arn': f'arn:aws:lambda:{REGION}:{OTHER}:layer:x:1'}],
             VpcConfig={'VpcId': 'vpc-1', 'SubnetIds': ['subnet-1']},
             Environment={'Variables': {'DB_PASSWORD': 'hunter2'}})
    d = _driver(fn, lam=lam, ec2=ec2, ct=_ct({'EventSelectors': []}))
    for m in NEW_CHECKS:
        getattr(d, m)()
    assert {c[0] for c in lam.method_calls} == {'list_function_url_configs'}
    assert {c[0] for c in ec2.method_calls} == {'describe_subnets'}
    assert 'hunter2' not in repr(d.results)
