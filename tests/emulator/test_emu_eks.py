"""EKS checks against the local AWS Emulator (flag -> fix -> re-run).

eksNoIRSAConfigured: every EKS cluster has an OIDC issuer URL, but IRSA only
works once that issuer is registered as an IAM OIDC provider. The check must
FAIL when neither IRSA nor EKS Pod Identity is configured and PASS once either
is added.

eksNodeGroupAmiOutdated: the emulator refuses writes to the reserved
/aws/service/* SSM namespace, but AWS Emulator 1.0.1016 publishes the public
EKS AMI parameters for some versions (AL2023 release_version for 1.32-1.34,
not 1.35-1.37). On 1.33 the full flag/fix cycle runs; on 1.35 we verify that a
missing parameter yields 0 (not a false PASS). Edge cases stay in
tests/test_stub_eks.py.
"""
import json
import time

import pytest

from tests.emulator.conftest import assertFlagFixCycle, runCheck

TRUST_EKS = {'Version': '2012-10-17', 'Statement': [
    {'Effect': 'Allow', 'Principal': {'Service': ['eks.amazonaws.com', 'pods.eks.amazonaws.com', 'ec2.amazonaws.com']},
     'Action': ['sts:AssumeRole', 'sts:TagSession']}]}


def _waitClusterGone(eks, name, tries=120):
    for _ in range(tries):
        try:
            if name not in eks.list_clusters().get('clusters', []):
                return True
        except Exception:
            return False
        time.sleep(0.5)
    return False


@pytest.fixture
def cluster(emu, uid, request):
    """Kubernetes version: '1.33' by default, or the value of an indirect parametrize."""
    version = getattr(request, 'param', '1.33')
    eks, ec2, iam = emu.client('eks'), emu.client('ec2'), emu.client('iam')
    roleName = f'ss-eks-{uid}'
    roleArn = iam.create_role(RoleName=roleName, AssumeRolePolicyDocument=json.dumps(TRUST_EKS))['Role']['Arn']
    vpc = ec2.create_vpc(CidrBlock='10.42.0.0/16')['Vpc']['VpcId']
    subnets = [ec2.create_subnet(VpcId=vpc, CidrBlock=f'10.42.{i}.0/24', AvailabilityZone='us-east-1' + 'ab'[i])['Subnet']['SubnetId']
               for i in range(2)]
    name = f'ss-eks-{uid}'
    # 1.31 left extended support; AWS Emulator 1.0.1016 refuses it (InvalidParameterException).
    eks.create_cluster(name=name, version=version, roleArn=roleArn, resourcesVpcConfig={'subnetIds': subnets})
    ctx = {'name': name, 'roleArn': roleArn, 'subnets': subnets, 'vpc': vpc, 'version': version}
    try:
        for _ in range(60):
            if eks.describe_cluster(name=name)['cluster'].get('status') == 'ACTIVE':
                break
            time.sleep(0.5)
        yield ctx
    finally:
        for ng in eks.list_nodegroups(clusterName=name).get('nodegroups', []):
            try:
                eks.delete_nodegroup(clusterName=name, nodegroupName=ng)
            except Exception:
                pass
        for _ in range(60):
            if not eks.list_nodegroups(clusterName=name).get('nodegroups'):
                break
            time.sleep(0.5)
        for a in eks.list_pod_identity_associations(clusterName=name).get('associations', []):
            try:
                eks.delete_pod_identity_association(clusterName=name, associationId=a['associationId'])
            except Exception:
                pass
        for ad in eks.list_addons(clusterName=name).get('addons', []):
            try:
                eks.delete_addon(clusterName=name, addonName=ad)
            except Exception:
                pass
        if ctx.get('oidcArn'):
            try:
                iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=ctx['oidcArn'])
            except Exception:
                pass
        try:
            eks.delete_cluster(name=name)
        except Exception:
            pass
        # delete_cluster returns while the cluster is still DELETING (about 3 s on
        # 1.0.1288). Wait until it is gone: the next test's scan lists every
        # cluster, and describe_cluster on one that vanishes mid-scan fails the scan.
        _waitClusterGone(eks, name)
        for s in subnets:
            try:
                ec2.delete_subnet(SubnetId=s)
            except Exception:
                pass
        try:
            ec2.delete_vpc(VpcId=vpc)
        except Exception:
            pass
        try:
            iam.delete_role(RoleName=roleName)
        except Exception:
            pass


def test_eks_workload_identity_fixed_by_pod_identity(emu, cluster):
    eks = emu.client('eks')

    def misconfigure():
        # Fresh cluster: OIDC issuer URL exists, but no IAM OIDC provider and no Pod Identity.
        pass

    def fix():
        eks.create_pod_identity_association(clusterName=cluster['name'], namespace='default',
                                            serviceAccount='app', roleArn=cluster['roleArn'])

    assertFlagFixCycle(emu, 'eks', 'eksNoIRSAConfigured', cluster['name'], misconfigure, fix)


def test_eks_workload_identity_fixed_by_irsa_oidc_provider(emu, cluster):
    eks, iam = emu.client('eks'), emu.client('iam')
    issuer = eks.describe_cluster(name=cluster['name'])['cluster']['identity']['oidc']['issuer']

    def fix():
        cluster['oidcArn'] = iam.create_open_id_connect_provider(
            Url=issuer, ClientIDList=['sts.amazonaws.com'],
            ThumbprintList=['9e99a48a9960b14926bb7f3b02e22da2b0ab7280'])['OpenIDConnectProviderArn']

    assertFlagFixCycle(emu, 'eks', 'eksNoIRSAConfigured', cluster['name'], lambda: None, fix)


def test_eks_workload_identity_agent_addon_alone_is_not_pass(emu, cluster):
    """The eks-pod-identity-agent add-on only makes Pod Identity available. With
    no pod identity associations (and no IAM OIDC provider) every pod still uses
    the node role: 0 (available, not in use), never PASS. Adding an association
    is the fix that must PASS."""
    eks = emu.client('eks')

    def misconfigure():
        eks.create_addon(clusterName=cluster['name'], addonName='eks-pod-identity-agent')
        st = runCheck(emu, 'eks', 'eksNoIRSAConfigured', cluster['name']).statuses()
        assert st and all(s == 0 for s in st.values()), st

    def fix():
        eks.create_pod_identity_association(clusterName=cluster['name'], namespace='default',
                                            serviceAccount='app', roleArn=cluster['roleArn'])

    misconfigure()
    fix()
    st = runCheck(emu, 'eks', 'eksNoIRSAConfigured', cluster['name']).statuses()
    assert st and all(s == 1 for s in st.values()), st


def _al2023Release(emu, version):
    """The emulator's public AL2023 release_version parameter, or None when absent."""
    path = f'/aws/service/eks/optimized-ami/{version}/amazon-linux-2023/x86_64/standard/recommended/release_version'
    try:
        return emu.client('ssm').get_parameter(Name=path)['Parameter']['Value']
    except emu.client('ssm').exceptions.ParameterNotFound:
        return None


def _waitNodegroup(eks, cluster, ng, release=None):
    for _ in range(60):
        n = eks.describe_nodegroup(clusterName=cluster, nodegroupName=ng)['nodegroup']
        if n.get('status') == 'ACTIVE' and (release is None or n.get('releaseVersion') == release):
            return n
        time.sleep(0.5)
    return n


@pytest.mark.parametrize('cluster', ['1.35'], indirect=True)
def test_eks_nodegroup_ami_missing_ssm_param_is_not_pass(emu, cluster):
    # AWS Emulator 1.0.1016 publishes the AL2023 parameter for 1.32-1.34 only.
    if _al2023Release(emu, cluster['version']) is not None:
        pytest.skip(f"emulator now publishes the AMI parameter for {cluster['version']}; premise gone")
    eks = emu.client('eks')
    eks.create_nodegroup(clusterName=cluster['name'], nodegroupName='ng1', subnets=cluster['subnets'],
                         nodeRole=cluster['roleArn'], amiType='AL2023_x86_64_STANDARD',
                         releaseVersion=cluster['version'] + '.0-20240901', version=cluster['version'])
    st = runCheck(emu, 'eks', 'eksNodeGroupAmiOutdated', cluster['name']).statuses()
    assert st and all(s == 0 for s in st.values()), st


def test_eks_nodegroup_ami_outdated_fixed_by_update(emu, cluster):
    """The emulator serves the public AL2023 release_version parameter for 1.33,
    so the real flag-fix cycle runs here: an old release FAILS, updating the
    node group to the published release PASSES."""
    latest = _al2023Release(emu, cluster['version'])
    if latest is None:
        pytest.skip(f"emulator does not publish the AMI parameter for {cluster['version']}")
    eks, name = emu.client('eks'), cluster['name']

    def misconfigure():
        eks.create_nodegroup(clusterName=name, nodegroupName='ng1', subnets=cluster['subnets'],
                             nodeRole=cluster['roleArn'], amiType='AL2023_x86_64_STANDARD',
                             releaseVersion=cluster['version'] + '.0-20240901', version=cluster['version'])
        _waitNodegroup(eks, name, 'ng1')

    def fix():
        eks.update_nodegroup_version(clusterName=name, nodegroupName='ng1', releaseVersion=latest)
        _waitNodegroup(eks, name, 'ng1', latest)

    assertFlagFixCycle(emu, 'eks', 'eksNodeGroupAmiOutdated', name, misconfigure, fix)


def test_eks_vpc_flow_logs_fixed_by_flow_log(emu, cluster, uid):
    """eksVpcFlowLogsDisabled: the fixture VPC has no flow log (FAIL); adding a
    VPC flow log with TrafficType ALL is the fix (PASS)."""
    ec2, s3 = emu.client('ec2'), emu.client('s3')
    bucket = f'ss-eks-fl-{uid}'.lower()
    flowLogIds = []

    def fix():
        s3.create_bucket(Bucket=bucket)
        flowLogIds.extend(ec2.create_flow_logs(
            ResourceIds=[cluster['vpc']], ResourceType='VPC', TrafficType='ALL',
            LogDestinationType='s3', LogDestination=f'arn:aws:s3:::{bucket}')['FlowLogIds'])

    try:
        assertFlagFixCycle(emu, 'eks', 'eksVpcFlowLogsDisabled', cluster['name'], lambda: None, fix)
    finally:
        if flowLogIds:
            ec2.delete_flow_logs(FlowLogIds=flowLogIds)
        try:
            s3.delete_bucket(Bucket=bucket)
        except Exception:
            pass


def test_eks_workers_public_subnet_fixed_by_removing_igw_route(emu, cluster):
    """eksWorkersInPublicSubnets: a node group in subnets whose route table sends
    0.0.0.0/0 to an internet gateway FAILS; removing the route is the fix (PASS)."""
    eks, ec2 = emu.client('eks'), emu.client('ec2')
    vpc = cluster['vpc']
    igw = ec2.create_internet_gateway()['InternetGateway']['InternetGatewayId']
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    rt = ec2.create_route_table(VpcId=vpc)['RouteTable']['RouteTableId']
    assocs = [ec2.associate_route_table(RouteTableId=rt, SubnetId=s)['AssociationId'] for s in cluster['subnets']]
    eks.create_nodegroup(clusterName=cluster['name'], nodegroupName='ng-pub', subnets=cluster['subnets'],
                         nodeRole=cluster['roleArn'])

    def misconfigure():
        ec2.create_route(RouteTableId=rt, DestinationCidrBlock='0.0.0.0/0', GatewayId=igw)

    def fix():
        ec2.delete_route(RouteTableId=rt, DestinationCidrBlock='0.0.0.0/0')

    try:
        assertFlagFixCycle(emu, 'eks', 'eksWorkersInPublicSubnets', cluster['name'], misconfigure, fix)
    finally:
        for a in assocs:
            try:
                ec2.disassociate_route_table(AssociationId=a)
            except Exception:
                pass
        for call in (lambda: ec2.delete_route_table(RouteTableId=rt),
                     lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                     lambda: ec2.delete_internet_gateway(InternetGatewayId=igw)):
            try:
                call()
            except Exception:
                pass
