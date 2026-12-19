#!/bin/bash
###############################################################################
# EC2 / VPC / ELB / ASG seeds for the Prowler-gap rules (lane notes L1, L2).
#
# One bad and one good resource per rule, named ssv2-pg-bad-<rule> /
# ssv2-pg-good-<rule>. Optional: each rule runs in its own subshell, a failure
# prints "SKIP <rule>: ..." and the script still exits 0, so the main EC2 seed
# never fails because the emulator lacks an API.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # delete what this script created
#
# Called from create_test_resources.sh / cleanup_test_resources.sh.
# Not seedable on AWS Emulator 1.0.1016 (the seeds still run on a real account):
#   ec2InstanceTooOld bad case (LaunchTime is always now)
#   vpnTunnelDown good case (tunnels are never UP)
#   vpcEndpointServiceOpenPrincipal (ModifyVpcEndpointServicePermissions is not implemented)
#   asgLaunchConfigPublicIp, asgNotUsingLaunchTemplate bad case (CreateLaunchConfiguration
#     is refused, as on new AWS accounts)
#   asgSingleInstanceTypePerAz good case (the emulator launches only the first
#     instance type of a mixed instances policy)
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
TMP="${SEED_TMPDIR:-$(mktemp -d)}"
mkdir -p "$TMP"
P=ssv2-pg
TAGS="Key=ServiceScreenerTest,Value=prowler-gap"

ec2() { aws ec2 "$@" --region "$REGION"; }
elb() { aws elb "$@" --region "$REGION"; }
elbv2() { aws elbv2 "$@" --region "$REGION"; }
asg() { aws autoscaling "$@" --region "$REGION"; }
save() { [ -n "$2" ] || { echo "no value for $1"; return 1; }; echo "$1=$2" >>"$STATE"; echo "  $1=$2"; }
# seed <rule> <function>: run the function with errexit in a subshell; never fail.
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}
tagspec() { echo "ResourceType=$1,Tags=[{Key=Name,Value=$2},{$TAGS}]"; }
get() { grep -m1 "^$1=" "$STATE" 2>/dev/null | cut -d= -f2-; }

###############################################################################
# Shared inputs
###############################################################################
discover() {
    ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
    VPC=$(ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
    read -r SUB1 SUB2 < <(ec2 describe-subnets --filters "Name=vpc-id,Values=$VPC" \
        --query 'sort_by(Subnets,&AvailabilityZone)[0:2].SubnetId' --output text)
    AMI=$(ec2 describe-images --owners amazon --filters "Name=name,Values=al2023-ami-2023*-x86_64" \
        --query 'sort_by(Images, &CreationDate)[-1].ImageId' --output text)
    echo "account=$ACCOUNT_ID vpc=$VPC subnets=$SUB1,$SUB2 ami=$AMI"
}

sg() {  # sg <name> <proto> <from> <to> <cidr> -> group id
    local id
    id=$(ec2 create-security-group --group-name "$1" --description "$1" --vpc-id "$VPC" \
        --tag-specifications "$(tagspec security-group "$1")" --query GroupId --output text)
    ec2 authorize-security-group-ingress --group-id "$id" \
        --ip-permissions "IpProtocol=$2,FromPort=$3,ToPort=$4,IpRanges=[{CidrIp=$5}]" >/dev/null
    save "SG_$1" "$id"
    echo "$id" >"$TMP/sg-$1"
}

instance() {  # instance <name> <extra run-instances args...> -> instance id
    local name=$1; shift
    local id
    id=$(ec2 run-instances --image-id "$AMI" --instance-type t3.micro --count 1 \
        --tag-specifications "$(tagspec instance "$name")" "$@" \
        --query 'Instances[0].InstanceId' --output text)
    save "INST_$name" "$id"
    echo "$id" >"$TMP/inst-$name"
}

###############################################################################
# L1: security groups, TGW, Client VPN, endpoint services, endpoints, VPC, VPN
###############################################################################
seed_security_groups() {
    sg launch-wizard-1 tcp 22 22 10.0.0.0/16                         # bad sgFromLaunchWizard
    sg "$P-good-sgFromLaunchWizard" tcp 443 443 10.0.0.0/16          # good
    sg "$P-bad-sgIngressFromPublicIp" tcp 22 22 54.240.196.186/32    # bad
    sg "$P-good-sgIngressFromPublicIp" tcp 22 22 10.0.0.0/16         # good
    sg "$P-bad-ec2EnclaveHostVsockExposed" tcp 8000 8010 0.0.0.0/0   # bad vsock
    sg "$P-good-ec2EnclaveHostVsockExposed" tcp 443 443 0.0.0.0/0    # good vsock
}

seed_tgw() {
    save TGW_BAD "$(ec2 create-transit-gateway --description "$P-bad-tgwAutoAcceptSharedAttachments" \
        --options AutoAcceptSharedAttachments=enable \
        --tag-specifications "$(tagspec transit-gateway "$P-bad-tgwAutoAcceptSharedAttachments")" \
        --query TransitGateway.TransitGatewayId --output text)"
    save TGW_GOOD "$(ec2 create-transit-gateway --description "$P-good-tgwAutoAcceptSharedAttachments" \
        --options AutoAcceptSharedAttachments=disable \
        --tag-specifications "$(tagspec transit-gateway "$P-good-tgwAutoAcceptSharedAttachments")" \
        --query TransitGateway.TransitGatewayId --output text)"
}

seed_client_vpn() {
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=ssv2-pg.vpn.example.com" \
        -keyout "$TMP/vpn.key" -out "$TMP/vpn.crt" 2>/dev/null
    local cert
    cert=$(aws acm import-certificate --region "$REGION" --certificate "fileb://$TMP/vpn.crt" \
        --private-key "fileb://$TMP/vpn.key" --query CertificateArn --output text)
    save VPN_CERT "$cert"
    aws logs create-log-group --region "$REGION" --log-group-name "/$P/clientvpn" 2>/dev/null || true
    save CVPN_BAD "$(ec2 create-client-vpn-endpoint --client-cidr-block 10.200.0.0/22 \
        --server-certificate-arn "$cert" \
        --authentication-options "Type=certificate-authentication,MutualAuthentication={ClientRootCertificateChainArn=$cert}" \
        --connection-log-options Enabled=false --description "$P-bad-clientVpnConnectionLoggingDisabled" \
        --query ClientVpnEndpointId --output text)"
    save CVPN_GOOD "$(ec2 create-client-vpn-endpoint --client-cidr-block 10.204.0.0/22 \
        --server-certificate-arn "$cert" \
        --authentication-options "Type=certificate-authentication,MutualAuthentication={ClientRootCertificateChainArn=$cert}" \
        --connection-log-options "Enabled=true,CloudwatchLogGroup=/$P/clientvpn" \
        --description "$P-good-clientVpnConnectionLoggingDisabled" \
        --query ClientVpnEndpointId --output text)"
}

seed_endpoint_services() {
    local nlb1 nlb2 bad good
    nlb1=$(elbv2 create-load-balancer --name "$P-epsvc-bad" --type network --scheme internal \
        --subnets "$SUB1" --query 'LoadBalancers[0].LoadBalancerArn' --output text)
    nlb2=$(elbv2 create-load-balancer --name "$P-epsvc-good" --type network --scheme internal \
        --subnets "$SUB1" --query 'LoadBalancers[0].LoadBalancerArn' --output text)
    save NLB_EPSVC_BAD "$nlb1"; save NLB_EPSVC_GOOD "$nlb2"
    bad=$(ec2 create-vpc-endpoint-service-configuration --network-load-balancer-arns "$nlb1" \
        --no-acceptance-required --tag-specifications "$(tagspec vpc-endpoint-service "$P-bad-vpcEndpointServiceOpenPrincipal")" \
        --query ServiceConfiguration.ServiceId --output text)
    good=$(ec2 create-vpc-endpoint-service-configuration --network-load-balancer-arns "$nlb2" \
        --acceptance-required --tag-specifications "$(tagspec vpc-endpoint-service "$P-good-vpcEndpointServiceOpenPrincipal")" \
        --query ServiceConfiguration.ServiceId --output text)
    save EPSVC_BAD "$bad"; save EPSVC_GOOD "$good"
    ec2 modify-vpc-endpoint-service-permissions --service-id "$bad" --add-allowed-principals '*' >/dev/null
    ec2 modify-vpc-endpoint-service-permissions --service-id "$good" \
        --add-allowed-principals "arn:aws:iam::${ACCOUNT_ID}:root" >/dev/null
}

seed_vpc_endpoints() {
    local sgid
    sgid=$(cat "$TMP/sg-$P-good-sgFromLaunchWizard" 2>/dev/null || ec2 describe-security-groups \
        --filters "Name=vpc-id,Values=$VPC" Name=group-name,Values=default --query 'SecurityGroups[0].GroupId' --output text)
    save VPCE_BAD "$(ec2 create-vpc-endpoint --vpc-id "$VPC" --vpc-endpoint-type Interface \
        --service-name "com.amazonaws.$REGION.ssm" --subnet-ids "$SUB1" --security-group-ids "$sgid" \
        --no-private-dns-enabled --tag-specifications "$(tagspec vpc-endpoint "$P-bad-vpcEndpointSingleAz")" \
        --query VpcEndpoint.VpcEndpointId --output text)"
    save VPCE_GOOD "$(ec2 create-vpc-endpoint --vpc-id "$VPC" --vpc-endpoint-type Interface \
        --service-name "com.amazonaws.$REGION.ssmmessages" --subnet-ids "$SUB1" "$SUB2" --security-group-ids "$sgid" \
        --no-private-dns-enabled --tag-specifications "$(tagspec vpc-endpoint "$P-good-vpcEndpointSingleAz")" \
        --query VpcEndpoint.VpcEndpointId --output text)"
}

new_vpc() {  # new_vpc <name> <cidr> -> sets NV_VPC NV_IGW NV_RTB (public route table)
    NV_VPC=$(ec2 create-vpc --cidr-block "$2" --tag-specifications "$(tagspec vpc "$1")" --query Vpc.VpcId --output text)
    NV_IGW=$(ec2 create-internet-gateway --tag-specifications "$(tagspec internet-gateway "$1")" \
        --query InternetGateway.InternetGatewayId --output text)
    ec2 attach-internet-gateway --internet-gateway-id "$NV_IGW" --vpc-id "$NV_VPC"
    NV_RTB=$(ec2 create-route-table --vpc-id "$NV_VPC" --tag-specifications "$(tagspec route-table "$1-public")" \
        --query RouteTable.RouteTableId --output text)
    ec2 create-route --route-table-id "$NV_RTB" --destination-cidr-block 0.0.0.0/0 --gateway-id "$NV_IGW" >/dev/null
    save "VPC_$1" "$NV_VPC"; save "IGW_$1" "$NV_IGW"; save "RTB_$1" "$NV_RTB"
}

subnet() {  # subnet <vpc> <cidr> <az-index> <name> -> subnet id
    local az
    az=$(ec2 describe-availability-zones --query "AvailabilityZones[$3].ZoneName" --output text)
    ec2 create-subnet --vpc-id "$1" --cidr-block "$2" --availability-zone "$az" \
        --tag-specifications "$(tagspec subnet "$4")" --query Subnet.SubnetId --output text
}

seed_vpc_subnets() {
    local s
    new_vpc "$P-bad-vpcSubnetsOnlyPublic" 10.97.0.0/16
    s=$(subnet "$NV_VPC" 10.97.1.0/24 0 "$P-bad-vpcSubnetsOnlyPublic-a"); save SUBNET_ONLYPUB_A "$s"
    ec2 associate-route-table --route-table-id "$NV_RTB" --subnet-id "$s" >/dev/null
    s=$(subnet "$NV_VPC" 10.97.2.0/24 1 "$P-bad-vpcSubnetsOnlyPublic-b"); save SUBNET_ONLYPUB_B "$s"
    ec2 associate-route-table --route-table-id "$NV_RTB" --subnet-id "$s" >/dev/null

    new_vpc "$P-good-vpcSubnetsOnlyPublic" 10.98.0.0/16
    s=$(subnet "$NV_VPC" 10.98.1.0/24 0 "$P-good-vpcSubnetsOnlyPublic-public"); save SUBNET_MIXED_PUB "$s"
    ec2 associate-route-table --route-table-id "$NV_RTB" --subnet-id "$s" >/dev/null
    s=$(subnet "$NV_VPC" 10.98.2.0/24 1 "$P-good-vpcSubnetsOnlyPublic-private"); save SUBNET_MIXED_PRIV "$s"
}

seed_vpn() {
    local cgw vgw
    cgw=$(ec2 create-customer-gateway --type ipsec.1 --public-ip 203.0.113.10 --bgp-asn 65000 \
        --tag-specifications "$(tagspec customer-gateway "$P-bad-vpnTunnelDown")" \
        --query CustomerGateway.CustomerGatewayId --output text)
    vgw=$(ec2 create-vpn-gateway --type ipsec.1 --tag-specifications "$(tagspec vpn-gateway "$P-bad-vpnTunnelDown")" \
        --query VpnGateway.VpnGatewayId --output text)
    save CGW "$cgw"; save VGW "$vgw"
    save VPN_BAD "$(ec2 create-vpn-connection --type ipsec.1 --customer-gateway-id "$cgw" --vpn-gateway-id "$vgw" \
        --tag-specifications "$(tagspec vpn-connection "$P-bad-vpnTunnelDown")" \
        --query VpnConnection.VpnConnectionId --output text)"
}

###############################################################################
# L2: instances, launch templates, ASGs, load balancers
###############################################################################
seed_instance_profile() {
    aws iam create-role --role-name "$P-ec2-role" --assume-role-policy-document \
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
    aws iam create-instance-profile --instance-profile-name "$P-ec2-profile" >/dev/null
    aws iam add-role-to-instance-profile --instance-profile-name "$P-ec2-profile" --role-name "$P-ec2-role"
}

seed_instances() {
    local lw good pubbad pubgood id eni
    lw=$(cat "$TMP/sg-launch-wizard-1"); good=$(cat "$TMP/sg-$P-good-sgFromLaunchWizard")
    pubbad=$(cat "$TMP/sg-$P-bad-sgIngressFromPublicIp"); pubgood=$(cat "$TMP/sg-$P-good-sgIngressFromPublicIp")
    # Bad: public IP + instance profile, 2 ENIs, launch-wizard SG, SG from a public IP.
    instance "$P-bad-ec2InstancePublicWithProfile" --subnet-id "$SUB1" --associate-public-ip-address \
        --iam-instance-profile "Name=$P-ec2-profile" --security-group-ids "$lw" "$pubbad"
    id=$(cat "$TMP/inst-$P-bad-ec2InstancePublicWithProfile")
    eni=$(ec2 create-network-interface --subnet-id "$SUB1" --description "$P-bad-ec2InstanceMultipleEni" \
        --query NetworkInterface.NetworkInterfaceId --output text)
    save ENI_MULTI "$eni"
    ec2 attach-network-interface --network-interface-id "$eni" --instance-id "$id" --device-index 1 >/dev/null
    # Good: profile, no public IP, 1 ENI, good SGs.
    instance "$P-good-ec2InstancePublicWithProfile" --subnet-id "$SUB1" --no-associate-public-ip-address \
        --iam-instance-profile "Name=$P-ec2-profile" --security-group-ids "$good" "$pubgood"
}

seed_enclaves() {
    local id
    instance "$P-bad-ec2EnclaveHostNotRunning" --subnet-id "$SUB1" --instance-type m5.xlarge \
        --enclave-options Enabled=true --security-group-ids "$(cat "$TMP/sg-$P-good-ec2EnclaveHostVsockExposed")"
    id=$(cat "$TMP/inst-$P-bad-ec2EnclaveHostNotRunning")
    ec2 stop-instances --instance-ids "$id" >/dev/null
    instance "$P-good-ec2EnclaveHost" --subnet-id "$SUB1" --instance-type m5.xlarge \
        --enclave-options Enabled=true --security-group-ids "$(cat "$TMP/sg-$P-good-ec2EnclaveHostVsockExposed")"
    instance "$P-bad-ec2EnclaveHostVsockExposed" --subnet-id "$SUB1" --instance-type m5.xlarge \
        --enclave-options Enabled=true --security-group-ids "$(cat "$TMP/sg-$P-bad-ec2EnclaveHostVsockExposed")"
}

seed_launch_templates() {
    save LT_BAD "$(ec2 create-launch-template --launch-template-name "$P-bad-ec2LaunchTemplatePublicIp" \
        --launch-template-data "{\"ImageId\":\"$AMI\",\"InstanceType\":\"t3.micro\",\"NetworkInterfaces\":[{\"DeviceIndex\":0,\"AssociatePublicIpAddress\":true,\"SubnetId\":\"$SUB1\"}]}" \
        --query LaunchTemplate.LaunchTemplateId --output text)"
    save LT_GOOD "$(ec2 create-launch-template --launch-template-name "$P-good-ec2LaunchTemplatePublicIp" \
        --launch-template-data "{\"ImageId\":\"$AMI\",\"InstanceType\":\"t3.micro\"}" \
        --query LaunchTemplate.LaunchTemplateId --output text)"
}

seed_asg_launch_configs() {
    asg create-launch-configuration --launch-configuration-name "$P-bad-lc-public" --image-id "$AMI" \
        --instance-type t3.micro --associate-public-ip-address
    asg create-launch-configuration --launch-configuration-name "$P-good-lc-private" --image-id "$AMI" \
        --instance-type t3.micro --no-associate-public-ip-address
    asg create-auto-scaling-group --auto-scaling-group-name "$P-bad-asgLaunchConfigPublicIp" \
        --launch-configuration-name "$P-bad-lc-public" --min-size 0 --max-size 1 --desired-capacity 0 \
        --vpc-zone-identifier "$SUB1"
    asg create-auto-scaling-group --auto-scaling-group-name "$P-good-asgLaunchConfigPublicIp" \
        --launch-configuration-name "$P-good-lc-private" --min-size 0 --max-size 1 --desired-capacity 0 \
        --vpc-zone-identifier "$SUB1"
    save ASG_LC "$P-bad-asgLaunchConfigPublicIp $P-good-asgLaunchConfigPublicIp"
}

mixed_policy() {  # mixed_policy <on-demand-pct> <type1> [type2]
    local ov="{\"InstanceType\":\"$2\"}"
    [ -n "${3:-}" ] && ov="$ov,{\"InstanceType\":\"$3\"}"
    echo "{\"LaunchTemplate\":{\"LaunchTemplateSpecification\":{\"LaunchTemplateName\":\"$P-good-ec2LaunchTemplatePublicIp\",\"Version\":\"\$Latest\"},\"Overrides\":[$ov]},\"InstancesDistribution\":{\"OnDemandPercentageAboveBaseCapacity\":$1}}"
}

seed_asg_templates() {
    # Good asgNotUsingLaunchTemplate: plain launch template.
    asg create-auto-scaling-group --auto-scaling-group-name "$P-good-asgNotUsingLaunchTemplate" \
        --launch-template "LaunchTemplateName=$P-good-ec2LaunchTemplatePublicIp,Version=\$Latest" \
        --min-size 0 --max-size 1 --desired-capacity 0 --vpc-zone-identifier "$SUB1"
    # asgCapacityRebalanceDisabled: Spot above base, rebalance off (bad) / on (good).
    asg create-auto-scaling-group --auto-scaling-group-name "$P-bad-asgCapacityRebalanceDisabled" \
        --mixed-instances-policy "$(mixed_policy 0 t3.micro t3a.micro)" --no-capacity-rebalance \
        --min-size 0 --max-size 2 --desired-capacity 0 --vpc-zone-identifier "$SUB1,$SUB2"
    asg create-auto-scaling-group --auto-scaling-group-name "$P-good-asgCapacityRebalanceDisabled" \
        --mixed-instances-policy "$(mixed_policy 0 t3.micro t3a.micro)" --capacity-rebalance \
        --min-size 0 --max-size 2 --desired-capacity 0 --vpc-zone-identifier "$SUB1,$SUB2"
    # asgSingleInstanceTypePerAz: one type in 2 AZs (bad) / 2 types in each of 2 AZs (good).
    asg create-auto-scaling-group --auto-scaling-group-name "$P-bad-asgSingleInstanceTypePerAz" \
        --launch-template "LaunchTemplateName=$P-good-ec2LaunchTemplatePublicIp,Version=\$Latest" \
        --min-size 2 --max-size 2 --desired-capacity 2 --vpc-zone-identifier "$SUB1,$SUB2"
    asg create-auto-scaling-group --auto-scaling-group-name "$P-good-asgSingleInstanceTypePerAz" \
        --mixed-instances-policy "$(mixed_policy 100 t3.micro t3a.micro)" \
        --min-size 4 --max-size 4 --desired-capacity 4 --vpc-zone-identifier "$SUB1,$SUB2"
}

seed_clb() {
    elb create-load-balancer --load-balancer-name "$P-bad-elbClassic" \
        --listeners Protocol=HTTP,LoadBalancerPort=80,InstanceProtocol=HTTP,InstancePort=80 --subnets "$SUB1" >/dev/null
    elb create-load-balancer --load-balancer-name "$P-good-elbClassic" --scheme internal \
        --listeners Protocol=HTTP,LoadBalancerPort=80,InstanceProtocol=HTTP,InstancePort=80 --subnets "$SUB1" >/dev/null
    elb modify-load-balancer-attributes --load-balancer-name "$P-bad-elbClassic" \
        --load-balancer-attributes '{"AdditionalAttributes":[{"Key":"elb.http.desyncmitigationmode","Value":"monitor"}]}' >/dev/null
    elb modify-load-balancer-attributes --load-balancer-name "$P-good-elbClassic" \
        --load-balancer-attributes '{"AdditionalAttributes":[{"Key":"elb.http.desyncmitigationmode","Value":"defensive"}]}' >/dev/null
    save CLB "$P-bad-elbClassic $P-good-elbClassic"
}

seed_alb() {
    local bad good none cert
    local fixed='Type=fixed-response,FixedResponseConfig={StatusCode=200,ContentType=text/plain}'
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=ssv2-pg.alb.example.com" \
        -keyout "$TMP/alb.key" -out "$TMP/alb.crt" 2>/dev/null
    cert=$(aws acm import-certificate --region "$REGION" --certificate "fileb://$TMP/alb.crt" \
        --private-key "fileb://$TMP/alb.key" --query CertificateArn --output text)
    save ALB_CERT "$cert"
    bad=$(elbv2 create-load-balancer --name "$P-bad-alb" --type application --subnets "$SUB1" "$SUB2" \
        --query 'LoadBalancers[0].LoadBalancerArn' --output text)
    good=$(elbv2 create-load-balancer --name "$P-good-alb" --type application --subnets "$SUB1" "$SUB2" \
        --query 'LoadBalancers[0].LoadBalancerArn' --output text)
    none=$(elbv2 create-load-balancer --name "$P-bad-elbNoListeners" --type application --subnets "$SUB1" "$SUB2" \
        --query 'LoadBalancers[0].LoadBalancerArn' --output text)
    save ALB_BAD "$bad"; save ALB_GOOD "$good"; save ALB_NOLISTENER "$none"
    elbv2 modify-load-balancer-attributes --load-balancer-arn "$bad" --attributes \
        Key=deletion_protection.enabled,Value=false Key=routing.http.drop_invalid_header_fields.enabled,Value=false \
        Key=routing.http.desync_mitigation_mode,Value=monitor >/dev/null
    elbv2 modify-load-balancer-attributes --load-balancer-arn "$good" --attributes \
        Key=deletion_protection.enabled,Value=true Key=routing.http.drop_invalid_header_fields.enabled,Value=true \
        Key=routing.http.desync_mitigation_mode,Value=defensive >/dev/null
    elbv2 create-listener --load-balancer-arn "$bad" --protocol HTTPS --port 443 --certificates "CertificateArn=$cert" \
        --ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06 --default-actions "$fixed" >/dev/null
    elbv2 create-listener --load-balancer-arn "$good" --protocol HTTPS --port 443 --certificates "CertificateArn=$cert" \
        --ssl-policy ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09 --default-actions "$fixed" >/dev/null
}

###############################################################################
# Cleanup (best effort, by the IDs saved in prowler_gap_resources.env)
###############################################################################
cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(get ASG_LC) "$P-good-asgNotUsingLaunchTemplate" "$P-bad-asgCapacityRebalanceDisabled" \
             "$P-good-asgCapacityRebalanceDisabled" "$P-bad-asgSingleInstanceTypePerAz" "$P-good-asgSingleInstanceTypePerAz"; do
        asg delete-auto-scaling-group --auto-scaling-group-name "$v" --force-delete 2>/dev/null || true
    done
    asg delete-launch-configuration --launch-configuration-name "$P-bad-lc-public" 2>/dev/null || true
    asg delete-launch-configuration --launch-configuration-name "$P-good-lc-private" 2>/dev/null || true
    for v in $(get LT_BAD) $(get LT_GOOD); do ec2 delete-launch-template --launch-template-id "$v" >/dev/null 2>&1 || true; done
    for v in $(get CLB); do elb delete-load-balancer --load-balancer-name "$v" 2>/dev/null || true; done
    v=$(get ALB_GOOD); [ -n "$v" ] && elbv2 modify-load-balancer-attributes --load-balancer-arn "$v" \
        --attributes Key=deletion_protection.enabled,Value=false >/dev/null 2>&1
    for v in $(get ALB_BAD) $(get ALB_GOOD) $(get ALB_NOLISTENER); do elbv2 delete-load-balancer --load-balancer-arn "$v" 2>/dev/null || true; done
    for v in $(get EPSVC_BAD) $(get EPSVC_GOOD); do ec2 delete-vpc-endpoint-service-configurations --service-ids "$v" >/dev/null 2>&1 || true; done
    for v in $(get NLB_EPSVC_BAD) $(get NLB_EPSVC_GOOD); do elbv2 delete-load-balancer --load-balancer-arn "$v" 2>/dev/null || true; done
    for v in $(get VPCE_BAD) $(get VPCE_GOOD); do ec2 delete-vpc-endpoints --vpc-endpoint-ids "$v" >/dev/null 2>&1 || true; done
    for v in $(get CVPN_BAD) $(get CVPN_GOOD); do ec2 delete-client-vpn-endpoint --client-vpn-endpoint-id "$v" >/dev/null 2>&1 || true; done
    for v in $(get TGW_BAD) $(get TGW_GOOD); do ec2 delete-transit-gateway --transit-gateway-id "$v" >/dev/null 2>&1 || true; done
    v=$(get VPN_BAD); [ -n "$v" ] && ec2 delete-vpn-connection --vpn-connection-id "$v" 2>/dev/null
    v=$(get VGW); [ -n "$v" ] && ec2 delete-vpn-gateway --vpn-gateway-id "$v" 2>/dev/null
    v=$(get CGW); [ -n "$v" ] && ec2 delete-customer-gateway --customer-gateway-id "$v" 2>/dev/null
    local ids
    ids=$(grep '^INST_' "$STATE" | cut -d= -f2 | tr '\n' ' ')
    if [ -n "$ids" ]; then
        # shellcheck disable=SC2086
        ec2 terminate-instances --instance-ids $ids >/dev/null 2>&1 || true
        # shellcheck disable=SC2086
        ec2 wait instance-terminated --instance-ids $ids 2>/dev/null || true
    fi
    v=$(get ENI_MULTI); [ -n "$v" ] && ec2 delete-network-interface --network-interface-id "$v" 2>/dev/null
    for v in $(grep '^SG_' "$STATE" | cut -d= -f2); do ec2 delete-security-group --group-id "$v" 2>/dev/null || true; done
    for v in $(grep '^SUBNET_' "$STATE" | cut -d= -f2); do ec2 delete-subnet --subnet-id "$v" 2>/dev/null || true; done
    for n in "$P-bad-vpcSubnetsOnlyPublic" "$P-good-vpcSubnetsOnlyPublic"; do
        v=$(get "RTB_$n"); [ -n "$v" ] && ec2 delete-route-table --route-table-id "$v" 2>/dev/null
        v=$(get "IGW_$n"); [ -n "$v" ] && { ec2 detach-internet-gateway --internet-gateway-id "$v" --vpc-id "$(get "VPC_$n")" 2>/dev/null; ec2 delete-internet-gateway --internet-gateway-id "$v" 2>/dev/null; }
        v=$(get "VPC_$n"); [ -n "$v" ] && ec2 delete-vpc --vpc-id "$v" 2>/dev/null
    done
    for v in $(get VPN_CERT) $(get ALB_CERT); do aws acm delete-certificate --region "$REGION" --certificate-arn "$v" 2>/dev/null || true; done
    aws logs delete-log-group --region "$REGION" --log-group-name "/$P/clientvpn" 2>/dev/null || true
    aws iam remove-role-from-instance-profile --instance-profile-name "$P-ec2-profile" --role-name "$P-ec2-role" 2>/dev/null || true
    aws iam delete-instance-profile --instance-profile-name "$P-ec2-profile" 2>/dev/null || true
    aws iam delete-role --role-name "$P-ec2-role" 2>/dev/null || true
    rm -f "$STATE"
    echo "Prowler-gap EC2 seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap EC2 seeds in $REGION"
discover || { echo "SKIP all prowler-gap EC2 seeds: discovery failed"; exit 0; }
seed "sgFromLaunchWizard/sgIngressFromPublicIp/vsock SGs" seed_security_groups
seed tgwAutoAcceptSharedAttachments seed_tgw
seed clientVpnConnectionLoggingDisabled seed_client_vpn
seed vpcEndpointServiceOpenPrincipal seed_endpoint_services
seed vpcEndpointSingleAz seed_vpc_endpoints
seed vpcSubnetsOnlyPublic seed_vpc_subnets
seed "vpnTunnelDown (bad only; tunnels cannot be UP here)" seed_vpn
seed "instance profile" seed_instance_profile
seed "ec2InstancePublicWithProfile/ec2InstanceMultipleEni/sg on instances" seed_instances
seed "ec2EnclaveHostNotRunning/ec2EnclaveHostVsockExposed" seed_enclaves
seed ec2LaunchTemplatePublicIp seed_launch_templates
seed "asgLaunchConfigPublicIp/asgNotUsingLaunchTemplate" seed_asg_launch_configs
seed "asgCapacityRebalanceDisabled/asgSingleInstanceTypePerAz" seed_asg_templates
seed "elbClassicDesyncMitigation/elbClassicInternetFacing" seed_clb
seed "elbDeletionProtectionDisabled/albDropInvalidHeaderDisabled/albDesyncMitigation/elbListenerNotFips/elbListenerNotPqTls/elbNoListeners" seed_alb
echo "SKIP ec2InstanceTooOld (bad): the emulator sets LaunchTime to now; good case = every new instance"
echo "=== Prowler-gap EC2 seeds done (IDs in $STATE)"
exit 0
