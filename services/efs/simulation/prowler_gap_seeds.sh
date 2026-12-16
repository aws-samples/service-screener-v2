#!/bin/bash
###############################################################################
# EFS seeds for the Prowler-gap rules (lane notes L5).
#
#   ssv2-pg-bad-efs : access point with no root directory and no POSIX user,
#                     mount target in a subnet routed 0.0.0.0/0 -> internet gateway
#   ssv2-pg-good-efs: access point /app with POSIX user 1000:1000,
#                     mount target in a private subnet
# Both live in their own VPC 10.94.0.0/16.
# Optional: a failure prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # delete what this script created
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
TMP="${SEED_TMPDIR:-$(mktemp -d)}"
mkdir -p "$TMP"
P=ssv2-pg

efs() { aws efs "$@" --region "$REGION"; }
ec2() { aws ec2 "$@" --region "$REGION"; }
save() { [ -n "$2" ] || { echo "no value for $1"; return 1; }; echo "$1=$2" >>"$STATE"; echo "  $1=$2"; }
get() { grep -m1 "^$1=" "$STATE" 2>/dev/null | cut -d= -f2-; }
all() { grep "^$1=" "$STATE" | cut -d= -f2-; }
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}

seed_network() {
    local vpc igw rtb az pub priv sg
    az=$(ec2 describe-availability-zones --query 'AvailabilityZones[0].ZoneName' --output text)
    vpc=$(ec2 create-vpc --cidr-block 10.94.0.0/16 --tag-specifications "ResourceType=vpc,Tags=[{Key=Name,Value=$P-efs}]" \
        --query Vpc.VpcId --output text)
    save VPC "$vpc"
    igw=$(ec2 create-internet-gateway --query InternetGateway.InternetGatewayId --output text)
    save IGW "$igw"
    ec2 attach-internet-gateway --internet-gateway-id "$igw" --vpc-id "$vpc"
    rtb=$(ec2 create-route-table --vpc-id "$vpc" --query RouteTable.RouteTableId --output text)
    save RTB "$rtb"
    ec2 create-route --route-table-id "$rtb" --destination-cidr-block 0.0.0.0/0 --gateway-id "$igw" >/dev/null
    pub=$(ec2 create-subnet --vpc-id "$vpc" --cidr-block 10.94.1.0/24 --availability-zone "$az" --query Subnet.SubnetId --output text)
    priv=$(ec2 create-subnet --vpc-id "$vpc" --cidr-block 10.94.11.0/24 --availability-zone "$az" --query Subnet.SubnetId --output text)
    save SUBNET "$pub"; save SUBNET "$priv"
    ec2 associate-route-table --route-table-id "$rtb" --subnet-id "$pub" >/dev/null
    sg=$(ec2 create-security-group --group-name "$P-efs" --description "$P-efs" --vpc-id "$vpc" --query GroupId --output text)
    save SG "$sg"
    ec2 authorize-security-group-ingress --group-id "$sg" \
        --ip-permissions 'IpProtocol=tcp,FromPort=2049,ToPort=2049,IpRanges=[{CidrIp=10.94.0.0/16}]' >/dev/null
    printf '%s %s %s\n' "$pub" "$priv" "$sg" >"$TMP/efs-net"
}

filesystem() {  # filesystem <name> <subnet> <sg> -> id
    local id
    id=$(efs create-file-system --encrypted --tags "Key=Name,Value=$1" --query FileSystemId --output text)
    save FILE_SYSTEM "$id"
    for _ in $(seq 30); do
        [ "$(efs describe-file-systems --file-system-id "$id" --query 'FileSystems[0].LifeCycleState' --output text)" = available ] && break
        sleep 2
    done
    efs create-mount-target --file-system-id "$id" --subnet-id "$2" --security-groups "$3" >/dev/null
    echo "$id"
}

seed_bad() {
    local pub priv sg id
    read -r pub priv sg <"$TMP/efs-net"
    id=$(filesystem "$P-bad-efs" "$pub" "$sg" | tail -1)
    save ACCESS_POINT "$(efs create-access-point --file-system-id "$id" --tags "Key=Name,Value=$P-bad-ap" \
        --query AccessPointId --output text)"
}

seed_good() {
    local pub priv sg id
    read -r pub priv sg <"$TMP/efs-net"
    id=$(filesystem "$P-good-efs" "$priv" "$sg" | tail -1)
    save ACCESS_POINT "$(efs create-access-point --file-system-id "$id" --tags "Key=Name,Value=$P-good-ap" \
        --posix-user Uid=1000,Gid=1000 \
        --root-directory 'Path=/app,CreationInfo={OwnerUid=1000,OwnerGid=1000,Permissions=750}' \
        --query AccessPointId --output text)"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v m
    for v in $(all ACCESS_POINT); do efs delete-access-point --access-point-id "$v" 2>/dev/null || true; done
    for v in $(all FILE_SYSTEM); do
        for m in $(efs describe-mount-targets --file-system-id "$v" --query 'MountTargets[].MountTargetId' --output text 2>/dev/null); do
            efs delete-mount-target --mount-target-id "$m" 2>/dev/null || true
        done
    done
    sleep 5
    for v in $(all FILE_SYSTEM); do efs delete-file-system --file-system-id "$v" 2>/dev/null || true; done
    v=$(get SG); [ -n "$v" ] && ec2 delete-security-group --group-id "$v" 2>/dev/null
    for v in $(all SUBNET); do ec2 delete-subnet --subnet-id "$v" 2>/dev/null || true; done
    v=$(get RTB); [ -n "$v" ] && ec2 delete-route-table --route-table-id "$v" 2>/dev/null
    v=$(get IGW); [ -n "$v" ] && { ec2 detach-internet-gateway --internet-gateway-id "$v" --vpc-id "$(get VPC)" 2>/dev/null
        ec2 delete-internet-gateway --internet-gateway-id "$v" 2>/dev/null; }
    v=$(get VPC); [ -n "$v" ] && ec2 delete-vpc --vpc-id "$v" 2>/dev/null
    rm -f "$STATE"
    echo "Prowler-gap EFS seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap EFS seeds"
seed "network (public + private subnet)" seed_network
seed "AccessPointRootDirectory/AccessPointNoPosixUser/MountTargetInPublicSubnet (bad)" seed_bad
seed "AccessPointRootDirectory/AccessPointNoPosixUser/MountTargetInPublicSubnet (good)" seed_good
echo "=== Prowler-gap EFS seeds done (IDs in $STATE)"
exit 0
