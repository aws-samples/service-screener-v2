#!/bin/bash
###############################################################################
# ElastiCache seeds for the Prowler-gap rules (lane notes L5).
#
# One bad and one good replication group per rule, named ssv2-pg-bad-<rule> /
# ssv2-pg-good-<rule> (ElastiCache IDs are cut to 40 characters, so short
# forms are used). Optional: each rule runs in its own subshell, a failure
# prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # delete what this script created
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
P=ssv2-pg
TOKEN='Ssv2PgSeedAuthToken0123456789'   # emulator-only seed AUTH token

ec() { aws elasticache "$@" --region "$REGION"; }
save() { [ -n "$2" ] || { echo "no value for $1"; return 1; }; echo "$1=$2" >>"$STATE"; echo "  $1=$2"; }
get() { grep -m1 "^$1=" "$STATE" 2>/dev/null | cut -d= -f2-; }
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}

# Own VPC: one public subnet (default route to an internet gateway) and one private subnet.
seed_network() {
    local vpc igw rtb az pub priv
    az=$(aws ec2 describe-availability-zones --region "$REGION" --query 'AvailabilityZones[0].ZoneName' --output text)
    vpc=$(aws ec2 create-vpc --region "$REGION" --cidr-block 10.91.0.0/16 \
        --tag-specifications "ResourceType=vpc,Tags=[{Key=Name,Value=$P-elasticache}]" --query Vpc.VpcId --output text)
    save NET_VPC "$vpc"
    igw=$(aws ec2 create-internet-gateway --region "$REGION" --query InternetGateway.InternetGatewayId --output text)
    save NET_IGW "$igw"
    aws ec2 attach-internet-gateway --region "$REGION" --internet-gateway-id "$igw" --vpc-id "$vpc"
    rtb=$(aws ec2 create-route-table --region "$REGION" --vpc-id "$vpc" --query RouteTable.RouteTableId --output text)
    save NET_RTB "$rtb"
    aws ec2 create-route --region "$REGION" --route-table-id "$rtb" --destination-cidr-block 0.0.0.0/0 --gateway-id "$igw" >/dev/null
    pub=$(aws ec2 create-subnet --region "$REGION" --vpc-id "$vpc" --cidr-block 10.91.1.0/24 --availability-zone "$az" \
        --query Subnet.SubnetId --output text)
    priv=$(aws ec2 create-subnet --region "$REGION" --vpc-id "$vpc" --cidr-block 10.91.11.0/24 --availability-zone "$az" \
        --query Subnet.SubnetId --output text)
    save NET_SUBNET "$pub"; save NET_SUBNET "$priv"
    aws ec2 associate-route-table --region "$REGION" --route-table-id "$rtb" --subnet-id "$pub" >/dev/null
    ec create-cache-subnet-group --cache-subnet-group-name "$P-bad-public" \
        --cache-subnet-group-description "$P public subnet (bad PublicSubnet)" --subnet-ids "$pub" >/dev/null
    ec create-cache-subnet-group --cache-subnet-group-name "$P-good-private" \
        --cache-subnet-group-description "$P private subnet (good PublicSubnet)" --subnet-ids "$priv" >/dev/null
    save SUBNET_GROUP "$P-bad-public"; save SUBNET_GROUP "$P-good-private"
}

group() {  # group <id> <subnet-group> <extra args...>
    local id=$1 sg=$2; shift 2
    ec create-replication-group --replication-group-id "$id" --replication-group-description "$id" \
        --cache-node-type cache.t3.micro --num-cache-clusters 1 --cache-subnet-group-name "$sg" "$@" >/dev/null
    save GROUP "$id"
}

seed_groups() {
    # Bad: AutoMinorVersionUpgrade off, redis 5.0.6 without AUTH, public subnet.
    group "$P-bad-redis-noauth" "$P-bad-public" --engine redis --engine-version 5.0.6 --no-auto-minor-version-upgrade
    # Good: auto minor upgrade on, AUTH token with in-transit encryption, private subnet.
    group "$P-good-redis-auth" "$P-good-private" --engine redis --engine-version 5.0.6 --auto-minor-version-upgrade \
        --transit-encryption-enabled --auth-token "$TOKEN"
}

seed_valkey() {
    # RedisAuthDisabled on Valkey: no AUTH and no user group (bad) / user group (good).
    group "$P-bad-valkey-noauth" "$P-good-private" --engine valkey --engine-version 7.2 --auto-minor-version-upgrade
    ec create-user --user-id "$P-user" --user-name default --engine valkey --access-string "on ~* +@all" \
        --passwords "$TOKEN" >/dev/null
    save USER "$P-user"
    ec create-user-group --user-group-id "$P-ugroup" --engine valkey --user-ids "$P-user" >/dev/null
    save USER_GROUP "$P-ugroup"
    group "$P-good-valkey-rbac" "$P-good-private" --engine valkey --engine-version 7.2 --auto-minor-version-upgrade \
        --transit-encryption-enabled --user-group-ids "$P-ugroup"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^GROUP=' "$STATE" | cut -d= -f2); do ec delete-replication-group --replication-group-id "$v" >/dev/null 2>&1 || true; done
    for v in $(grep '^GROUP=' "$STATE" | cut -d= -f2); do ec wait replication-group-deleted --replication-group-id "$v" 2>/dev/null || true; done
    v=$(get USER_GROUP); [ -n "$v" ] && ec delete-user-group --user-group-id "$v" >/dev/null 2>&1
    v=$(get USER); [ -n "$v" ] && ec delete-user --user-id "$v" >/dev/null 2>&1
    for v in $(grep '^SUBNET_GROUP=' "$STATE" | cut -d= -f2); do ec delete-cache-subnet-group --cache-subnet-group-name "$v" 2>/dev/null || true; done
    for v in $(grep '^NET_SUBNET=' "$STATE" | cut -d= -f2); do aws ec2 delete-subnet --region "$REGION" --subnet-id "$v" 2>/dev/null || true; done
    v=$(get NET_RTB); [ -n "$v" ] && aws ec2 delete-route-table --region "$REGION" --route-table-id "$v" 2>/dev/null
    v=$(get NET_IGW); [ -n "$v" ] && aws ec2 detach-internet-gateway --region "$REGION" --internet-gateway-id "$v" --vpc-id "$(get NET_VPC)" 2>/dev/null
    [ -n "$v" ] && aws ec2 delete-internet-gateway --region "$REGION" --internet-gateway-id "$v" 2>/dev/null
    v=$(get NET_VPC); [ -n "$v" ] && aws ec2 delete-vpc --region "$REGION" --vpc-id "$v" 2>/dev/null
    rm -f "$STATE"
    echo "Prowler-gap ElastiCache seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap ElastiCache seeds"
seed "PublicSubnet network" seed_network
seed "AutoMinorVersionUpgrade/RedisAuthDisabled (redis 5.0.6)/PublicSubnet" seed_groups
seed "RedisAuthDisabled (valkey 7.2 + RBAC)" seed_valkey
echo "=== Prowler-gap ElastiCache seeds done (IDs in $STATE)"
exit 0
