#!/bin/bash
###############################################################################
# EKS seeds for the Prowler-gap rules (lane notes L6).
#
#   ssv2-pg-bad-eks : deletionProtection false, vpc-cni add-on with
#                     {"enableNetworkPolicy":"false"}
#   ssv2-pg-good-eks: deletionProtection true, vpc-cni add-on with
#                     {"enableNetworkPolicy":"true"}
#   eksNoClusterSecurityGroup: EKS always sets clusterSecurityGroupId, so the
#   bad case cannot be seeded; both clusters are good cases.
# Optional: a failure prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # delete what this script created
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
P=ssv2-pg

eks() { aws eks "$@" --region "$REGION"; }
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

cluster() {  # cluster <name> <--deletion-protection|--no-deletion-protection> <enableNetworkPolicy>
    local acct vpc subnets
    acct=$(aws sts get-caller-identity --query Account --output text)
    vpc=$(aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
    subnets=$(aws ec2 describe-subnets --region "$REGION" --filters "Name=vpc-id,Values=$vpc" \
        --query 'sort_by(Subnets,&AvailabilityZone)[0:2].SubnetId' --output text | tr '\t' ',')
    eks create-cluster --name "$1" --role-arn "arn:aws:iam::${acct}:role/$P-eks" \
        --resources-vpc-config "subnetIds=$subnets,endpointPublicAccess=false,endpointPrivateAccess=true" \
        "$2" >/dev/null
    save CLUSTER "$1"
    eks wait cluster-active --name "$1"
    eks create-addon --cluster-name "$1" --addon-name vpc-cni \
        --configuration-values "{\"enableNetworkPolicy\":\"$3\"}" >/dev/null
}

seed_role() {
    aws iam create-role --role-name "$P-eks" --assume-role-policy-document \
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"eks.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
    save ROLE "$P-eks"
    aws iam attach-role-policy --role-name "$P-eks" --policy-arn arn:aws:iam::aws:policy/AmazonEKSClusterPolicy
}

seed_bad() { cluster "$P-bad-eks" --no-deletion-protection false; }
seed_good() { cluster "$P-good-eks" --deletion-protection true; }

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^CLUSTER=' "$STATE" | cut -d= -f2); do
        eks update-cluster-config --name "$v" --no-deletion-protection >/dev/null 2>&1 || true
        eks delete-addon --cluster-name "$v" --addon-name vpc-cni >/dev/null 2>&1 || true
        eks delete-cluster --name "$v" >/dev/null 2>&1 || true
    done
    for v in $(grep '^CLUSTER=' "$STATE" | cut -d= -f2); do eks wait cluster-deleted --name "$v" 2>/dev/null || true; done
    v=$(get ROLE); [ -n "$v" ] && { aws iam detach-role-policy --role-name "$v" --policy-arn arn:aws:iam::aws:policy/AmazonEKSClusterPolicy 2>/dev/null
        aws iam delete-role --role-name "$v" 2>/dev/null; }
    rm -f "$STATE"
    echo "Prowler-gap EKS seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap EKS seeds"
seed "cluster role" seed_role
seed "eksDeletionProtectionDisabled/eksVpcCniNetworkPolicyDisabled (bad)" seed_bad
seed "eksDeletionProtectionDisabled/eksVpcCniNetworkPolicyDisabled (good)" seed_good
echo "SKIP eksNoClusterSecurityGroup (bad): EKS always returns clusterSecurityGroupId"
echo "=== Prowler-gap EKS seeds done (IDs in $STATE)"
exit 0
