#!/bin/bash
###############################################################################
# DynamoDB Accelerator (DAX) seeds for the Prowler-gap rules (lane notes L5).
#
#   bad  ssv2-pg-bad-dax : SSE off, endpoint encryption NONE, 1 node
#   good ssv2-pg-good-dax: SSE on, TLS, 3 nodes in 3 AZs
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

dax() { aws dax "$@" --region "$REGION"; }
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

seed_dax() {
    local acct role vpc subnets azs
    acct=$(aws sts get-caller-identity --query Account --output text)
    aws iam create-role --role-name "$P-dax" --assume-role-policy-document \
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"dax.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
    save ROLE "$P-dax"
    role="arn:aws:iam::${acct}:role/$P-dax"
    vpc=$(aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
    subnets=$(aws ec2 describe-subnets --region "$REGION" --filters "Name=vpc-id,Values=$vpc" \
        --query 'sort_by(Subnets,&AvailabilityZone)[0:3].SubnetId' --output text)
    azs=$(aws ec2 describe-subnets --region "$REGION" --filters "Name=vpc-id,Values=$vpc" \
        --query 'sort_by(Subnets,&AvailabilityZone)[0:3].AvailabilityZone' --output text)
    # shellcheck disable=SC2086
    dax create-subnet-group --subnet-group-name "$P-dax" --subnet-ids $subnets >/dev/null
    save SUBNET_GROUP "$P-dax"
    dax create-cluster --cluster-name "$P-bad-dax" --node-type dax.t3.small --replication-factor 1 \
        --iam-role-arn "$role" --subnet-group-name "$P-dax" --sse-specification Enabled=false \
        --cluster-endpoint-encryption-type NONE >/dev/null
    save CLUSTER "$P-bad-dax"
    # shellcheck disable=SC2086
    dax create-cluster --cluster-name "$P-good-dax" --node-type dax.t3.small --replication-factor 3 \
        --availability-zones $azs --iam-role-arn "$role" --subnet-group-name "$P-dax" \
        --sse-specification Enabled=true --cluster-endpoint-encryption-type TLS >/dev/null
    save CLUSTER "$P-good-dax"
    # The scan skips clusters still in "creating".
    local i st
    for i in $(seq 60); do
        st=$(dax describe-clusters --cluster-names "$P-bad-dax" "$P-good-dax" --query 'Clusters[].Status' --output text)
        [ "$st" = "available	available" ] && return 0
        sleep 5
    done
    echo "clusters not available after 300s: $st"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^CLUSTER=' "$STATE" | cut -d= -f2); do dax delete-cluster --cluster-name "$v" >/dev/null 2>&1 || true; done
    v=$(get SUBNET_GROUP); [ -n "$v" ] && dax delete-subnet-group --subnet-group-name "$v" >/dev/null 2>&1
    v=$(get ROLE); [ -n "$v" ] && aws iam delete-role --role-name "$v" 2>/dev/null
    rm -f "$STATE"
    echo "Prowler-gap DAX seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap DAX seeds"
seed "daxEncryptionAtRestDisabled/daxEncryptionInTransitDisabled/daxSingleAz" seed_dax
echo "=== Prowler-gap DAX seeds done (IDs in $STATE)"
exit 0
