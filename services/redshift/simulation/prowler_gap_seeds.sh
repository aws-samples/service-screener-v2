#!/bin/bash
###############################################################################
# Redshift seeds for the Prowler-gap rule MultiAZDisabled (lane notes L5).
#
#   bad  ssv2-pg-bad-multiaz : ra3.xlplus, Multi-AZ off
#   good ssv2-pg-good-multiaz: ra3.xlplus, Multi-AZ on
#   (the existing dc2 cluster of create_test_resources.sh must stay quiet)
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

rs() { aws redshift "$@" --region "$REGION"; }
save() { [ -n "$2" ] || { echo "no value for $1"; return 1; }; echo "$1=$2" >>"$STATE"; echo "  $1=$2"; }
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}

cluster() {  # cluster <id> <extra args...>
    local id=$1; shift
    rs create-cluster --cluster-identifier "$id" --node-type ra3.xlplus --number-of-nodes 2 \
        --master-username admin --master-user-password 'Ssv2PgSeed-Passw0rd' --no-publicly-accessible \
        --encrypted "$@" >/dev/null
    save CLUSTER "$id"
}

seed_multiaz() {
    cluster "$P-bad-multiaz" --no-multi-az
    cluster "$P-good-multiaz" --multi-az
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^CLUSTER=' "$STATE" | cut -d= -f2); do
        rs delete-cluster --cluster-identifier "$v" --skip-final-cluster-snapshot >/dev/null 2>&1 || true
    done
    rm -f "$STATE"
    echo "Prowler-gap Redshift seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap Redshift seeds"
seed MultiAZDisabled seed_multiaz
echo "=== Prowler-gap Redshift seeds done (IDs in $STATE)"
exit 0
