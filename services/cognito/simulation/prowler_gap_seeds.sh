#!/bin/bash
###############################################################################
# Cognito seeds for the Prowler-gap rule cognitoRecoverySmsPreferred (L6).
#
#   ssv2-pg-bad-cognitoRecoverySmsPreferred : verified_phone_number priority 1
#   ssv2-pg-good-cognitoRecoverySmsPreferred: verified_email priority 1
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

save() { [ -n "$2" ] || { echo "no value for $1"; return 1; }; echo "$1=$2" >>"$STATE"; echo "  $1=$2"; }
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}

pool() {  # pool <name> <first> <second>
    save USER_POOL "$(aws cognito-idp create-user-pool --region "$REGION" --pool-name "$1" \
        --account-recovery-setting "RecoveryMechanisms=[{Priority=1,Name=$2},{Priority=2,Name=$3}]" \
        --query UserPool.Id --output text)"
}

seed_pools() {
    pool "$P-bad-cognitoRecoverySmsPreferred" verified_phone_number verified_email
    pool "$P-good-cognitoRecoverySmsPreferred" verified_email verified_phone_number
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^USER_POOL=' "$STATE" | cut -d= -f2); do
        aws cognito-idp delete-user-pool --region "$REGION" --user-pool-id "$v" 2>/dev/null || true
    done
    rm -f "$STATE"
    echo "Prowler-gap Cognito seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap Cognito seeds"
seed cognitoRecoverySmsPreferred seed_pools
echo "=== Prowler-gap Cognito seeds done (IDs in $STATE)"
exit 0
