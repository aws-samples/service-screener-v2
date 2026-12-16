#!/bin/bash
###############################################################################
# KMS seeds for the Prowler-gap rule kmsCmkMultiRegion (lane notes L7).
#
#   alias/ssv2-pg-bad-kmsCmkMultiRegion : multi-Region primary key
#   alias/ssv2-pg-good-kmsCmkMultiRegion: single-Region key
# Optional: a failure prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # schedule deletion (7 days) of what this created
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
P=ssv2-pg

kms() { aws kms "$@" --region "$REGION"; }
save() { [ -n "$2" ] || { echo "no value for $1"; return 1; }; echo "$1=$2" >>"$STATE"; echo "  $1=$2"; }
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}

key() {  # key <alias> <extra args...>
    local alias=$1 id; shift
    id=$(kms create-key --description "$alias" --tags TagKey=ServiceScreenerTest,TagValue=prowler-gap "$@" \
        --query KeyMetadata.KeyId --output text)
    kms create-alias --alias-name "alias/$alias" --target-key-id "$id"
    save KEY "$id"; save ALIAS "alias/$alias"
}

seed_keys() {
    key "$P-bad-kmsCmkMultiRegion" --multi-region
    key "$P-good-kmsCmkMultiRegion" --no-multi-region
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^ALIAS=' "$STATE" | cut -d= -f2); do kms delete-alias --alias-name "$v" 2>/dev/null || true; done
    for v in $(grep '^KEY=' "$STATE" | cut -d= -f2); do
        kms schedule-key-deletion --key-id "$v" --pending-window-in-days 7 >/dev/null 2>&1 || true
    done
    rm -f "$STATE"
    echo "Prowler-gap KMS seeds scheduled for deletion"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap KMS seeds"
seed kmsCmkMultiRegion seed_keys
echo "=== Prowler-gap KMS seeds done (IDs in $STATE)"
exit 0
