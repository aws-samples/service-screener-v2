#!/bin/bash
###############################################################################
# S3 seeds for the Prowler-gap rule S3MultiRegionAccessPointBPA (L7).
#
#   ssv2-pg-bad-mrap : Multi-Region Access Point with BlockPublicAcls=false
#   ssv2-pg-good-mrap: all four Block Public Access settings true
# MRAP calls use the <account>.s3-control host prefix, which the AWS Emulator
# endpoint cannot serve, so on the emulator this SKIPs. Creation is
# asynchronous on AWS (minutes).
# Optional: a failure prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # delete what this script created
###############################################################################
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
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

mrap() {  # mrap <name> <bucket> <BlockPublicAcls>
    aws s3api create-bucket --bucket "$2" --region "$REGION" >/dev/null
    save BUCKET "$2"
    # MRAP control-plane calls go to us-west-2.
    aws s3control create-multi-region-access-point --region us-west-2 --account-id "$ACCOUNT_ID" \
        --details "{\"Name\":\"$1\",\"PublicAccessBlock\":{\"BlockPublicAcls\":$3,\"IgnorePublicAcls\":true,\"BlockPublicPolicy\":true,\"RestrictPublicBuckets\":true},\"Regions\":[{\"Bucket\":\"$2\"}]}" >/dev/null
    save MRAP "$1"
}

seed_mraps() {
    mrap "$P-bad-mrap" "$P-bad-mrap-$ACCOUNT_ID" false
    mrap "$P-good-mrap" "$P-good-mrap-$ACCOUNT_ID" true
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
    for v in $(grep '^MRAP=' "$STATE" | cut -d= -f2); do
        aws s3control delete-multi-region-access-point --region us-west-2 --account-id "$ACCOUNT_ID" \
            --details "Name=$v" >/dev/null 2>&1 || true
    done
    echo "MRAP deletion is asynchronous; delete buckets $(grep '^BUCKET=' "$STATE" | cut -d= -f2 | tr '\n' ' ')once it finishes."
    rm -f "$STATE"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap S3 seeds"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text) || { echo "SKIP prowler-gap S3 seeds"; exit 0; }
seed S3MultiRegionAccessPointBPA seed_mraps
echo "=== Prowler-gap S3 seeds done (IDs in $STATE)"
exit 0
