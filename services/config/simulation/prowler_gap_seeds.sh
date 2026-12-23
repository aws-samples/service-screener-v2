#!/bin/bash
###############################################################################
# AWS Config seed for the Prowler-gap rule configRecorderNotServiceLinkedRole (L7).
#
# One recorder per account and Region, so one scan shows one state. On the AWS
# Emulator only (create_test_resources.sh explains why Config is never changed
# on a real account), and only when the Region has no recorder yet, this
# creates and starts recorder "default" with the custom role
# ssv2-pg-bad-config-recorder (bad state). PG_CONFIG_GOOD=1 uses
# AWSServiceRoleForConfig instead (good state).
# Optional: a failure prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # stop + delete what this script created
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
P=ssv2-pg

cfg() { aws configservice "$@" --region "$REGION"; }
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
on_emulator() { case "${AWS_ENDPOINT_URL:-}" in https://127.0.0.1:*|http://127.0.0.1:*|https://localhost:*|http://localhost:*) return 0 ;; esac; return 1; }

seed_recorder() {
    local acct role bucket n
    if ! on_emulator; then echo "not on the AWS Emulator: AWS Config is left alone"; return 0; fi
    n=$(cfg describe-configuration-recorders --query 'length(ConfigurationRecorders)' --output text)
    if [ "$n" != 0 ]; then echo "a recorder already exists: left alone"; return 0; fi
    acct=$(aws sts get-caller-identity --query Account --output text)
    if [ "${PG_CONFIG_GOOD:-0}" = 1 ]; then
        aws iam create-service-linked-role --aws-service-name config.amazonaws.com >/dev/null 2>&1 || true
        role="arn:aws:iam::${acct}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
    else
        aws iam create-role --role-name "$P-bad-config-recorder" --assume-role-policy-document \
            "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"config.amazonaws.com\"},\"Action\":\"sts:AssumeRole\",\"Condition\":{\"StringEquals\":{\"aws:SourceAccount\":\"$acct\"}}}]}" >/dev/null
        save ROLE "$P-bad-config-recorder"
        role="arn:aws:iam::${acct}:role/$P-bad-config-recorder"
    fi
    bucket="$P-config-$acct"
    aws s3api create-bucket --bucket "$bucket" --region "$REGION" >/dev/null
    save BUCKET "$bucket"
    aws s3api put-bucket-policy --bucket "$bucket" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"config.amazonaws.com\"},\"Action\":[\"s3:GetBucketAcl\",\"s3:ListBucket\"],\"Resource\":\"arn:aws:s3:::$bucket\"},{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"config.amazonaws.com\"},\"Action\":\"s3:PutObject\",\"Resource\":\"arn:aws:s3:::$bucket/AWSLogs/$acct/Config/*\",\"Condition\":{\"StringEquals\":{\"s3:x-amz-acl\":\"bucket-owner-full-control\"}}}]}"
    cfg put-configuration-recorder --configuration-recorder "name=default,roleARN=$role" \
        --recording-group allSupported=true,includeGlobalResourceTypes=false
    save RECORDER default
    cfg put-delivery-channel --delivery-channel "name=default,s3BucketName=$bucket"
    cfg start-configuration-recorder --configuration-recorder-name default
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    if [ -n "$(get RECORDER)" ]; then
        cfg stop-configuration-recorder --configuration-recorder-name default 2>/dev/null || true
        cfg delete-delivery-channel --delivery-channel-name default 2>/dev/null || true
        cfg delete-configuration-recorder --configuration-recorder-name default 2>/dev/null || true
    fi
    v=$(get ROLE); [ -n "$v" ] && aws iam delete-role --role-name "$v" 2>/dev/null
    v=$(get BUCKET); [ -n "$v" ] && aws s3 rb "s3://$v" --force --region "$REGION" >/dev/null 2>&1
    rm -f "$STATE"
    echo "Prowler-gap Config seed cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap Config seed"
seed "configRecorderNotServiceLinkedRole (emulator only)" seed_recorder
echo "=== Prowler-gap Config seed done (IDs in $STATE)"
exit 0
