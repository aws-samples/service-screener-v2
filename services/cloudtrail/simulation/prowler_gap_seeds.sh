#!/bin/bash
###############################################################################
# CloudTrail seeds for the Prowler-gap rules (lane notes L7).
#
#   cloudtrailAgentCoreDataEventsMissing: an AgentCore runtime
#     (ssv2_pg_bad_agentcore_rt) and no trail selecting its data events = the
#     bad state of this Region. PG_AGENTCORE_GOOD=1 also adds trail
#     ssv2-pg-good-agentcore with resources.type = AWS::BedrockAgentCore::Runtime
#     (good state).
#   cloudtrailThreat*: not seeded. They need LookupEvents records from an
#     identity other than the scanner; AWS Emulator 1.0.1016 records every call
#     (an IAM user's access key included) as user/emulator, the scanner itself.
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
get() { grep -m1 "^$1=" "$STATE" 2>/dev/null | cut -d= -f2-; }
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}

seed_agentcore() {
    local acct
    acct=$(aws sts get-caller-identity --query Account --output text)
    aws iam create-role --role-name "$P-agentcore-rt" --assume-role-policy-document \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"bedrock-agentcore.amazonaws.com\"},\"Action\":\"sts:AssumeRole\",\"Condition\":{\"StringEquals\":{\"aws:SourceAccount\":\"$acct\"}}}]}" >/dev/null
    save ROLE "$P-agentcore-rt"
    save RUNTIME "$(aws bedrock-agentcore-control create-agent-runtime --region "$REGION" \
        --agent-runtime-name ssv2_pg_bad_agentcore_rt \
        --agent-runtime-artifact "containerConfiguration={containerUri=$acct.dkr.ecr.$REGION.amazonaws.com/ssv2-pg-agent:latest}" \
        --role-arn "arn:aws:iam::${acct}:role/$P-agentcore-rt" --network-configuration networkMode=PUBLIC \
        --query agentRuntimeId --output text)"
    [ "${PG_AGENTCORE_GOOD:-0}" = 1 ] || return 0
    local bucket="$P-ct-agentcore-$acct"
    aws s3api create-bucket --bucket "$bucket" --region "$REGION" >/dev/null
    save BUCKET "$bucket"
    aws s3api put-bucket-policy --bucket "$bucket" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:GetBucketAcl\",\"Resource\":\"arn:aws:s3:::$bucket\"},{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:PutObject\",\"Resource\":\"arn:aws:s3:::$bucket/AWSLogs/$acct/*\"}]}"
    aws cloudtrail create-trail --region "$REGION" --name "$P-good-agentcore" --s3-bucket-name "$bucket" >/dev/null
    save TRAIL "$P-good-agentcore"
    aws cloudtrail put-event-selectors --region "$REGION" --trail-name "$P-good-agentcore" --advanced-event-selectors \
        '[{"Name":"AgentCore runtime data events","FieldSelectors":[{"Field":"eventCategory","Equals":["Data"]},{"Field":"resources.type","Equals":["AWS::BedrockAgentCore::Runtime"]}]}]' >/dev/null
    aws cloudtrail start-logging --region "$REGION" --name "$P-good-agentcore"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^TRAIL=' "$STATE" | cut -d= -f2); do aws cloudtrail delete-trail --region "$REGION" --name "$v" 2>/dev/null || true; done
    v=$(get BUCKET); [ -n "$v" ] && aws s3 rb "s3://$v" --force --region "$REGION" >/dev/null 2>&1
    for v in $(grep '^RUNTIME=' "$STATE" | cut -d= -f2); do
        aws bedrock-agentcore-control delete-agent-runtime --region "$REGION" --agent-runtime-id "$v" >/dev/null 2>&1 || true
    done
    v=$(get ROLE); [ -n "$v" ] && aws iam delete-role --role-name "$v" 2>/dev/null
    rm -f "$STATE"
    echo "Prowler-gap CloudTrail seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap CloudTrail seeds"
seed "cloudtrailAgentCoreDataEventsMissing (bad state)" seed_agentcore
echo "SKIP cloudtrailThreat*: the AWS Emulator logs every call as the scanner's own identity"
echo "=== Prowler-gap CloudTrail seeds done (IDs in $STATE)"
exit 0
