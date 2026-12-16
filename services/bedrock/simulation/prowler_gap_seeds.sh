#!/bin/bash
###############################################################################
# Amazon Bedrock / AgentCore seeds for the Prowler-gap rules (lane notes L4).
#
# Account-level rules (one state per account and Region; this seeds the bad
# state, PG_BEDROCK_GOOD=1 seeds the good one instead):
#   bedrockModelInvocationLoggingNoText    logging with textDataDeliveryEnabled=false
#   bedrockModelInvocationLogsNotEncrypted log group /ssv2-pg/bedrock-bad without KMS
#   bedrockNoPromptManagement              logging on, no prompt
#   bedrockVpcEndpointsMissing             the default VPC (has ENIs) has no Bedrock
#                                          endpoints; VPC ssv2-pg-good-bedrock-vpc has
#                                          all five interface endpoints (good)
# Per-resource rules:
#   bedrockACRuntimeJwtNoAuthHeader  runtime ssv2_pg_bad_jwt_rt (JWT, no Authorization
#                                    header) / ssv2_pg_good_jwt_rt (header allowed)
#   bedrockCustomModelNoCMK          customization job -> ssv2-pg-bad-cm (no CMK) /
#                                    ssv2-pg-good-cm (customModelKmsKeyId)
#   bedrockInvocationJobOutputNoCMK  batch job ssv2-pg-bad-inv / ssv2-pg-good-inv
#   bedrockAgentRoleShared / bedrockImportedModelNoCMK: not seedable on the AWS
#     Emulator (CreateAgent is refused: "Maintenance Mode"; ListImportedModels
#     is not implemented)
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
MODEL=amazon.nova-lite-v1:0

br() { aws bedrock "$@" --region "$REGION"; }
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

role() {  # role <name> <service> <policy-json>
    aws iam create-role --role-name "$1" --assume-role-policy-document \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"$2\"},\"Action\":\"sts:AssumeRole\",\"Condition\":{\"StringEquals\":{\"aws:SourceAccount\":\"$ACCOUNT_ID\"}}}]}" >/dev/null
    save ROLE "$1"
    aws iam put-role-policy --role-name "$1" --policy-name seed --policy-document "$3"
}

seed_base() {
    local bucket="$P-bedrock-$ACCOUNT_ID"
    aws s3api create-bucket --bucket "$bucket" --region "$REGION" >/dev/null
    save BUCKET "$bucket"
    printf '{"prompt": "hi", "completion": "hello"}\n' >"$TMP/train.jsonl"
    printf '{"recordId": "1", "modelInput": {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]}}\n' >"$TMP/batch.jsonl"
    aws s3 cp "$TMP/train.jsonl" "s3://$bucket/train/train.jsonl" --region "$REGION" >/dev/null
    aws s3 cp "$TMP/batch.jsonl" "s3://$bucket/batch/in.jsonl" --region "$REGION" >/dev/null
    role "$P-bedrock" bedrock.amazonaws.com \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:PutObject\",\"s3:ListBucket\"],\"Resource\":[\"arn:aws:s3:::$bucket\",\"arn:aws:s3:::$bucket/*\"]},{\"Effect\":\"Allow\",\"Action\":[\"logs:CreateLogStream\",\"logs:PutLogEvents\",\"kms:GenerateDataKey\",\"kms:Decrypt\"],\"Resource\":\"*\"}]}"
    save KEY "$(aws kms create-key --region "$REGION" --description "$P-bedrock" --query KeyMetadata.KeyId --output text)"
    sleep 2
}

seed_logging() {
    local lg text=false
    lg="/$P/bedrock-bad"
    [ "${PG_BEDROCK_GOOD:-0}" = 1 ] && { lg="/$P/bedrock-good"; text=true; }
    if [ "${PG_BEDROCK_GOOD:-0}" = 1 ]; then
        aws logs create-log-group --region "$REGION" --log-group-name "$lg" \
            --kms-key-id "arn:aws:kms:$REGION:$ACCOUNT_ID:key/$(get KEY)"
    else
        aws logs create-log-group --region "$REGION" --log-group-name "$lg"
    fi
    save LOG_GROUP "$lg"
    br put-model-invocation-logging-configuration --logging-config \
        "cloudWatchConfig={logGroupName=$lg,roleArn=arn:aws:iam::${ACCOUNT_ID}:role/$P-bedrock},textDataDeliveryEnabled=$text,imageDataDeliveryEnabled=false,embeddingDataDeliveryEnabled=false"
    save LOGGING set
    if [ "${PG_BEDROCK_GOOD:-0}" = 1 ]; then
        save PROMPT "$(aws bedrock-agent create-prompt --region "$REGION" --name "$P-good-prompt" --query id --output text)"
    fi
}

seed_vpc_endpoints() {
    local vpc az sub sg svc
    az=$(aws ec2 describe-availability-zones --region "$REGION" --query 'AvailabilityZones[0].ZoneName' --output text)
    vpc=$(aws ec2 create-vpc --region "$REGION" --cidr-block 10.95.0.0/16 \
        --tag-specifications "ResourceType=vpc,Tags=[{Key=Name,Value=$P-good-bedrock-vpc}]" --query Vpc.VpcId --output text)
    save VPC "$vpc"
    sub=$(aws ec2 create-subnet --region "$REGION" --vpc-id "$vpc" --cidr-block 10.95.1.0/24 --availability-zone "$az" \
        --query Subnet.SubnetId --output text)
    save SUBNET "$sub"
    sg=$(aws ec2 create-security-group --region "$REGION" --group-name "$P-bedrock-vpce" --description "$P-bedrock-vpce" \
        --vpc-id "$vpc" --query GroupId --output text)
    save SG "$sg"
    for svc in bedrock bedrock-runtime bedrock-agent bedrock-agent-runtime bedrock-mantle; do
        save VPCE "$(aws ec2 create-vpc-endpoint --region "$REGION" --vpc-id "$vpc" --vpc-endpoint-type Interface \
            --service-name "com.amazonaws.$REGION.$svc" --subnet-ids "$sub" --security-group-ids "$sg" \
            --no-private-dns-enabled --query VpcEndpoint.VpcEndpointId --output text)"
    done
}

runtime() {  # runtime <name> <header>
    save RUNTIME "$(aws bedrock-agentcore-control create-agent-runtime --region "$REGION" --agent-runtime-name "$1" \
        --agent-runtime-artifact "containerConfiguration={containerUri=$ACCOUNT_ID.dkr.ecr.$REGION.amazonaws.com/ssv2-pg-agent:latest}" \
        --role-arn "arn:aws:iam::${ACCOUNT_ID}:role/$P-agentcore" --network-configuration networkMode=PUBLIC \
        --authorizer-configuration 'customJWTAuthorizer={discoveryUrl=https://idp.ssv2-pg.example.com/.well-known/openid-configuration,allowedAudience=[ssv2-pg]}' \
        --request-header-configuration "requestHeaderAllowlist=[$2]" --query agentRuntimeId --output text)"
}

seed_runtimes() {
    role "$P-agentcore" bedrock-agentcore.amazonaws.com \
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:PutLogEvents","Resource":"*"}]}'
    runtime ssv2_pg_bad_jwt_rt X-Amzn-Bedrock-AgentCore-Runtime-Custom-Tenant
    runtime ssv2_pg_good_jwt_rt Authorization
}

custom_model() {  # custom_model <job> <model> [kms-key]
    local kms=()
    [ -n "${3:-}" ] && kms=(--custom-model-kms-key-id "$3")
    save JOB "$(br create-model-customization-job --job-name "$1" --custom-model-name "$2" \
        --role-arn "arn:aws:iam::${ACCOUNT_ID}:role/$P-bedrock" --base-model-identifier amazon.titan-text-express-v1 \
        --training-data-config "s3Uri=s3://$(get BUCKET)/train/train.jsonl" \
        --output-data-config "s3Uri=s3://$(get BUCKET)/out/$1/" \
        --hyper-parameters epochCount=1 "${kms[@]}" --query jobArn --output text)"
    save CUSTOM_MODEL "$2"
}

seed_custom_models() {
    custom_model "$P-bad-cm-job" "$P-bad-cm"
    custom_model "$P-good-cm-job" "$P-good-cm" "arn:aws:kms:$REGION:$ACCOUNT_ID:key/$(get KEY)"
}

invocation_job() {  # invocation_job <name> [kms-key]
    local out="s3OutputDataConfig={s3Uri=s3://$(get BUCKET)/batch/out/$1/}"
    [ -n "${2:-}" ] && out="s3OutputDataConfig={s3Uri=s3://$(get BUCKET)/batch/out/$1/,s3EncryptionKeyId=$2}"
    save INVOCATION_JOB "$(br create-model-invocation-job --job-name "$1" \
        --role-arn "arn:aws:iam::${ACCOUNT_ID}:role/$P-bedrock" --model-id "$MODEL" \
        --input-data-config "s3InputDataConfig={s3Uri=s3://$(get BUCKET)/batch/in.jsonl}" \
        --output-data-config "$out" --query jobArn --output text)"
}

seed_invocation_jobs() {
    invocation_job "$P-bad-inv"
    invocation_job "$P-good-inv" "arn:aws:kms:$REGION:$ACCOUNT_ID:key/$(get KEY)"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(all INVOCATION_JOB); do br stop-model-invocation-job --job-identifier "$v" 2>/dev/null || true; done
    for v in $(all JOB); do br stop-model-customization-job --job-identifier "$v" 2>/dev/null || true; done
    for v in $(all CUSTOM_MODEL); do br delete-custom-model --model-identifier "$v" 2>/dev/null || true; done
    for v in $(all RUNTIME); do aws bedrock-agentcore-control delete-agent-runtime --region "$REGION" --agent-runtime-id "$v" >/dev/null 2>&1 || true; done
    for v in $(all PROMPT); do aws bedrock-agent delete-prompt --region "$REGION" --prompt-identifier "$v" >/dev/null 2>&1 || true; done
    [ -n "$(get LOGGING)" ] && br delete-model-invocation-logging-configuration 2>/dev/null
    for v in $(all LOG_GROUP); do aws logs delete-log-group --region "$REGION" --log-group-name "$v" 2>/dev/null || true; done
    for v in $(all VPCE); do aws ec2 delete-vpc-endpoints --region "$REGION" --vpc-endpoint-ids "$v" >/dev/null 2>&1 || true; done
    v=$(get SG); [ -n "$v" ] && aws ec2 delete-security-group --region "$REGION" --group-id "$v" 2>/dev/null
    v=$(get SUBNET); [ -n "$v" ] && aws ec2 delete-subnet --region "$REGION" --subnet-id "$v" 2>/dev/null
    v=$(get VPC); [ -n "$v" ] && aws ec2 delete-vpc --region "$REGION" --vpc-id "$v" 2>/dev/null
    for v in $(all ROLE); do aws iam delete-role-policy --role-name "$v" --policy-name seed 2>/dev/null; aws iam delete-role --role-name "$v" 2>/dev/null || true; done
    v=$(get KEY); [ -n "$v" ] && aws kms schedule-key-deletion --region "$REGION" --key-id "$v" --pending-window-in-days 7 >/dev/null 2>&1
    v=$(get BUCKET); [ -n "$v" ] && aws s3 rb "s3://$v" --force --region "$REGION" >/dev/null 2>&1
    rm -f "$STATE"
    echo "Prowler-gap Bedrock seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap Bedrock seeds"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text) || { echo "SKIP prowler-gap Bedrock seeds"; exit 0; }
seed "role, key, bucket, training data" seed_base
seed "bedrockModelInvocationLoggingNoText/bedrockModelInvocationLogsNotEncrypted/bedrockNoPromptManagement" seed_logging
seed "bedrockVpcEndpointsMissing (good VPC)" seed_vpc_endpoints
seed bedrockACRuntimeJwtNoAuthHeader seed_runtimes
seed bedrockCustomModelNoCMK seed_custom_models
seed bedrockInvocationJobOutputNoCMK seed_invocation_jobs
echo "SKIP bedrockAgentRoleShared: CreateAgent refused by the AWS Emulator (Maintenance Mode)"
echo "SKIP bedrockImportedModelNoCMK: ListImportedModels not implemented by the AWS Emulator"
echo "=== Prowler-gap Bedrock seeds done (IDs in $STATE)"
exit 0
