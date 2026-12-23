#!/bin/bash
###############################################################################
# SageMaker seeds for the Prowler-gap rules (lane notes L4).
#
#   EndpointConfigKmsEncryption   ssv2-pg-bad-ec (no KmsKeyId) / ssv2-pg-good-ec (KmsKeyId)
#   FeatureGroupOfflineStoreNoCmk ssv2-pg-bad-fg / ssv2-pg-good-fg (offline store KmsKeyId)
#   DomainSsoNotConfigured        ssv2-pg-bad-domain (AuthMode IAM); the good
#                                 case needs an IAM Identity Center instance
#   ModelRegistryNoApprovedModel  account-level: model ssv2-pg-model and group
#                                 ssv2-pg-bad-mpg with no approved package (bad
#                                 state); PG_SAGEMAKER_GOOD=1 adds an Approved
#                                 package (good state)
#   ModelMonitorNotScheduled / ClarifyNotUsed: need ListMonitoringSchedules /
#                                 ListProcessingJobs, which the AWS Emulator
#                                 does not implement; nothing is seeded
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
IMAGE_ACCOUNT=683313688378   # SageMaker scikit-learn images, us-east-1

sm() { aws sagemaker "$@" --region "$REGION"; }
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

seed_base() {
    local bucket
    bucket="$P-sagemaker-$ACCOUNT_ID"
    aws s3api create-bucket --bucket "$bucket" --region "$REGION" >/dev/null
    save BUCKET "$bucket"
    aws iam create-role --role-name "$P-sagemaker" --assume-role-policy-document \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"sagemaker.amazonaws.com\"},\"Action\":\"sts:AssumeRole\",\"Condition\":{\"StringEquals\":{\"aws:SourceAccount\":\"$ACCOUNT_ID\"}}}]}" >/dev/null
    save ROLE "$P-sagemaker"
    aws iam put-role-policy --role-name "$P-sagemaker" --policy-name seed --policy-document \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:PutObject\",\"s3:GetBucketAcl\",\"s3:PutObjectAcl\",\"s3:ListBucket\"],\"Resource\":[\"arn:aws:s3:::$bucket\",\"arn:aws:s3:::$bucket/*\"]},{\"Effect\":\"Allow\",\"Action\":[\"glue:CreateTable\",\"glue:GetTable\",\"glue:CreateDatabase\",\"glue:GetDatabase\",\"kms:GenerateDataKey\",\"kms:Decrypt\",\"ecr:GetAuthorizationToken\",\"ecr:BatchGetImage\",\"ecr:GetDownloadUrlForLayer\"],\"Resource\":\"*\"}]}"
    save KEY "$(aws kms create-key --region "$REGION" --description "$P-sagemaker" --query KeyMetadata.KeyId --output text)"
    sleep 2
    sm create-model --model-name "$P-model" --execution-role-arn "arn:aws:iam::${ACCOUNT_ID}:role/$P-sagemaker" \
        --primary-container "Image=$IMAGE_ACCOUNT.dkr.ecr.$REGION.amazonaws.com/sagemaker-scikit-learn:1.2-1-cpu-py3" >/dev/null
    save MODEL "$P-model"
}

seed_endpoint_configs() {
    local v="VariantName=main,ModelName=$P-model,InstanceType=ml.t2.medium,InitialInstanceCount=1"
    sm create-endpoint-config --endpoint-config-name "$P-bad-ec" --production-variants "$v" >/dev/null
    save ENDPOINT_CONFIG "$P-bad-ec"
    sm create-endpoint-config --endpoint-config-name "$P-good-ec" --production-variants "$v" --kms-key-id "$(get KEY)" >/dev/null
    save ENDPOINT_CONFIG "$P-good-ec"
}

feature_group() {  # feature_group <name> <s3-storage-config>
    sm create-feature-group --feature-group-name "$1" --record-identifier-feature-name id \
        --event-time-feature-name ts --feature-definitions FeatureName=id,FeatureType=String FeatureName=ts,FeatureType=String \
        --offline-store-config "S3StorageConfig={$2}" --role-arn "arn:aws:iam::${ACCOUNT_ID}:role/$P-sagemaker" >/dev/null
    save FEATURE_GROUP "$1"
}

seed_feature_groups() {
    feature_group "$P-bad-fg" "S3Uri=s3://$(get BUCKET)/fg-bad"
    feature_group "$P-good-fg" "S3Uri=s3://$(get BUCKET)/fg-good,KmsKeyId=$(get KEY)"
}

seed_domain() {
    local vpc sub
    vpc=$(aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
    sub=$(aws ec2 describe-subnets --region "$REGION" --filters "Name=vpc-id,Values=$vpc" \
        --query 'sort_by(Subnets,&AvailabilityZone)[0].SubnetId' --output text)
    save DOMAIN "$(sm create-domain --domain-name "$P-bad-domain" --auth-mode IAM --vpc-id "$vpc" --subnet-ids "$sub" \
        --default-user-settings "ExecutionRole=arn:aws:iam::${ACCOUNT_ID}:role/$P-sagemaker" \
        --query DomainArn --output text | sed 's|.*/||')"
}

seed_registry() {
    sm create-model-package-group --model-package-group-name "$P-bad-mpg" >/dev/null
    save PACKAGE_GROUP "$P-bad-mpg"
    [ "${PG_SAGEMAKER_GOOD:-0}" = 1 ] || return 0
    sm create-model-package-group --model-package-group-name "$P-good-mpg" >/dev/null
    save PACKAGE_GROUP "$P-good-mpg"
    sm create-model-package --model-package-group-name "$P-good-mpg" --model-approval-status Approved \
        --inference-specification "{\"Containers\":[{\"Image\":\"$IMAGE_ACCOUNT.dkr.ecr.$REGION.amazonaws.com/sagemaker-scikit-learn:1.2-1-cpu-py3\"}],\"SupportedContentTypes\":[\"text/csv\"],\"SupportedResponseMIMETypes\":[\"text/csv\"]}" >/dev/null
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v p
    for v in $(all PACKAGE_GROUP); do
        for p in $(sm list-model-packages --model-package-group-name "$v" --query 'ModelPackageSummaryList[].ModelPackageArn' --output text 2>/dev/null); do
            sm delete-model-package --model-package-name "$p" 2>/dev/null || true
        done
        sm delete-model-package-group --model-package-group-name "$v" 2>/dev/null || true
    done
    for v in $(all DOMAIN); do sm delete-domain --domain-id "$v" --retention-policy HomeEfsFileSystem=Delete 2>/dev/null || true; done
    for v in $(all FEATURE_GROUP); do sm delete-feature-group --feature-group-name "$v" 2>/dev/null || true; done
    for v in $(all ENDPOINT_CONFIG); do sm delete-endpoint-config --endpoint-config-name "$v" 2>/dev/null || true; done
    for v in $(all MODEL); do sm delete-model --model-name "$v" 2>/dev/null || true; done
    v=$(get KEY); [ -n "$v" ] && aws kms schedule-key-deletion --region "$REGION" --key-id "$v" --pending-window-in-days 7 >/dev/null 2>&1
    v=$(get ROLE); [ -n "$v" ] && { aws iam delete-role-policy --role-name "$v" --policy-name seed 2>/dev/null
        aws iam delete-role --role-name "$v" 2>/dev/null; }
    v=$(get BUCKET); [ -n "$v" ] && aws s3 rb "s3://$v" --force --region "$REGION" >/dev/null 2>&1
    rm -f "$STATE"
    echo "Prowler-gap SageMaker seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap SageMaker seeds"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text) || { echo "SKIP prowler-gap SageMaker seeds"; exit 0; }
seed "role, key, bucket, model" seed_base
seed EndpointConfigKmsEncryption seed_endpoint_configs
seed FeatureGroupOfflineStoreNoCmk seed_feature_groups
seed "DomainSsoNotConfigured (bad)" seed_domain
seed "ModelRegistryNoApprovedModel (bad state)" seed_registry
echo "SKIP ModelMonitorNotScheduled/ClarifyNotUsed: ListMonitoringSchedules/ListProcessingJobs not implemented by the AWS Emulator"
echo "=== Prowler-gap SageMaker seeds done (IDs in $STATE)"
exit 0
