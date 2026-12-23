#!/bin/bash
###############################################################################
# Lambda seeds for the Prowler-gap rules (lane notes L6).
#
# One bad and one good function per rule, named ssv2-pg-bad-<rule> /
# ssv2-pg-good-<rule>. Optional: each rule runs in its own subshell, a failure
# prints "SKIP <rule>: ..." and the script still exits 0.
#
# lambdaInvokeNotLoggedByCloudTrail: one trail logs Lambda data events for the
# good function only (basic event selector on its ARN), so the bad one fails.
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

lam() { aws lambda "$@" --region "$REGION"; }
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

seed_base() {
    local acct
    acct=$(aws sts get-caller-identity --query Account --output text)
    aws iam create-role --role-name "$P-lambda" --assume-role-policy-document \
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
    save ROLE "$P-lambda"
    aws iam attach-role-policy --role-name "$P-lambda" \
        --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole
    echo "arn:aws:iam::${acct}:role/$P-lambda" >"$TMP/role-arn"
    printf 'def lambda_handler(event, context):\n    return {"statusCode": 200}\n' >"$TMP/index.py"
    (cd "$TMP" && zip -q function.zip index.py)
}

fn() {  # fn <name> <extra create-function args...>
    local name=$1; shift
    lam create-function --function-name "$name" --runtime python3.12 --handler index.lambda_handler \
        --role "$(cat "$TMP/role-arn")" --zip-file "fileb://$TMP/function.zip" "$@" >/dev/null
    save FUNCTION "$name"
}

seed_layers() {
    local own
    own=$(lam publish-layer-version --layer-name "$P-own-layer" --zip-file "fileb://$TMP/function.zip" \
        --compatible-runtimes python3.12 --query LayerVersionArn --output text)
    save LAYER "$P-own-layer"
    fn "$P-good-lambdaCrossAccountLayer" --layers "$own"
}

# Layers of other accounts must exist and be shared; on the AWS Emulator
# CreateFunction rejects them ("Layer version ... does not exist").
seed_foreign_layer() {
    fn "$P-bad-lambdaCrossAccountLayer" --layers "arn:aws:lambda:$REGION:444455556666:layer:ssv2-pg-foreign-layer:1"
}
seed_insights_layer() {
    fn "$P-info-lambdaCrossAccountLayer" --layers "arn:aws:lambda:$REGION:580247275435:layer:LambdaInsightsExtension:38"
}

seed_vpc() {
    local vpc az1 az2 s1 s2 s3 sg
    read -r az1 az2 < <(aws ec2 describe-availability-zones --region "$REGION" \
        --query 'AvailabilityZones[0:2].ZoneName' --output text)
    vpc=$(aws ec2 create-vpc --region "$REGION" --cidr-block 10.92.0.0/16 \
        --tag-specifications "ResourceType=vpc,Tags=[{Key=Name,Value=$P-lambda}]" --query Vpc.VpcId --output text)
    save NET_VPC "$vpc"
    s1=$(aws ec2 create-subnet --region "$REGION" --vpc-id "$vpc" --cidr-block 10.92.1.0/24 --availability-zone "$az1" --query Subnet.SubnetId --output text)
    s2=$(aws ec2 create-subnet --region "$REGION" --vpc-id "$vpc" --cidr-block 10.92.2.0/24 --availability-zone "$az2" --query Subnet.SubnetId --output text)
    s3=$(aws ec2 create-subnet --region "$REGION" --vpc-id "$vpc" --cidr-block 10.92.3.0/24 --availability-zone "$az1" --query Subnet.SubnetId --output text)
    save NET_SUBNET "$s1"; save NET_SUBNET "$s2"; save NET_SUBNET "$s3"
    sg=$(aws ec2 create-security-group --region "$REGION" --group-name "$P-lambda" --description "$P-lambda" \
        --vpc-id "$vpc" --query GroupId --output text)
    save NET_SG "$sg"
    # Bad lambdaNotInVpc: no VpcConfig. Good: VPC, subnets in 2 AZs (also good lambdaVpcSingleAz).
    fn "$P-bad-lambdaNotInVpc"
    fn "$P-good-lambdaVpcSingleAz" --vpc-config "SubnetIds=$s1,$s2,SecurityGroupIds=$sg"
    # Bad lambdaVpcSingleAz: 2 subnets in one AZ.
    fn "$P-bad-lambdaVpcSingleAz" --vpc-config "SubnetIds=$s1,$s3,SecurityGroupIds=$sg"
}

seed_url_cors() {
    fn "$P-bad-lambdaURLCorsWildcard"
    fn "$P-good-lambdaURLCorsWildcard"
    lam create-function-url-config --function-name "$P-bad-lambdaURLCorsWildcard" --auth-type AWS_IAM \
        --cors 'AllowOrigins=*' >/dev/null
    lam create-function-url-config --function-name "$P-good-lambdaURLCorsWildcard" --auth-type AWS_IAM \
        --cors 'AllowOrigins=https://example.com' >/dev/null
}

seed_trail() {
    local acct bucket arn
    acct=$(aws sts get-caller-identity --query Account --output text)
    bucket="$P-lambda-trail-$acct"
    fn "$P-bad-lambdaInvokeNotLoggedByCloudTrail"
    fn "$P-good-lambdaInvokeNotLoggedByCloudTrail"
    aws s3api create-bucket --bucket "$bucket" --region "$REGION" >/dev/null
    save BUCKET "$bucket"
    aws s3api put-bucket-policy --bucket "$bucket" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:GetBucketAcl\",\"Resource\":\"arn:aws:s3:::$bucket\"},{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:PutObject\",\"Resource\":\"arn:aws:s3:::$bucket/AWSLogs/$acct/*\"}]}"
    aws cloudtrail create-trail --region "$REGION" --name "$P-lambda-trail" --s3-bucket-name "$bucket" >/dev/null
    save TRAIL "$P-lambda-trail"
    arn=$(lam get-function --function-name "$P-good-lambdaInvokeNotLoggedByCloudTrail" --query Configuration.FunctionArn --output text)
    aws cloudtrail put-event-selectors --region "$REGION" --trail-name "$P-lambda-trail" --event-selectors \
        "[{\"ReadWriteType\":\"All\",\"IncludeManagementEvents\":true,\"DataResources\":[{\"Type\":\"AWS::Lambda::Function\",\"Values\":[\"$arn\"]}]}]" >/dev/null
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v n
    v=$(get TRAIL); [ -n "$v" ] && aws cloudtrail delete-trail --region "$REGION" --name "$v" 2>/dev/null
    v=$(get BUCKET); [ -n "$v" ] && aws s3 rb "s3://$v" --force --region "$REGION" >/dev/null 2>&1
    for v in $(grep '^FUNCTION=' "$STATE" | cut -d= -f2); do lam delete-function --function-name "$v" 2>/dev/null || true; done
    v=$(get LAYER); [ -n "$v" ] && for n in $(lam list-layer-versions --layer-name "$v" --query 'LayerVersions[].Version' --output text 2>/dev/null); do
        lam delete-layer-version --layer-name "$v" --version-number "$n" 2>/dev/null; done
    v=$(get NET_SG); [ -n "$v" ] && aws ec2 delete-security-group --region "$REGION" --group-id "$v" 2>/dev/null
    for v in $(grep '^NET_SUBNET=' "$STATE" | cut -d= -f2); do aws ec2 delete-subnet --region "$REGION" --subnet-id "$v" 2>/dev/null || true; done
    v=$(get NET_VPC); [ -n "$v" ] && aws ec2 delete-vpc --region "$REGION" --vpc-id "$v" 2>/dev/null
    v=$(get ROLE); [ -n "$v" ] && { aws iam detach-role-policy --role-name "$v" \
        --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole 2>/dev/null
        aws iam delete-role --role-name "$v" 2>/dev/null; }
    rm -f "$STATE"
    echo "Prowler-gap Lambda seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap Lambda seeds"
seed "execution role + package" seed_base
seed "lambdaCrossAccountLayer (good: same-account layer)" seed_layers
seed "lambdaCrossAccountLayer (bad: layer of account 444455556666)" seed_foreign_layer
seed "lambdaCrossAccountLayer (INFO: AWS-published LambdaInsightsExtension)" seed_insights_layer
seed "lambdaNotInVpc/lambdaVpcSingleAz" seed_vpc
seed lambdaURLCorsWildcard seed_url_cors
seed lambdaInvokeNotLoggedByCloudTrail seed_trail
echo "=== Prowler-gap Lambda seeds done (IDs in $STATE)"
exit 0
