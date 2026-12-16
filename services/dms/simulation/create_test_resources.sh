#!/bin/bash
###############################################################################
# AWS DMS simulation resources for the Prowler-gap rules (lane notes L8).
#
#   Replication instances
#     ssv2-pg-bad-ri      public, single-AZ, auto minor upgrade off, SG open
#                         tcp 0-65535 to 0.0.0.0/0
#                         (dmsReplicationInstancePublic / NoMultiAz /
#                          AutoMinorUpgradeDisabled)
#     ssv2-pg-good-ri     private, Multi-AZ, auto minor upgrade on
#     ssv2-pg-good-ri-pub public, but its SG allows only 10.0.0.0/16 (must pass)
#   Endpoints
#     ssv2-pg-bad-mongo / ssv2-pg-good-mongo      MongoDB AuthType no / password
#     ssv2-pg-bad-neptune / ssv2-pg-good-neptune  IamAuthEnabled false / true
#   Replication tasks (on ssv2-pg-good-ri, MySQL source -> MySQL target)
#     ssv2-pg-bad-task    Logging.EnableLogging=false
#     ssv2-pg-good-task   EnableLogging=true, SOURCE_CAPTURE, SOURCE_UNLOAD,
#                         TARGET_APPLY, TARGET_LOAD at LOGGER_SEVERITY_DEFAULT
#
# Each rule runs in its own subshell: a failure prints "SKIP <rule>: ..." and
# the script still exits 0. IDs go to resources.env for cleanup_test_resources.sh.
# Costs on a real account: three dms.t3.micro instances while they exist.
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/resources.env"
TMP="${SEED_TMPDIR:-$(mktemp -d)}"
mkdir -p "$TMP"
P=ssv2-pg
PW='Ssv2PgSeed-Passw0rd'   # seed-only database password

dms() { aws dms "$@" --region "$REGION"; }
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

echo "=== DMS simulation resources in $REGION"
: >"$STATE"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text) || { echo "SKIP all DMS seeds: no identity"; exit 0; }
VPC=$(aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)

sg() {  # sg <name> <cidr> -> id
    local id
    id=$(aws ec2 create-security-group --region "$REGION" --group-name "$1" --description "$1" --vpc-id "$VPC" \
        --query GroupId --output text)
    aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$id" \
        --ip-permissions "IpProtocol=tcp,FromPort=0,ToPort=65535,IpRanges=[{CidrIp=$2}]" >/dev/null
    save SG "$id"
    echo "$id" >"$TMP/sg-$1"
}

seed_network() {
    local subnets
    subnets=$(aws ec2 describe-subnets --region "$REGION" --filters "Name=vpc-id,Values=$VPC" \
        --query 'sort_by(Subnets,&AvailabilityZone)[0:2].SubnetId' --output text)
    # shellcheck disable=SC2086
    dms create-replication-subnet-group --replication-subnet-group-identifier "$P-dms" \
        --replication-subnet-group-description "$P seeds" --subnet-ids $subnets >/dev/null
    save SUBNET_GROUP "$P-dms"
    sg "$P-dms-open" 0.0.0.0/0
    sg "$P-dms-private" 10.0.0.0/16
}

instance() {  # instance <id> <sg-name> <extra args...>
    local id=$1 sgname=$2 arn; shift 2
    arn=$(dms create-replication-instance --replication-instance-identifier "$id" \
        --replication-instance-class dms.t3.micro --allocated-storage 20 \
        --replication-subnet-group-identifier "$P-dms" --vpc-security-group-ids "$(cat "$TMP/sg-$sgname")" \
        "$@" --query ReplicationInstance.ReplicationInstanceArn --output text)
    save INSTANCE "$arn"
    echo "$arn" >"$TMP/ri-$id"
}

seed_instances() {
    instance "$P-bad-ri" "$P-dms-open" --publicly-accessible --no-multi-az --no-auto-minor-version-upgrade
    instance "$P-good-ri" "$P-dms-private" --no-publicly-accessible --multi-az --auto-minor-version-upgrade
    instance "$P-good-ri-pub" "$P-dms-private" --publicly-accessible --multi-az --auto-minor-version-upgrade
}

endpoint() {  # endpoint <id> <type> <engine> <extra args...>
    local id=$1 type=$2 engine=$3 arn; shift 3
    arn=$(dms create-endpoint --endpoint-identifier "$id" --endpoint-type "$type" --engine-name "$engine" "$@" \
        --query Endpoint.EndpointArn --output text)
    save ENDPOINT "$arn"
    echo "$arn" >"$TMP/ep-$id"
}

seed_mongo() {
    endpoint "$P-bad-mongo" source mongodb --server-name mongo.ssv2-pg.example.com --port 27017 \
        --database-name app --mongo-db-settings AuthType=no
    endpoint "$P-good-mongo" source mongodb --server-name mongo.ssv2-pg.example.com --port 27017 \
        --database-name app --username app --password "$PW" --mongo-db-settings AuthType=password,AuthMechanism=scram_sha_1
}

seed_neptune() {
    local bucket="$P-dms-neptune-$ACCOUNT_ID" role
    aws s3api create-bucket --bucket "$bucket" --region "$REGION" >/dev/null
    save BUCKET "$bucket"
    aws iam create-role --role-name "$P-dms-neptune" --assume-role-policy-document \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"dms.amazonaws.com\"},\"Action\":\"sts:AssumeRole\",\"Condition\":{\"StringEquals\":{\"aws:SourceAccount\":\"$ACCOUNT_ID\"}}}]}" >/dev/null
    save ROLE "$P-dms-neptune"
    aws iam put-role-policy --role-name "$P-dms-neptune" --policy-name s3 --policy-document \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:PutObject\",\"s3:GetObject\",\"s3:DeleteObject\",\"s3:ListBucket\"],\"Resource\":[\"arn:aws:s3:::$bucket\",\"arn:aws:s3:::$bucket/*\"]}]}"
    role="arn:aws:iam::${ACCOUNT_ID}:role/$P-dms-neptune"
    endpoint "$P-bad-neptune" target neptune --server-name neptune.ssv2-pg.example.com --port 8182 \
        --neptune-settings "S3BucketName=$bucket,S3BucketFolder=bad,ServiceAccessRoleArn=$role,IamAuthEnabled=false"
    endpoint "$P-good-neptune" target neptune --server-name neptune.ssv2-pg.example.com --port 8182 \
        --neptune-settings "S3BucketName=$bucket,S3BucketFolder=good,ServiceAccessRoleArn=$role,IamAuthEnabled=true"
}

seed_tasks() {
    local ri src tgt mappings
    ri=$(cat "$TMP/ri-$P-good-ri")
    endpoint "$P-src-mysql" source mysql --server-name src.ssv2-pg.example.com --port 3306 --username app --password "$PW"
    endpoint "$P-tgt-mysql" target mysql --server-name tgt.ssv2-pg.example.com --port 3306 --username app --password "$PW"
    src=$(cat "$TMP/ep-$P-src-mysql"); tgt=$(cat "$TMP/ep-$P-tgt-mysql")
    mappings='{"rules":[{"rule-type":"selection","rule-id":"1","rule-name":"1","object-locator":{"schema-name":"app","table-name":"%"},"rule-action":"include"}]}'
    save TASK "$(dms create-replication-task --replication-task-identifier "$P-bad-task" --migration-type full-load \
        --replication-instance-arn "$ri" --source-endpoint-arn "$src" --target-endpoint-arn "$tgt" \
        --table-mappings "$mappings" --replication-task-settings '{"Logging":{"EnableLogging":false}}' \
        --query ReplicationTask.ReplicationTaskArn --output text)"
    save TASK "$(dms create-replication-task --replication-task-identifier "$P-good-task" --migration-type full-load \
        --replication-instance-arn "$ri" --source-endpoint-arn "$src" --target-endpoint-arn "$tgt" \
        --table-mappings "$mappings" --replication-task-settings \
        '{"Logging":{"EnableLogging":true,"LogComponents":[{"Id":"SOURCE_CAPTURE","Severity":"LOGGER_SEVERITY_DEFAULT"},{"Id":"SOURCE_UNLOAD","Severity":"LOGGER_SEVERITY_DEFAULT"},{"Id":"TARGET_APPLY","Severity":"LOGGER_SEVERITY_DEFAULT"},{"Id":"TARGET_LOAD","Severity":"LOGGER_SEVERITY_DEFAULT"}]}}' \
        --query ReplicationTask.ReplicationTaskArn --output text)"
}

seed "subnet group + security groups" seed_network
seed "dmsReplicationInstancePublic/dmsReplicationInstanceNoMultiAz/dmsReplicationInstanceAutoMinorUpgradeDisabled" seed_instances
seed dmsEndpointMongoDbNoAuth seed_mongo
seed dmsEndpointNeptuneNoIamAuth seed_neptune
seed "dmsReplicationTaskSourceLoggingDisabled/dmsReplicationTaskTargetLoggingDisabled" seed_tasks
echo "=== DMS simulation resources done (IDs in $STATE; remove with cleanup_test_resources.sh)"
exit 0
