#!/bin/bash
###############################################################################
# RDS seeds for the Prowler-gap rules (lane notes L5).
#
# One bad and one good DB per rule, named ssv2-pg-bad-<rule> / ssv2-pg-good-<rule>.
# Optional: each rule runs in its own subshell, a failure prints
# "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # delete what this script created
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
P=ssv2-pg
PW='Ssv2PgSeed-Passw0rd'   # emulator-only seed password
TMP="${SEED_TMPDIR:-$(mktemp -d)}"
mkdir -p "$TMP"
SG_FILE="$TMP/ssv2-pg-rds-sg"
sgid() { cat "$SG_FILE"; }

rds() { aws rds "$@" --region "$REGION"; }
save() { [ -n "$2" ] || { echo "no value for $1"; return 1; }; echo "$1=$2" >>"$STATE"; echo "  $1=$2"; }
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}

seed_subnet_group() {
    local vpc subnets
    vpc=$(aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
    subnets=$(aws ec2 describe-subnets --region "$REGION" --filters "Name=vpc-id,Values=$vpc" \
        --query 'sort_by(Subnets,&AvailabilityZone)[0:2].SubnetId' --output text)
    # shellcheck disable=SC2086
    rds create-db-subnet-group --db-subnet-group-name "$P-rds" --db-subnet-group-description "$P seeds" \
        --subnet-ids $subnets >/dev/null
    save SUBNET_GROUP "$P-rds"
    aws ec2 describe-security-groups --region "$REGION" --filters "Name=vpc-id,Values=$vpc" Name=group-name,Values=default \
        --query 'SecurityGroups[0].GroupId' --output text >"$SG_FILE"
}

instance() {  # instance <id> <extra args...>
    local id=$1; shift
    rds create-db-instance --db-instance-identifier "$id" --engine mysql --engine-version 8.0.40 \
        --db-instance-class db.t3.micro --allocated-storage 20 --master-username admin \
        --master-user-password "$PW" --db-subnet-group-name "$P-rds" --vpc-security-group-ids "$(sgid)" \
        --no-publicly-accessible "$@" >/dev/null
    save INSTANCE "$id"
}

seed_instances() {
    # Bad for rdsIamAuthDisabled, rdsCopyTagsToSnapshotDisabled, rdsDefaultPort, rdsExtendedSupportEnrolled.
    instance "$P-bad-rds" --port 3306 --no-enable-iam-database-authentication --no-copy-tags-to-snapshot \
        --engine-lifecycle-support open-source-rds-extended-support
    instance "$P-good-rds" --port 3307 --enable-iam-database-authentication --copy-tags-to-snapshot \
        --engine-lifecycle-support open-source-rds-extended-support-disabled
}

seed_not_in_vpc() {
    # Bad needs an instance with no DBSubnetGroup (EC2-Classic); try one without a subnet group.
    rds create-db-instance --db-instance-identifier "$P-bad-rdsNotInVpc" --engine mysql --engine-version 8.0.40 \
        --db-instance-class db.t3.micro --allocated-storage 20 --master-username admin \
        --master-user-password "$PW" --vpc-security-group-ids "$(sgid)" --no-publicly-accessible >/dev/null
    save INSTANCE "$P-bad-rdsNotInVpc"
}

cluster() {  # cluster <id> <extra args...>
    local id=$1; shift
    rds create-db-cluster --db-cluster-identifier "$id" --engine aurora-mysql --engine-version 8.0.mysql_aurora.3.08.0 \
        --master-username admin --master-user-password "$PW" --db-subnet-group-name "$P-rds" \
        --vpc-security-group-ids "$(sgid)" "$@" >/dev/null
    save CLUSTER "$id"
    rds create-db-instance --db-instance-identifier "$id-1" --db-cluster-identifier "$id" \
        --engine aurora-mysql --db-instance-class db.r6g.large >/dev/null
    save INSTANCE "$id-1"
    # AWS Emulator 1.0.1016 gives cluster members a security group ID that does
    # not exist, and the RDS scan then fails its batched DescribeSecurityGroups.
    # Pin the member to the real group (a no-op on AWS, where it inherits it).
    rds modify-db-instance --db-instance-identifier "$id-1" --vpc-security-group-ids "$(sgid)" \
        --apply-immediately >/dev/null 2>&1 || true
}

seed_backtrack() {
    cluster "$P-bad-auroraBacktrackDisabled"
    cluster "$P-good-auroraBacktrackDisabled" --backtrack-window 86400
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^INSTANCE=' "$STATE" | cut -d= -f2); do
        rds delete-db-instance --db-instance-identifier "$v" --skip-final-snapshot --delete-automated-backups >/dev/null 2>&1 || true
    done
    for v in $(grep '^INSTANCE=' "$STATE" | cut -d= -f2); do
        rds wait db-instance-deleted --db-instance-identifier "$v" 2>/dev/null || true
    done
    for v in $(grep '^CLUSTER=' "$STATE" | cut -d= -f2); do
        rds delete-db-cluster --db-cluster-identifier "$v" --skip-final-snapshot >/dev/null 2>&1 || true
    done
    for v in $(grep '^CLUSTER=' "$STATE" | cut -d= -f2); do
        rds wait db-cluster-deleted --db-cluster-identifier "$v" 2>/dev/null || true
    done
    rds delete-db-subnet-group --db-subnet-group-name "$P-rds" 2>/dev/null || true
    rm -f "$STATE"
    echo "Prowler-gap RDS seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap RDS seeds"
seed "DB subnet group" seed_subnet_group
seed "rdsIamAuthDisabled/rdsCopyTagsToSnapshotDisabled/rdsDefaultPort/rdsExtendedSupportEnrolled" seed_instances
seed "rdsNotInVpc (bad; EC2-Classic is retired)" seed_not_in_vpc
seed auroraBacktrackDisabled seed_backtrack
echo "=== Prowler-gap RDS seeds done (IDs in $STATE)"
exit 0
