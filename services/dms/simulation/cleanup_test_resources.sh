#!/bin/bash
# Removes what create_test_resources.sh created (IDs in resources.env). Best effort.
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/resources.env"
[ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; exit 0; }
dms() { aws dms "$@" --region "$REGION"; }
get() { grep -m1 "^$1=" "$STATE" 2>/dev/null | cut -d= -f2-; }
all() { grep "^$1=" "$STATE" | cut -d= -f2-; }

for v in $(all TASK); do dms delete-replication-task --replication-task-arn "$v" >/dev/null 2>&1 || true; done
for v in $(all TASK); do dms wait replication-task-deleted --filters "Name=replication-task-arn,Values=$v" 2>/dev/null || true; done
for v in $(all ENDPOINT); do dms delete-endpoint --endpoint-arn "$v" >/dev/null 2>&1 || true; done
for v in $(all INSTANCE); do dms delete-replication-instance --replication-instance-arn "$v" >/dev/null 2>&1 || true; done
for v in $(all INSTANCE); do dms wait replication-instance-deleted --filters "Name=replication-instance-arn,Values=$v" 2>/dev/null || true; done
v=$(get SUBNET_GROUP); [ -n "$v" ] && dms delete-replication-subnet-group --replication-subnet-group-identifier "$v" >/dev/null 2>&1
for v in $(all SG); do aws ec2 delete-security-group --region "$REGION" --group-id "$v" 2>/dev/null || true; done
v=$(get ROLE); [ -n "$v" ] && { aws iam delete-role-policy --role-name "$v" --policy-name s3 2>/dev/null
    aws iam delete-role --role-name "$v" 2>/dev/null; }
v=$(get BUCKET); [ -n "$v" ] && aws s3 rb "s3://$v" --force --region "$REGION" >/dev/null 2>&1
rm -f "$STATE"
echo "DMS simulation resources cleaned up"
