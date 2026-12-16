#!/bin/bash
###############################################################################
# ECS seeds for the Prowler-gap rule ecsTaskDefinitionLogBlockingMode (L6).
#
#   ssv2-pg-bad-ecsTaskDefinitionLogBlockingMode : awslogs mode=blocking
#   ssv2-pg-good-ecsTaskDefinitionLogBlockingMode: awslogs mode=non-blocking
# Optional: a failure prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # deregister what this script created
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
P=ssv2-pg
EXEC_POLICY=arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy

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

taskdef() {  # taskdef <family> <mode> <execution-role-arn>
    local arn
    arn=$(aws ecs register-task-definition --region "$REGION" --family "$1" --network-mode awsvpc \
        --requires-compatibilities FARGATE --cpu 256 --memory 512 --execution-role-arn "$3" --container-definitions \
        "[{\"name\":\"app\",\"image\":\"public.ecr.aws/docker/library/busybox:latest\",\"essential\":true,\"readonlyRootFilesystem\":true,\"logConfiguration\":{\"logDriver\":\"awslogs\",\"options\":{\"awslogs-group\":\"/$P/ecs\",\"awslogs-region\":\"$REGION\",\"awslogs-stream-prefix\":\"app\",\"mode\":\"$2\"}}}]" \
        --query taskDefinition.taskDefinitionArn --output text)
    save TASKDEF "$arn"
}

seed_taskdefs() {
    local acct role
    acct=$(aws sts get-caller-identity --query Account --output text)
    aws iam create-role --role-name "$P-ecs-exec" --assume-role-policy-document \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"ecs-tasks.amazonaws.com\"},\"Action\":\"sts:AssumeRole\",\"Condition\":{\"StringEquals\":{\"aws:SourceAccount\":\"$acct\"}}}]}" >/dev/null
    save ROLE "$P-ecs-exec"
    aws iam attach-role-policy --role-name "$P-ecs-exec" --policy-arn "$EXEC_POLICY"
    role="arn:aws:iam::${acct}:role/$P-ecs-exec"
    taskdef "$P-bad-ecsTaskDefinitionLogBlockingMode" blocking "$role"
    taskdef "$P-good-ecsTaskDefinitionLogBlockingMode" non-blocking "$role"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^TASKDEF=' "$STATE" | cut -d= -f2-); do
        aws ecs deregister-task-definition --region "$REGION" --task-definition "$v" >/dev/null 2>&1 || true
    done
    v=$(get ROLE); [ -n "$v" ] && { aws iam detach-role-policy --role-name "$v" --policy-arn "$EXEC_POLICY" 2>/dev/null
        aws iam delete-role --role-name "$v" 2>/dev/null; }
    rm -f "$STATE"
    echo "Prowler-gap ECS seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap ECS seeds"
seed ecsTaskDefinitionLogBlockingMode seed_taskdefs
echo "=== Prowler-gap ECS seeds done (IDs in $STATE)"
exit 0
