#!/bin/bash
###############################################################################
# CodeBuild seeds for the Prowler-gap rules (lane notes L6).
#
#   cbUserControlledBuildspec: ssv2-pg-bad-cbUserControlledBuildspec reads
#     buildspec.yml from its source; ssv2-pg-good-cbUserControlledBuildspec
#     has an inline buildspec.
#   cbProjectNotBuilt90Days: ssv2-pg-bad-cbProjectNotBuilt90Days is never
#     built; ssv2-pg-good-cbProjectNotBuilt90Days gets one NO_SOURCE build
#     (a few seconds of build minutes on a real account).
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
INLINE='version: 0.2
phases:
  build:
    commands:
      - echo ssv2-pg'

cb() { aws codebuild "$@" --region "$REGION"; }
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

project() {  # project <name> <source-json>
    cb create-project --name "$1" --source "$2" --artifacts type=NO_ARTIFACTS \
        --environment type=LINUX_CONTAINER,image=aws/codebuild/standard:7.0,computeType=BUILD_GENERAL1_SMALL \
        --service-role "$ROLE_ARN" >/dev/null
    save PROJECT "$1"
}

seed_role() {
    local acct
    acct=$(aws sts get-caller-identity --query Account --output text)
    aws iam create-role --role-name "$P-codebuild" --assume-role-policy-document \
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"codebuild.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
    save ROLE "$P-codebuild"
}

inline_source() { python3 -c 'import json,sys; print(json.dumps({"type": "NO_SOURCE", "buildspec": sys.argv[1]}))' "$INLINE"; }

seed_projects() {
    ROLE_ARN="arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):role/$P-codebuild"
    project "$P-bad-cbUserControlledBuildspec" \
        '{"type":"GITHUB","location":"https://github.com/aws-samples/service-screener-v2.git","buildspec":"buildspec.yml"}'
    project "$P-good-cbUserControlledBuildspec" "$(inline_source)"
    project "$P-bad-cbProjectNotBuilt90Days" "$(inline_source)"
    project "$P-good-cbProjectNotBuilt90Days" "$(inline_source)"
    cb start-build --project-name "$P-good-cbProjectNotBuilt90Days" --query build.id --output text >/dev/null
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^PROJECT=' "$STATE" | cut -d= -f2); do cb delete-project --name "$v" >/dev/null 2>&1 || true; done
    v=$(get ROLE); [ -n "$v" ] && aws iam delete-role --role-name "$v" 2>/dev/null
    rm -f "$STATE"
    echo "Prowler-gap CodeBuild seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap CodeBuild seeds"
seed "service role" seed_role
seed "cbUserControlledBuildspec/cbProjectNotBuilt90Days" seed_projects
echo "=== Prowler-gap CodeBuild seeds done (IDs in $STATE)"
exit 0
