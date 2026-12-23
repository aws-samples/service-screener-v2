#!/bin/bash
###############################################################################
# CloudWatch seeds for the Prowler-gap rules (lane notes L7).
#
#   trailWOMAOrg15: trail ssv2-pg-bad-org15 sends to a log group with one
#     unrelated metric filter; trail ssv2-pg-good-org15 sends to a log group
#     with the CIS 4.15 AWS Organizations changes filter and an alarm on its
#     metric (ssv2-pg-good-org15).
#   oamSinkPublic: one sink per account and Region. Sink ssv2-pg-bad-oam lets
#     Principal "*" create links; PG_OAM_GOOD=1 creates ssv2-pg-good-oam,
#     which requires aws:PrincipalOrgID, instead.
#   cwCrossAccountSharingEnabled: account-level; this seeds the bad state
#     (role CloudWatch-CrossAccountSharingRole) only on the AWS Emulator,
#     because on a real account it grants another account read access.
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
ORG15='{ ($.eventSource = organizations.amazonaws.com) && (($.eventName = "AcceptHandshake") || ($.eventName = "AttachPolicy") || ($.eventName = "CreateAccount") || ($.eventName = "CreateOrganizationalUnit") || ($.eventName = "CreatePolicy") || ($.eventName = "DeclineHandshake") || ($.eventName = "DeleteOrganization") || ($.eventName = "DeleteOrganizationalUnit") || ($.eventName = "DeletePolicy") || ($.eventName = "DetachPolicy") || ($.eventName = "DisablePolicyType") || ($.eventName = "EnablePolicyType") || ($.eventName = "InviteAccountToOrganization") || ($.eventName = "LeaveOrganization") || ($.eventName = "MoveAccount") || ($.eventName = "RemoveAccountFromOrganization") || ($.eventName = "UpdatePolicy") || ($.eventName = "UpdateOrganizationalUnit")) }'

logs() { aws logs "$@" --region "$REGION"; }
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

trail() {  # trail <name> <log-group> <bucket> <role-arn>
    local lg
    logs create-log-group --log-group-name "$2"
    save LOG_GROUP "$2"
    lg=$(logs describe-log-groups --log-group-name-prefix "$2" --query 'logGroups[0].arn' --output text)
    aws cloudtrail create-trail --region "$REGION" --name "$1" --s3-bucket-name "$3" \
        --cloud-watch-logs-log-group-arn "$lg" --cloud-watch-logs-role-arn "$4" >/dev/null
    save TRAIL "$1"
    aws cloudtrail start-logging --region "$REGION" --name "$1"
}

seed_org15() {
    local acct bucket role
    acct=$(aws sts get-caller-identity --query Account --output text)
    bucket="$P-cw-trail-$acct"
    aws s3api create-bucket --bucket "$bucket" --region "$REGION" >/dev/null
    save BUCKET "$bucket"
    aws s3api put-bucket-policy --bucket "$bucket" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:GetBucketAcl\",\"Resource\":\"arn:aws:s3:::$bucket\"},{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"s3:PutObject\",\"Resource\":\"arn:aws:s3:::$bucket/AWSLogs/$acct/*\"}]}"
    aws iam create-role --role-name "$P-cw-trail" --assume-role-policy-document \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"cloudtrail.amazonaws.com\"},\"Action\":\"sts:AssumeRole\",\"Condition\":{\"StringEquals\":{\"aws:SourceAccount\":\"$acct\"}}}]}" >/dev/null
    save ROLE "$P-cw-trail"
    aws iam put-role-policy --role-name "$P-cw-trail" --policy-name logs --policy-document \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"logs:CreateLogStream\",\"logs:PutLogEvents\"],\"Resource\":\"arn:aws:logs:$REGION:$acct:log-group:/$P/*\"}]}"
    role="arn:aws:iam::${acct}:role/$P-cw-trail"
    trail "$P-bad-org15" "/$P/bad-org15" "$bucket" "$role"
    trail "$P-good-org15" "/$P/good-org15" "$bucket" "$role"
    logs put-metric-filter --log-group-name "/$P/bad-org15" --filter-name unrelated \
        --filter-pattern '{ $.eventName = "ConsoleLogin" }' \
        --metric-transformations metricName=Ssv2PgConsoleLogin,metricNamespace=Ssv2Pg,metricValue=1
    logs put-metric-filter --log-group-name "/$P/good-org15" --filter-name cis-4-15-organizations \
        --filter-pattern "$ORG15" \
        --metric-transformations metricName=Ssv2PgOrganizationsChanges,metricNamespace=Ssv2Pg,metricValue=1
    # The rule also needs an alarm on the filter's metric (Prowler does the same).
    aws cloudwatch put-metric-alarm --region "$REGION" --alarm-name "$P-good-org15" \
        --namespace Ssv2Pg --metric-name Ssv2PgOrganizationsChanges --statistic Sum \
        --period 300 --evaluation-periods 1 --threshold 1 --comparison-operator GreaterThanOrEqualToThreshold
    save ALARM "$P-good-org15"
}

# One sink per account and Region: bad by default, PG_OAM_GOOD=1 for the good policy.
seed_oam() {
    local sink name="$P-bad-oam" cond=''
    if [ "${PG_OAM_GOOD:-0}" = 1 ]; then
        name="$P-good-oam"; cond=',"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-ssv2pgexample"}}'
    fi
    sink=$(aws oam create-sink --region "$REGION" --name "$name" --query Arn --output text)
    save SINK "$sink"
    aws oam put-sink-policy --region "$REGION" --sink-identifier "$sink" --policy \
        "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":[\"oam:CreateLink\",\"oam:UpdateLink\"],\"Resource\":\"*\"$cond}]}" >/dev/null
}

seed_cross_account_role() {
    if ! on_emulator; then
        echo "not on the AWS Emulator: leaving CloudWatch-CrossAccountSharingRole alone"
        return 0
    fi
    aws iam create-role --role-name CloudWatch-CrossAccountSharingRole --assume-role-policy-document \
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}]}' >/dev/null
    save ROLE CloudWatch-CrossAccountSharingRole
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v p
    for v in $(grep '^TRAIL=' "$STATE" | cut -d= -f2); do aws cloudtrail delete-trail --region "$REGION" --name "$v" 2>/dev/null || true; done
    for v in $(grep '^LOG_GROUP=' "$STATE" | cut -d= -f2); do logs delete-log-group --log-group-name "$v" 2>/dev/null || true; done
    for v in $(grep '^SINK=' "$STATE" | cut -d= -f2); do aws oam delete-sink --region "$REGION" --identifier "$v" 2>/dev/null || true; done
    for v in $(grep '^ALARM=' "$STATE" | cut -d= -f2); do aws cloudwatch delete-alarms --region "$REGION" --alarm-names "$v" 2>/dev/null || true; done
    for v in $(grep '^ROLE=' "$STATE" | cut -d= -f2); do
        for p in $(aws iam list-role-policies --role-name "$v" --query 'PolicyNames[]' --output text 2>/dev/null); do
            aws iam delete-role-policy --role-name "$v" --policy-name "$p" 2>/dev/null || true
        done
        aws iam delete-role --role-name "$v" 2>/dev/null || true
    done
    v=$(get BUCKET); [ -n "$v" ] && aws s3 rb "s3://$v" --force --region "$REGION" >/dev/null 2>&1
    rm -f "$STATE"
    echo "Prowler-gap CloudWatch seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap CloudWatch seeds"
seed trailWOMAOrg15 seed_org15
seed oamSinkPublic seed_oam
seed "cwCrossAccountSharingEnabled (bad, emulator only)" seed_cross_account_role
echo "=== Prowler-gap CloudWatch seeds done (IDs in $STATE)"
exit 0
