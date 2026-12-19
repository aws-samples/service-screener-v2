#!/bin/bash
###############################################################################
# OpenSearch seeds for the Prowler-gap rules (lane notes L5).
#
#   bad  ssv2-pg-bad-os : fine-grained access control with the internal user
#                         database, no Cognito / SAML for Dashboards
#   good ssv2-pg-good-os: fine-grained access control with an IAM master user,
#                         Cognito authentication for Dashboards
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

os() { aws opensearch "$@" --region "$REGION"; }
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

COMMON=(--engine-version OpenSearch_2.11
    --cluster-config InstanceType=t3.small.search,InstanceCount=1
    --ebs-options EBSEnabled=true,VolumeType=gp3,VolumeSize=10
    --encryption-at-rest-options Enabled=true --node-to-node-encryption-options Enabled=true
    --domain-endpoint-options EnforceHTTPS=true,TLSSecurityPolicy=Policy-Min-TLS-1-2-2019-07)

seed_bad() {
    os create-domain --domain-name "$P-bad-os" "${COMMON[@]}" \
        --advanced-security-options 'Enabled=true,InternalUserDatabaseEnabled=true,MasterUserOptions={MasterUserName=admin,MasterUserPassword=Ssv2PgSeed-Passw0rd}' >/dev/null
    save DOMAIN "$P-bad-os"
}

seed_good() {
    local acct pool idp role
    acct=$(aws sts get-caller-identity --query Account --output text)
    role="arn:aws:iam::${acct}:role/$P-os-cognito"
    aws iam create-role --role-name "$P-os-cognito" --assume-role-policy-document \
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"opensearchservice.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
    save ROLE "$P-os-cognito"
    pool=$(aws cognito-idp create-user-pool --region "$REGION" --pool-name "$P-os" --query UserPool.Id --output text)
    save USER_POOL "$pool"
    aws cognito-idp create-user-pool-domain --region "$REGION" --domain "ssv2-pg-os-$RANDOM" --user-pool-id "$pool" >/dev/null
    idp=$(aws cognito-identity create-identity-pool --region "$REGION" --identity-pool-name ssv2pgos \
        --no-allow-unauthenticated-identities --query IdentityPoolId --output text)
    save IDENTITY_POOL "$idp"
    os create-domain --domain-name "$P-good-os" "${COMMON[@]}" \
        --advanced-security-options "Enabled=true,InternalUserDatabaseEnabled=false,MasterUserOptions={MasterUserARN=arn:aws:iam::${acct}:role/$P-os-cognito}" \
        --cognito-options "Enabled=true,UserPoolId=$pool,IdentityPoolId=$idp,RoleArn=$role" >/dev/null
    save DOMAIN "$P-good-os"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^DOMAIN=' "$STATE" | cut -d= -f2); do os delete-domain --domain-name "$v" >/dev/null 2>&1 || true; done
    v=$(get IDENTITY_POOL); [ -n "$v" ] && aws cognito-identity delete-identity-pool --region "$REGION" --identity-pool-id "$v" 2>/dev/null
    v=$(get USER_POOL); [ -n "$v" ] && for d in $(aws cognito-idp describe-user-pool --region "$REGION" --user-pool-id "$v" --query UserPool.Domain --output text 2>/dev/null); do
        aws cognito-idp delete-user-pool-domain --region "$REGION" --domain "$d" --user-pool-id "$v" 2>/dev/null; done
    [ -n "$v" ] && aws cognito-idp delete-user-pool --region "$REGION" --user-pool-id "$v" 2>/dev/null
    v=$(get ROLE); [ -n "$v" ] && aws iam delete-role --role-name "$v" 2>/dev/null
    rm -f "$STATE"
    echo "Prowler-gap OpenSearch seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap OpenSearch seeds"
seed "InternalUserDatabaseEnabled/DashboardsAuthNotCognitoOrSaml (bad)" seed_bad
seed "InternalUserDatabaseEnabled/DashboardsAuthNotCognitoOrSaml (good)" seed_good
echo "=== Prowler-gap OpenSearch seeds done (IDs in $STATE)"
exit 0
