#!/bin/bash
###############################################################################
# IAM seeds for the Prowler-gap rules (lane notes L3).
#
# One bad and one good principal or policy per rule, named ssv2-pg-bad-<rule> /
# ssv2-pg-good-<rule>. Optional: each rule runs in its own subshell, a failure
# prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # delete what this script created
#
# Account-level rules can show one state per account: this script seeds the
# good state of noSecurityAuditRole (a role with SecurityAudit) and the bad
# state of cloudShellFullAccessAttached; a fresh account is the other state.
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
TMP="${SEED_TMPDIR:-$(mktemp -d)}"
mkdir -p "$TMP"
P=ssv2-pg

save() { [ -n "$2" ] || { echo "no value for $1"; return 1; }; echo "$1=$2" >>"$STATE"; echo "  $1=$2"; }
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}

trust_service() {  # trust_service <service> [condition-json]
    local cond=""
    [ -n "${2:-}" ] && cond=",\"Condition\":$2"
    echo "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"$1\"},\"Action\":\"sts:AssumeRole\"$cond}]}"
}
trust_root() {
    echo "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::${ACCOUNT_ID}:root\"},\"Action\":\"sts:AssumeRole\"}]}"
}
allow() {  # allow <action-json> <resource-json> [condition-json]
    local cond=""
    [ -n "${3:-}" ] && cond=",\"Condition\":$3"
    echo "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":$1,\"Resource\":$2$cond}]}"
}
role() {  # role <name> <trust-json>
    aws iam create-role --role-name "$1" --path / --assume-role-policy-document "$2" \
        --tags Key=ServiceScreenerTest,Value=prowler-gap >/dev/null
    save ROLE "$1"
}
attach_aws() { aws iam attach-role-policy --role-name "$1" --policy-arn "arn:aws:iam::aws:policy/$2"; }
# policy <name> <doc>: customer managed policy, attached to the holder role.
policy() {
    local arn
    arn=$(aws iam create-policy --policy-name "$1" --policy-document "$2" --query Policy.Arn --output text)
    save POLICY "$arn"
    aws iam attach-role-policy --role-name "$P-policy-holder" --policy-arn "$arn"
}

seed_confused_deputy() {
    role "$P-bad-roleConfusedDeputy" "$(trust_service states.amazonaws.com)"
    role "$P-good-roleConfusedDeputy" "$(trust_service states.amazonaws.com \
        "{\"StringEquals\":{\"aws:SourceAccount\":\"$ACCOUNT_ID\"}}")"
    role "$P-bad-roleServiceTrustSourceNotScoped" "$(trust_service states.amazonaws.com \
        '{"StringLike":{"aws:SourceAccount":"1111*"}}')"
    role "$P-good-roleServiceTrustSourceNotScoped" "$(trust_service states.amazonaws.com \
        "{\"ArnLike\":{\"aws:SourceArn\":\"arn:aws:states:$REGION:$ACCOUNT_ID:stateMachine:*\"}}")"
}

seed_managed_full_access() {
    role "$P-bad-roleBedrockFullAccess" "$(trust_root)"
    attach_aws "$P-bad-roleBedrockFullAccess" AmazonBedrockFullAccess
    role "$P-good-roleBedrockFullAccess" "$(trust_root)"
    attach_aws "$P-good-roleBedrockFullAccess" ReadOnlyAccess
    role "$P-bad-roleSageMakerFullAccess" "$(trust_service sagemaker.amazonaws.com)"
    attach_aws "$P-bad-roleSageMakerFullAccess" AmazonSageMakerFullAccess
    role "$P-good-roleSageMakerFullAccess" "$(trust_service sagemaker.amazonaws.com)"
    attach_aws "$P-good-roleSageMakerFullAccess" ReadOnlyAccess
}

seed_agentcore_full_access() {
    role "$P-bad-roleAgentCoreFullAccess" "$(trust_root)"
    attach_aws "$P-bad-roleAgentCoreFullAccess" BedrockAgentCoreFullAccess
    role "$P-good-roleAgentCoreFullAccess" "$(trust_root)"
    attach_aws "$P-good-roleAgentCoreFullAccess" ReadOnlyAccess
}

seed_payment_separation() {
    role "$P-bad-roleAgentCorePaymentNoSeparation" "$(trust_root)"
    aws iam put-role-policy --role-name "$P-bad-roleAgentCorePaymentNoSeparation" --policy-name payments \
        --policy-document "$(allow '["bedrock-agentcore:CreatePaymentSession","bedrock-agentcore:ProcessPayment"]' '"*"')"
    role "$P-good-roleAgentCorePaymentNoSeparation" "$(trust_root)"
    aws iam put-role-policy --role-name "$P-good-roleAgentCorePaymentNoSeparation" --policy-name payments \
        --policy-document "$(allow '"bedrock-agentcore:ProcessPayment"' '"*"')"
}

seed_bedrock_api_keys() {
    local u
    for u in "$P-bad-BedrockAPIKey" "$P-good-BedrockAPIKey"; do
        aws iam create-user --user-name "$u" >/dev/null
        save USER "$u"
    done
    aws iam attach-user-policy --user-name "$P-bad-BedrockAPIKey" --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
    aws iam put-user-policy --user-name "$P-good-BedrockAPIKey" --policy-name invoke \
        --policy-document "$(allow '"bedrock:InvokeModel"' '"*"')"
    for u in "$P-bad-BedrockAPIKey" "$P-good-BedrockAPIKey"; do
        aws iam create-service-specific-credential --user-name "$u" --service-name bedrock.amazonaws.com \
            --query ServiceSpecificCredential.ServiceSpecificCredentialId --output text >/dev/null
    done
}

seed_custom_policies() {
    role "$P-policy-holder" "$(trust_root)"
    local own="arn:aws:iam::${ACCOUNT_ID}:role/$P-good-roleBedrockFullAccess"
    policy "$P-bad-customPolicyPermissiveRoleAssumption" "$(allow '"sts:AssumeRole"' '"*"')"
    policy "$P-good-customPolicyPermissiveRoleAssumption" "$(allow '"sts:AssumeRole"' "\"$own\"")"
    policy "$P-bad-marketplaceSubscribeWildcard" "$(allow '"aws-marketplace:Subscribe"' '"*"')"
    policy "$P-good-marketplaceSubscribeWildcard" "$(allow '"aws-marketplace:Subscribe"' \
        '"arn:aws:aws-marketplace:us-east-1::product/prod-example12345"')"
    policy "$P-bad-bedrockInvokeNoGuardrailCondition" "$(allow '"bedrock:InvokeModel"' '"*"')"
    policy "$P-good-bedrockInvokeNoGuardrailCondition" "$(allow '"bedrock:InvokeModel"' '"*"' \
        "{\"StringEquals\":{\"bedrock:GuardrailIdentifier\":\"arn:aws:bedrock:$REGION:$ACCOUNT_ID:guardrail/example\"}}")"
    policy "$P-bad-agentCoreWorkloadTokenWildcard" "$(allow '"bedrock-agentcore:GetWorkloadAccessToken"' '"*"')"
    policy "$P-good-agentCoreWorkloadTokenWildcard" "$(allow '"bedrock-agentcore:GetWorkloadAccessToken"' \
        "\"arn:aws:bedrock-agentcore:$REGION:$ACCOUNT_ID:workload-identity-directory/default/workload-identity/x\"")"
    policy "$P-bad-agentCorePassRoleUnrestricted" "$(allow '"iam:PassRole"' '"*"' \
        '{"StringEquals":{"iam:PassedToService":"bedrock-agentcore.amazonaws.com"}}')"
    policy "$P-good-agentCorePassRoleUnrestricted" "$(allow '"iam:PassRole"' "\"$own\"" \
        '{"StringEquals":{"iam:PassedToService":"bedrock-agentcore.amazonaws.com"}}')"
}

seed_cloudshell_securityaudit() {
    aws iam create-user --user-name "$P-bad-cloudShellFullAccessAttached" >/dev/null
    save USER "$P-bad-cloudShellFullAccessAttached"
    aws iam attach-user-policy --user-name "$P-bad-cloudShellFullAccessAttached" \
        --policy-arn arn:aws:iam::aws:policy/AWSCloudShellFullAccess
    role "$P-good-noSecurityAuditRole" "$(trust_root)"
    attach_aws "$P-good-noSecurityAuditRole" SecurityAudit
}

seed_org_ai_opt_out() {
    # Bad state: an organization whose root has no AI services opt-out policy.
    # (The good state needs EnablePolicyType + an attached policy; the
    # emulator does not implement EnablePolicyType.)
    aws organizations create-organization --feature-set ALL >/dev/null 2>&1 || aws organizations describe-organization >/dev/null
}

seed_roles_anywhere() {
    local admin ro bad good
    role "$P-ra-admin" '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"rolesanywhere.amazonaws.com"},"Action":["sts:AssumeRole","sts:TagSession","sts:SetSourceIdentity"]}]}'
    aws iam put-role-policy --role-name "$P-ra-admin" --policy-name admin --policy-document "$(allow '"*"' '"*"')"
    admin="arn:aws:iam::${ACCOUNT_ID}:role/$P-ra-admin"
    bad=$(aws rolesanywhere create-profile --region "$REGION" --name "$P-bad-rolesAnywhereProfileUnscoped" \
        --role-arns "$admin" --enabled --query profile.profileId --output text)
    save RA_PROFILE "$bad"
    good=$(aws rolesanywhere create-profile --region "$REGION" --name "$P-good-rolesAnywhereProfileUnscoped" \
        --role-arns "$admin" --enabled --session-policy "$(allow '"s3:GetObject"' '"*"')" \
        --query profile.profileId --output text)
    save RA_PROFILE "$good"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local r a u p
    for p in $(grep '^RA_PROFILE=' "$STATE" | cut -d= -f2); do
        aws rolesanywhere delete-profile --region "$REGION" --profile-id "$p" >/dev/null 2>&1 || true
    done
    for r in $(grep '^ROLE=' "$STATE" | cut -d= -f2); do
        for a in $(aws iam list-attached-role-policies --role-name "$r" --query 'AttachedPolicies[].PolicyArn' --output text 2>/dev/null); do
            aws iam detach-role-policy --role-name "$r" --policy-arn "$a" 2>/dev/null || true
        done
        for p in $(aws iam list-role-policies --role-name "$r" --query 'PolicyNames[]' --output text 2>/dev/null); do
            aws iam delete-role-policy --role-name "$r" --policy-name "$p" 2>/dev/null || true
        done
        aws iam delete-role --role-name "$r" 2>/dev/null || true
    done
    for u in $(grep '^USER=' "$STATE" | cut -d= -f2); do
        for a in $(aws iam list-attached-user-policies --user-name "$u" --query 'AttachedPolicies[].PolicyArn' --output text 2>/dev/null); do
            aws iam detach-user-policy --user-name "$u" --policy-arn "$a" 2>/dev/null || true
        done
        for p in $(aws iam list-user-policies --user-name "$u" --query 'PolicyNames[]' --output text 2>/dev/null); do
            aws iam delete-user-policy --user-name "$u" --policy-name "$p" 2>/dev/null || true
        done
        for p in $(aws iam list-service-specific-credentials --user-name "$u" \
                --query 'ServiceSpecificCredentials[].ServiceSpecificCredentialId' --output text 2>/dev/null); do
            aws iam delete-service-specific-credential --user-name "$u" --service-specific-credential-id "$p" 2>/dev/null || true
        done
        aws iam delete-user --user-name "$u" 2>/dev/null || true
    done
    for p in $(grep '^POLICY=' "$STATE" | cut -d= -f2); do aws iam delete-policy --policy-arn "$p" 2>/dev/null || true; done
    echo "Note: the organization created for orgAiServicesOptOutMissing is left in place."
    rm -f "$STATE"
    echo "Prowler-gap IAM seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap IAM seeds"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text) || { echo "SKIP all prowler-gap IAM seeds"; exit 0; }
seed "roleConfusedDeputy/roleServiceTrustSourceNotScoped" seed_confused_deputy
seed "roleBedrockFullAccess/roleSageMakerFullAccess" seed_managed_full_access
seed roleAgentCoreFullAccess seed_agentcore_full_access
seed roleAgentCorePaymentNoSeparation seed_payment_separation
seed bedrockApiKeyOverprivileged seed_bedrock_api_keys
seed "customPolicyPermissiveRoleAssumption/marketplaceSubscribeWildcard/bedrockInvokeNoGuardrailCondition/agentCoreWorkloadTokenWildcard/agentCorePassRoleUnrestricted" seed_custom_policies
seed "cloudShellFullAccessAttached (bad)/noSecurityAuditRole (good)" seed_cloudshell_securityaudit
seed "orgAiServicesOptOutMissing (bad)" seed_org_ai_opt_out
seed rolesAnywhereProfileUnscoped seed_roles_anywhere
echo "=== Prowler-gap IAM seeds done (IDs in $STATE)"
exit 0
