#!/bin/bash
###############################################################################
# Firewall Manager seed for the Prowler-gap rule fmsPolicyNonCompliant (L7).
#
# Needs an organization management account as the FMS administrator, and a
# NON_COMPLIANT member account for the bad state, which a one-account setup
# cannot give. On the AWS Emulator only, this tries: create an organization,
# make this account the FMS administrator, and put WAFv2 policy
# ssv2-pg-fms-waf (the good state when every evaluated account complies).
# Optional: a failure prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # delete the policy
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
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
on_emulator() { case "${AWS_ENDPOINT_URL:-}" in https://127.0.0.1:*|http://127.0.0.1:*|https://localhost:*|http://localhost:*) return 0 ;; esac; return 1; }

seed_fms() {
    local acct data
    if ! on_emulator; then echo "not on the AWS Emulator: Organizations / FMS are left alone"; return 0; fi
    acct=$(aws sts get-caller-identity --query Account --output text)
    aws organizations create-organization --feature-set ALL >/dev/null 2>&1 || aws organizations describe-organization >/dev/null
    aws fms put-admin-account --region "$REGION" --admin-account "$acct"
    data='{"type":"WAFV2","preProcessRuleGroups":[],"postProcessRuleGroups":[],"defaultAction":{"type":"ALLOW"},"overrideCustomerWebACLAssociation":false}'
    save POLICY "$(aws fms put-policy --region "$REGION" --policy "{\"PolicyName\":\"$P-fms-waf\",\"SecurityServicePolicyData\":{\"Type\":\"WAFV2\",\"ManagedServiceData\":$(printf '%s' "$data" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')},\"ResourceType\":\"AWS::ElasticLoadBalancingV2::LoadBalancer\",\"ExcludeResourceTags\":false,\"RemediationEnabled\":false}" \
        --query Policy.PolicyId --output text)"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^POLICY=' "$STATE" | cut -d= -f2); do aws fms delete-policy --region "$REGION" --policy-id "$v" 2>/dev/null || true; done
    rm -f "$STATE"
    echo "Prowler-gap FMS seed cleaned up (organization and FMS administrator left in place)"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap FMS seed"
seed "fmsPolicyNonCompliant (good state, emulator only)" seed_fms
echo "=== Prowler-gap FMS seed done (IDs in $STATE)"
exit 0
