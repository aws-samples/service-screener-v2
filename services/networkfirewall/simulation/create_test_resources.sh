#!/bin/bash
###############################################################################
# AWS Network Firewall simulation resources for the Prowler-gap rules (L7).
#
#   ssv2-pg-bad-fw   1 subnet, DeleteProtection off, policy with no rule groups
#                    (networkFirewallSingleAz / DeletionProtectionDisabled /
#                     PolicyNoRuleGroups)
#   ssv2-pg-good-fw  2 subnets in 2 AZs, DeleteProtection on, policy with one
#                    stateful rule group
# Both live in their own VPC 10.93.0.0/16.
#
# Each rule runs in its own subshell: a failure prints "SKIP <rule>: ..." and
# the script still exits 0. IDs go to resources.env for cleanup_test_resources.sh.
# Costs on a real account: two firewalls (hourly endpoint charge) while they exist.
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/resources.env"
TMP="${SEED_TMPDIR:-$(mktemp -d)}"
mkdir -p "$TMP"
P=ssv2-pg

nfw() { aws network-firewall "$@" --region "$REGION"; }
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

echo "=== Network Firewall simulation resources in $REGION"
: >"$STATE"

seed_network() {
    local vpc az1 az2 s1 s2
    read -r az1 az2 < <(aws ec2 describe-availability-zones --region "$REGION" \
        --query 'AvailabilityZones[0:2].ZoneName' --output text)
    vpc=$(aws ec2 create-vpc --region "$REGION" --cidr-block 10.93.0.0/16 \
        --tag-specifications "ResourceType=vpc,Tags=[{Key=Name,Value=$P-nfw}]" --query Vpc.VpcId --output text)
    save VPC "$vpc"
    s1=$(aws ec2 create-subnet --region "$REGION" --vpc-id "$vpc" --cidr-block 10.93.1.0/28 --availability-zone "$az1" \
        --query Subnet.SubnetId --output text)
    s2=$(aws ec2 create-subnet --region "$REGION" --vpc-id "$vpc" --cidr-block 10.93.2.0/28 --availability-zone "$az2" \
        --query Subnet.SubnetId --output text)
    save SUBNET "$s1"; save SUBNET "$s2"
    printf '%s %s %s\n' "$vpc" "$s1" "$s2" >"$TMP/net"
}

seed_policies() {
    local rg
    rg=$(nfw create-rule-group --rule-group-name "$P-good-rg" --type STATEFUL --capacity 10 \
        --rules 'drop tcp any any -> any 23 (msg:"ssv2-pg telnet"; sid:1000001; rev:1;)' \
        --query RuleGroupResponse.RuleGroupArn --output text)
    save RULE_GROUP "$rg"
    save POLICY "$(nfw create-firewall-policy --firewall-policy-name "$P-bad-policy" --firewall-policy \
        'StatelessDefaultActions=aws:forward_to_sfe,StatelessFragmentDefaultActions=aws:forward_to_sfe' \
        --query FirewallPolicyResponse.FirewallPolicyArn --output text)"
    save POLICY "$(nfw create-firewall-policy --firewall-policy-name "$P-good-policy" --firewall-policy \
        "{\"StatelessDefaultActions\":[\"aws:forward_to_sfe\"],\"StatelessFragmentDefaultActions\":[\"aws:forward_to_sfe\"],\"StatefulRuleGroupReferences\":[{\"ResourceArn\":\"$rg\"}]}" \
        --query FirewallPolicyResponse.FirewallPolicyArn --output text)"
}

seed_firewalls() {
    local vpc s1 s2 bad good
    read -r vpc s1 s2 <"$TMP/net"
    bad=$(grep '^POLICY=' "$STATE" | sed -n 1p | cut -d= -f2)
    good=$(grep '^POLICY=' "$STATE" | sed -n 2p | cut -d= -f2)
    nfw create-firewall --firewall-name "$P-bad-fw" --firewall-policy-arn "$bad" --vpc-id "$vpc" \
        --subnet-mappings "SubnetId=$s1" --no-delete-protection >/dev/null
    save FIREWALL "$P-bad-fw"
    nfw create-firewall --firewall-name "$P-good-fw" --firewall-policy-arn "$good" --vpc-id "$vpc" \
        --subnet-mappings "SubnetId=$s1" "SubnetId=$s2" --delete-protection >/dev/null
    save FIREWALL "$P-good-fw"
}

seed "VPC + subnets" seed_network
seed "networkFirewallPolicyNoRuleGroups (policies)" seed_policies
seed "networkFirewallSingleAz/networkFirewallDeletionProtectionDisabled/networkFirewallPolicyNoRuleGroups" seed_firewalls
echo "=== Network Firewall simulation resources done (IDs in $STATE; remove with cleanup_test_resources.sh)"
exit 0
