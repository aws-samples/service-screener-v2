#!/bin/bash
# Removes what create_test_resources.sh created (IDs in resources.env). Best effort.
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/resources.env"
[ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; exit 0; }
nfw() { aws network-firewall "$@" --region "$REGION"; }
all() { grep "^$1=" "$STATE" | cut -d= -f2-; }

for v in $(all FIREWALL); do
    nfw update-firewall-delete-protection --firewall-name "$v" --no-delete-protection >/dev/null 2>&1 || true
    nfw delete-firewall --firewall-name "$v" >/dev/null 2>&1 || true
done
for v in $(all FIREWALL); do
    for _ in $(seq 60); do nfw describe-firewall --firewall-name "$v" >/dev/null 2>&1 || break; sleep 10; done
done
for v in $(all POLICY); do nfw delete-firewall-policy --firewall-policy-arn "$v" >/dev/null 2>&1 || true; done
for v in $(all RULE_GROUP); do nfw delete-rule-group --rule-group-arn "$v" >/dev/null 2>&1 || true; done
for v in $(all SUBNET); do aws ec2 delete-subnet --region "$REGION" --subnet-id "$v" 2>/dev/null || true; done
for v in $(all VPC); do aws ec2 delete-vpc --region "$REGION" --vpc-id "$v" 2>/dev/null || true; done
rm -f "$STATE"
echo "Network Firewall simulation resources cleaned up"
