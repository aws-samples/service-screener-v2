#!/bin/bash
# Removes what create_test_resources.sh created (IDs in resources.env). Best effort.
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/resources.env"
[ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; exit 0; }

for v in $(grep '^SERVER=' "$STATE" | cut -d= -f2); do
    aws transfer delete-server --region "$REGION" --server-id "$v" 2>/dev/null || true
done
rm -f "$STATE"
echo "Transfer Family simulation resources cleaned up"
