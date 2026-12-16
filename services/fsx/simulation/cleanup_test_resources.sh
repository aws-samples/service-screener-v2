#!/bin/bash
# Removes what create_test_resources.sh created (IDs in resources.env). Best effort.
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/resources.env"
[ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; exit 0; }

for v in $(grep '^FILE_SYSTEM=' "$STATE" | cut -d= -f2); do
    aws fsx delete-file-system --region "$REGION" --file-system-id "$v" >/dev/null 2>&1 || true
done
rm -f "$STATE"
echo "FSx simulation resources cleaned up (deletion continues in the background)"
