#!/bin/bash
###############################################################################
# AWS Transfer Family simulation resources for the Prowler-gap rules (L6).
#
#   bad  server, TransferSecurityPolicy-2024-01  (transferServerNotFips,
#        transferServerNoPqSshKex)
#   good server, TransferSecurityPolicy-FIPS-2025-03 (passes both)
# Both are tagged Name=ssv2-pg-bad-transfer / ssv2-pg-good-transfer.
#
# A failure prints "SKIP <rule>: ..." and the script still exits 0. IDs go to
# resources.env for cleanup_test_resources.sh.
# Costs on a real account: two SFTP servers (hourly charge) while they exist.
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/resources.env"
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

server() {  # server <name> <policy>
    save SERVER "$(aws transfer create-server --region "$REGION" --protocols SFTP --security-policy-name "$2" \
        --tags "Key=Name,Value=$1" --query ServerId --output text)"
}

seed_servers() {
    server "$P-bad-transfer" TransferSecurityPolicy-2024-01
    server "$P-good-transfer" TransferSecurityPolicy-FIPS-2025-03
}

echo "=== Transfer Family simulation resources in $REGION"
: >"$STATE"
seed "transferServerNotFips/transferServerNoPqSshKex" seed_servers
echo "=== Transfer Family simulation resources done (IDs in $STATE; remove with cleanup_test_resources.sh)"
exit 0
