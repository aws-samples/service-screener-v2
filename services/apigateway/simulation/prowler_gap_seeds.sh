#!/bin/bash
###############################################################################
# API Gateway seeds for the Prowler-gap rule PostQuantumTLS (L6).
#
#   bad-pqtls.ssv2-pg.example.com : regional custom domain, TLS_1_2
#   good-pqtls.ssv2-pg.example.com: SecurityPolicy_TLS13_1_2_PQ_2025_09
# Uses a self-signed certificate imported into ACM.
# Optional: a failure prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # delete what this script created
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
TMP="${SEED_TMPDIR:-$(mktemp -d)}"
mkdir -p "$TMP"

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

domain() {  # domain <name> <policy> <cert>
    aws apigateway create-domain-name --region "$REGION" --domain-name "$1" --regional-certificate-arn "$3" \
        --endpoint-configuration types=REGIONAL --security-policy "$2" >/dev/null
    save DOMAIN "$1"
}

seed_domains() {
    local cert
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=*.ssv2-pg.example.com" \
        -keyout "$TMP/apigw.key" -out "$TMP/apigw.crt" 2>/dev/null
    cert=$(aws acm import-certificate --region "$REGION" --certificate "fileb://$TMP/apigw.crt" \
        --private-key "fileb://$TMP/apigw.key" --query CertificateArn --output text)
    save CERT "$cert"
    domain bad-pqtls.ssv2-pg.example.com TLS_1_2 "$cert"
    domain good-pqtls.ssv2-pg.example.com SecurityPolicy_TLS13_1_2_PQ_2025_09 "$cert"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^DOMAIN=' "$STATE" | cut -d= -f2); do
        aws apigateway delete-domain-name --region "$REGION" --domain-name "$v" 2>/dev/null || true
    done
    v=$(get CERT); [ -n "$v" ] && aws acm delete-certificate --region "$REGION" --certificate-arn "$v" 2>/dev/null
    rm -f "$STATE"
    echo "Prowler-gap API Gateway seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap API Gateway seeds"
seed PostQuantumTLS seed_domains
echo "=== Prowler-gap API Gateway seeds done (IDs in $STATE)"
exit 0
