#!/bin/bash
###############################################################################
# ACM Private CA seeds for the Prowler-gap rule pcaCaNotPqcKeyAlgorithm (L7).
#
#   CN=ssv2-pg-bad-pca  root CA with RSA_2048
#   CN=ssv2-pg-good-pca root CA with ML_DSA_65
# A Private CA costs money on a real account (monthly fee from creation), so
# this runs only on the AWS Emulator unless PG_PCA_REAL=1.
# Optional: a failure prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # disable + delete what this script created
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
P=ssv2-pg

pca() { aws acm-pca "$@" --region "$REGION"; }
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

ca() {  # ca <cn> <key-algorithm> <signing-algorithm>
    save CA "$(pca create-certificate-authority --certificate-authority-type ROOT \
        --certificate-authority-configuration "KeyAlgorithm=$2,SigningAlgorithm=$3,Subject={CommonName=$1}" \
        --tags Key=Name,Value="$1" --query CertificateAuthorityArn --output text)"
}

seed_cas() {
    if ! on_emulator && [ "${PG_PCA_REAL:-0}" != 1 ]; then
        echo "not on the AWS Emulator: no Private CA created (set PG_PCA_REAL=1 to allow)"
        return 0
    fi
    ca "$P-bad-pca" RSA_2048 SHA256WITHRSA
    ca "$P-good-pca" ML_DSA_65 ML_DSA_65
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local v
    for v in $(grep '^CA=' "$STATE" | cut -d= -f2-); do
        pca update-certificate-authority --certificate-authority-arn "$v" --status DISABLED 2>/dev/null || true
        pca delete-certificate-authority --certificate-authority-arn "$v" --permanent-deletion-time-in-days 7 2>/dev/null || true
    done
    rm -f "$STATE"
    echo "Prowler-gap ACM PCA seeds scheduled for deletion"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap ACM PCA seeds"
seed pcaCaNotPqcKeyAlgorithm seed_cas
echo "=== Prowler-gap ACM PCA seeds done (IDs in $STATE)"
exit 0
