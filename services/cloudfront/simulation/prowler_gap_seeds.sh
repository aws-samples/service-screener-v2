#!/bin/bash
###############################################################################
# CloudFront seeds for the Prowler-gap rules (lane notes L7).
#
#   bad  ssv2-pg-bad-cf : default *.cloudfront.net certificate (cloudfrontNoPqcTls),
#                         no response headers policy (cloudfrontSecurityHeadersMissing)
#   good ssv2-pg-good-cf: custom ACM certificate with TLSv1.3_2025, managed
#                         SecurityHeadersPolicy on the default cache behavior
# Optional: a failure prints "SKIP <rule>: ..." and the script still exits 0.
#
#   bash prowler_gap_seeds.sh            # create
#   bash prowler_gap_seeds.sh --cleanup  # disable + delete what this script created
###############################################################################
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/prowler_gap_resources.env"
TMP="${SEED_TMPDIR:-$(mktemp -d)}"
mkdir -p "$TMP"
P=ssv2-pg
SECURITY_HEADERS_POLICY=67f7725c-6f97-4210-82d7-5512b31e9d03   # AWS managed SecurityHeadersPolicy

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

# dist_config <comment> <viewer-certificate-json> <response-headers-policy-id or "">
dist_config() {
    local rhp=""
    [ -n "$3" ] && rhp="\"ResponseHeadersPolicyId\": \"$3\","
    cat <<EOF
{
  "CallerReference": "$1-$(date +%s)",
  "Comment": "$1",
  "Enabled": true,
  "Origins": {"Quantity": 1, "Items": [{"Id": "origin", "DomainName": "example.com",
    "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
      "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]}}}]},
  "DefaultCacheBehavior": {"TargetOriginId": "origin", "ViewerProtocolPolicy": "redirect-to-https",
    $rhp
    "CachePolicyId": "658327ea-f89d-4fab-a63d-7e88639e58f6"},
  "ViewerCertificate": $2
}
EOF
}

seed_bad() {
    dist_config "$P-bad-cf" '{"CloudFrontDefaultCertificate": true}' "" >"$TMP/cf-bad.json"
    save DIST "$(aws cloudfront create-distribution --distribution-config "file://$TMP/cf-bad.json" \
        --query Distribution.Id --output text)"
}

seed_good() {
    local cert
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=cdn.ssv2-pg.example.com" \
        -keyout "$TMP/cf.key" -out "$TMP/cf.crt" 2>/dev/null
    cert=$(aws acm import-certificate --region us-east-1 --certificate "fileb://$TMP/cf.crt" \
        --private-key "fileb://$TMP/cf.key" --query CertificateArn --output text)
    save CERT "$cert"
    dist_config "$P-good-cf" \
        "{\"ACMCertificateArn\": \"$cert\", \"SSLSupportMethod\": \"sni-only\", \"MinimumProtocolVersion\": \"TLSv1.3_2025\"}" \
        "$SECURITY_HEADERS_POLICY" >"$TMP/cf-good.json"
    save DIST "$(aws cloudfront create-distribution --distribution-config "file://$TMP/cf-good.json" \
        --query Distribution.Id --output text)"
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    local id etag
    for id in $(grep '^DIST=' "$STATE" | cut -d= -f2); do
        aws cloudfront get-distribution-config --id "$id" >"$TMP/cf-cur.json" 2>/dev/null || continue
        etag=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ETag"])' "$TMP/cf-cur.json")
        python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["DistributionConfig"]; d["Enabled"]=False; print(json.dumps(d))' \
            "$TMP/cf-cur.json" >"$TMP/cf-off.json"
        etag=$(aws cloudfront update-distribution --id "$id" --if-match "$etag" \
            --distribution-config "file://$TMP/cf-off.json" --query ETag --output text 2>/dev/null) || continue
        aws cloudfront wait distribution-deployed --id "$id" 2>/dev/null || true
        aws cloudfront delete-distribution --id "$id" --if-match "$etag" 2>/dev/null || true
    done
    id=$(get CERT); [ -n "$id" ] && aws acm delete-certificate --region us-east-1 --certificate-arn "$id" 2>/dev/null
    rm -f "$STATE"
    echo "Prowler-gap CloudFront seeds cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap CloudFront seeds"
seed "cloudfrontNoPqcTls/cloudfrontSecurityHeadersMissing (bad)" seed_bad
seed "cloudfrontNoPqcTls/cloudfrontSecurityHeadersMissing (good)" seed_good
echo "=== Prowler-gap CloudFront seeds done (IDs in $STATE)"
exit 0
