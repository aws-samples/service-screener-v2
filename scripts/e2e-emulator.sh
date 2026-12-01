#!/bin/bash
# End-to-end scan against the local AWS Emulator (no AWS account, no real resources).
#
#   scripts/e2e-emulator.sh
#
# Uses an emulator already healthy on 127.0.0.1:$EMU_PORT, or starts one from
# $AWS_EMULATOR_BIN (default: aws-emulator on PATH), bound to 127.0.0.1 only,
# and stops it on exit. Seeds iam, lambda, dynamodb, kms and s3, runs the scan,
# then checks: exit 0, output.zip exists, output.zip holds an index.html.
set -euo pipefail

EMU_PORT="${EMU_PORT:-9297}"
REGION=us-east-1
SERVICES=s3,iam,lambda,dynamodb,kms
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EMU_DIR="$HOME/.aws/emulator/$EMU_PORT"
ENDPOINT="https://127.0.0.1:$EMU_PORT"

healthy() {
    [ -f "$EMU_DIR/ca.pem" ] && curl -sf --cacert "$EMU_DIR/ca.pem" "$ENDPOINT/__admin/health" >/dev/null
}

EMU_PID=""
cleanup() { if [ -n "$EMU_PID" ]; then kill "$EMU_PID" 2>/dev/null || true; fi; }
trap cleanup EXIT

if healthy; then
    echo "== Using running emulator on $ENDPOINT"
else
    BIN="${AWS_EMULATOR_BIN:-$(command -v aws-emulator || true)}"
    [ -x "$BIN" ] || { echo "No emulator on $ENDPOINT and no aws-emulator binary (set AWS_EMULATOR_BIN)" >&2; exit 2; }
    echo "== Starting $BIN on 127.0.0.1:$EMU_PORT"
    EMULATOR_TELEMETRY=off "$BIN" -b 127.0.0.1 -p "$EMU_PORT" >"${TMPDIR:-/tmp}/aws-emulator-$EMU_PORT.log" 2>&1 &
    EMU_PID=$!
    for _ in $(seq 120); do healthy && break; sleep 1; done
    healthy || { echo "Emulator did not become healthy" >&2; exit 2; }
fi

# Same isolation as utils/CheckRunner.emulatorSession(): drop real credentials,
# point every AWS call at the emulator.
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_SECURITY_TOKEN AWS_PROFILE AWS_DEFAULT_PROFILE
export AWS_ENDPOINT_URL="$ENDPOINT" \
       AWS_SHARED_CREDENTIALS_FILE="$EMU_DIR/emulator_credentials" \
       AWS_CONFIG_FILE="$EMU_DIR/config" \
       AWS_CA_BUNDLE="$EMU_DIR/ca.pem" \
       AWS_EC2_METADATA_DISABLED=true \
       AWS_DISABLE_HOST_PREFIX_INJECTION=true \
       AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"

# Fail closed before seeding: the resolved STS endpoint must be the emulator.
python3 - <<'EOF'
import boto3, os, sys
ep = boto3.client('sts').meta.endpoint_url
sys.exit(0 if ep == os.environ['AWS_ENDPOINT_URL'] else f'Refusing: STS endpoint is {ep}')
EOF

for svc in iam lambda_ dynamodb kms s3; do
    echo "== Seeding $svc"
    # printf answers "no" to the dynamodb seed's optional prompt.
    (cd "$ROOT/services/$svc/simulation" && printf 'n\n' | bash ./create_test_resources.sh "$REGION") >"${TMPDIR:-/tmp}/seed-$svc.log" 2>&1 \
        || { echo "Seed failed for $svc; see ${TMPDIR:-/tmp}/seed-$svc.log" >&2; tail -5 "${TMPDIR:-/tmp}/seed-$svc.log" >&2; exit 1; }
done

echo "== Scanning $SERVICES"
cd "$ROOT"
python3 main.py --regions "$REGION" --services "$SERVICES" --beta 1 --resume 0

[ -f output.zip ] || { echo "FAIL: output.zip missing" >&2; exit 1; }
python3 -c "import sys, zipfile; n = zipfile.ZipFile('output.zip').namelist(); sys.exit(0 if any(p.endswith('/index.html') or p == 'index.html' for p in n) else 'FAIL: no index.html in output.zip')"
echo "== PASS: scan exit 0, output.zip has index.html"
