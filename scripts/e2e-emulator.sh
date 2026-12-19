#!/bin/bash
# End-to-end scan against the local AWS Emulator (no AWS account, no real resources).
#
#   scripts/e2e-emulator.sh                          # full set
#   E2E_SERVICES=fast scripts/e2e-emulator.sh        # fast set (CI on pull requests)
#   E2E_SERVICES=s3,iam,ec2 scripts/e2e-emulator.sh  # any comma list from FULL_SERVICES
#   E2E_SNAPSHOT=snap.json scripts/e2e-emulator.sh   # also write a report snapshot
#                                                    # (scripts/report-snapshot.py); the
#                                                    # scan then runs with
#                                                    # --disable-content-enrichment 1
#                                                    # and PYTHONHASHSEED=0
#
# Uses an emulator already healthy on 127.0.0.1:$EMU_PORT, or starts one from
# $AWS_EMULATOR_BIN (default: aws-emulator on PATH), bound to 127.0.0.1 only,
# and stops it on exit. Seeds each service from its own simulation folder, runs
# the scan (building the Cloudscape UI first if needed), then checks: every seed ok,
# scan exit 0, output.zip holds index.html (Cloudscape) and index-legacy.html.
# Seed logs and summary.txt go to $E2E_LOG_DIR. Seeds write their resource-ID
# files next to themselves, so the work tree is not clean afterwards.
set -euo pipefail

EMU_PORT="${EMU_PORT:-9297}"
REGION=us-east-1
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
case "${E2E_SNAPSHOT:-}" in ""|/*) ;; *) E2E_SNAPSHOT="$PWD/$E2E_SNAPSHOT" ;; esac
EMU_DIR="$HOME/.aws/emulator/$EMU_PORT"
ENDPOINT="https://127.0.0.1:$EMU_PORT"
# One default log dir per port, so two runs on different ports keep apart.
LOG_DIR="${E2E_LOG_DIR:-${TMPDIR:-/tmp}/ssv2-e2e-$EMU_PORT}"

# Services whose seed script finishes on the AWS Emulator. Not here:
#   emr - `aws emr create-default-roles` cannot resolve a service principal
#         for a custom endpoint, so the seed stops before any cluster
#   services with no simulation/create_test_resources.sh
FULL_SERVICES=accessanalyzer,acm,apigateway,appsync,athena,backup,bedrock,cloudformation,cloudfront,cloudtrail,cloudwatch,codebuild,cognito,config,dms,dynamodb,ec2,ecr,ecs,efs,eks,elasticache,eventbridge,firehose,fsx,glue,guardduty,iam,inspector,kinesis,kms,lambda,networkfirewall,opensearch,rds,redshift,route53,s3,sagemaker,secretsmanager,securityhub,sns,sqs,ssm,stepfunctions,transfer,wafv2
FAST_SERVICES=s3,iam,lambda,dynamodb,kms,sqs,sns,ec2,rds,cloudfront,cloudtrail,apigateway

case "${E2E_SERVICES:-full}" in
    full) SERVICES=$FULL_SERVICES ;;
    fast) SERVICES=$FAST_SERVICES ;;
    *)    SERVICES=$E2E_SERVICES ;;
esac
IFS=, read -ra SVC_LIST <<<"$SERVICES"
for svc in "${SVC_LIST[@]}"; do
    [[ ",$FULL_SERVICES," == *",$svc,"* ]] || { echo "Unknown or unsupported service: $svc (see FULL_SERVICES)" >&2; exit 2; }
done

healthy() {
    [ -f "$EMU_DIR/ca.pem" ] && curl -sf --cacert "$EMU_DIR/ca.pem" "$ENDPOINT/__admin/health" >/dev/null
}

EMU_PID=""
# Seed scratch files (policy JSON and the like) for this run only. mktemp
# honours TMPDIR; each seed gets its own subdir via SEED_TMPDIR.
RUN_TMP=$(mktemp -d)
cleanup() {
    if [ -n "$EMU_PID" ]; then kill "$EMU_PID" 2>/dev/null || true; fi
    rm -rf "$RUN_TMP"
}
trap cleanup EXIT

mkdir -p "$LOG_DIR"
SUMMARY="$LOG_DIR/summary.txt"
: >"$SUMMARY"
BIN="${AWS_EMULATOR_BIN:-$(command -v aws-emulator || true)}"
if [ -x "$BIN" ]; then
    # Only right for an already-running emulator if it came from the same binary.
    echo "emulator $("$BIN" --version | head -1)" | tee -a "$SUMMARY"
else
    echo "emulator version unknown (no binary; using a running emulator)" | tee -a "$SUMMARY"
fi
start=$SECONDS
if healthy; then
    echo "== Using running emulator on $ENDPOINT"
else
    [ -x "$BIN" ] || { echo "No emulator on $ENDPOINT and no aws-emulator binary (set AWS_EMULATOR_BIN)" >&2; exit 2; }
    echo "== Starting $BIN on 127.0.0.1:$EMU_PORT"
    EMULATOR_TELEMETRY=off "$BIN" -b 127.0.0.1 -p "$EMU_PORT" >"$LOG_DIR/aws-emulator.log" 2>&1 &
    EMU_PID=$!
    for _ in $(seq 120); do healthy && break; sleep 1; done
    healthy || { echo "Emulator did not become healthy" >&2; exit 2; }
fi
printf '%-31s %4ss\n' "emulator ready" "$((SECONDS - start))" | tee -a "$SUMMARY"

# Same isolation as utils/CheckRunner.emulatorSession(): drop real credentials,
# point every AWS call at the emulator.
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_SECURITY_TOKEN AWS_PROFILE AWS_DEFAULT_PROFILE
export AWS_ENDPOINT_URL="$ENDPOINT" \
       AWS_SHARED_CREDENTIALS_FILE="$EMU_DIR/emulator_credentials" \
       AWS_CONFIG_FILE="$EMU_DIR/config" \
       AWS_CA_BUNDLE="$EMU_DIR/ca.pem" \
       AWS_EC2_METADATA_DISABLED=true \
       AWS_DISABLE_HOST_PREFIX_INJECTION=true \
       AWS_PAGER="" \
       AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"

# Fail closed before seeding: the resolved STS endpoint must be the emulator.
python3 - <<'EOF'
import boto3, os, sys
ep = boto3.client('sts').meta.endpoint_url
sys.exit(0 if ep == os.environ['AWS_ENDPOINT_URL'] else f'Refusing: STS endpoint is {ep}')
EOF

# Seed every service, even after a failure, so summary.txt shows them all.
FAILED=0
for svc in "${SVC_LIST[@]}"; do
    dir=$svc; [ "$svc" = lambda ] && dir=lambda_
    # Seeds take the region from AWS_REGION. ec2 asks "Continue? (yes/no)";
    # the others' prompts (cloudtrail, dynamodb) get "n" = continue, skip extras.
    answer=n; [ "$svc" = ec2 ] && answer=yes
    log="$LOG_DIR/seed-$svc.log"
    start=$SECONDS
    mkdir -p "$RUN_TMP/$svc"
    if (cd "$ROOT/services/$dir/simulation" && printf '%s\n' "$answer" | SEED_TMPDIR="$RUN_TMP/$svc" timeout 300 bash ./create_test_resources.sh) >"$log" 2>&1; then
        status=ok
    else
        status="FAILED rc=$?"; FAILED=1
        tail -5 "$log" >&2
    fi
    printf '%-16s %-14s %4ss\n' "$svc" "$status" "$((SECONDS - start))" | tee -a "$SUMMARY"
done
[ "$FAILED" = 0 ] || { echo "FAIL: seed failed; see $SUMMARY and $LOG_DIR/seed-*.log" >&2; exit 1; }

cd "$ROOT"
# The Cloudscape UI is the default report, but only when it is built.
if [ ! -f cloudscape-ui/dist/index.html ]; then
    echo "== Building the Cloudscape UI"
    (cd cloudscape-ui && npm ci && npm run build) >"$LOG_DIR/ui-build.log" 2>&1 \
        || { tail -20 "$LOG_DIR/ui-build.log" >&2; echo "FAIL: Cloudscape UI build; see $LOG_DIR/ui-build.log" >&2; exit 1; }
fi

SCAN_ARGS=(--regions "$REGION" --services "$SERVICES" --resume 0)
if [ -n "${E2E_SNAPSHOT:-}" ]; then
    # A snapshot must not depend on content fetched from the web, or on set
    # order (IamAccount joins a set of actions into its message).
    SCAN_ARGS+=(--disable-content-enrichment 1)
    export PYTHONHASHSEED=0
    # main.py does not clear an old __fork/error.txt and moves it into the report.
    # Older test runs left one there (tests/conftest.py now keeps pytest out).
    rm -f __fork/error.txt
fi
echo "== Scanning $SERVICES"
start=$SECONDS
python3 main.py "${SCAN_ARGS[@]}" 2>&1 | tee "$LOG_DIR/scan.log"
echo "scan ok $((SECONDS - start))s: $(grep -m1 'Total Resources scanned' "$LOG_DIR/scan.log")" | tee -a "$SUMMARY"
# A protocol mismatch between botocore and the emulator fails every call of that
# service, yet the scan exits 0. Seen with Athena: botocore >= 1.44.17 sends
# rest-json, which emulator 1.0.1016 rejects ("missing required header
# x-amz-target"); 1.0.1288 accepts it. Real AWS accepts both.
if grep -q 'SerializationException' "$LOG_DIR/scan.log"; then
    grep 'SerializationException' "$LOG_DIR/scan.log" | sort | uniq -c | head -20 >&2
    echo "FAIL: SerializationException in scan.log (botocore and emulator disagree on a protocol; use the emulator release pinned in e2e-emulator.yml)" >&2
    exit 1
fi

[ -f output.zip ] || { echo "FAIL: output.zip missing" >&2; exit 1; }
python3 -c "import sys, zipfile; n = zipfile.ZipFile('output.zip').namelist(); has = lambda f: any(p.endswith('/' + f) or p == f for p in n); sys.exit(0 if has('index.html') and has('index-legacy.html') else 'FAIL: output.zip needs index.html (Cloudscape) and index-legacy.html (AdminLTE)')"
if [ -n "${E2E_SNAPSHOT:-}" ]; then
    python3 scripts/report-snapshot.py output.zip --out "$E2E_SNAPSHOT" \
        || { echo "FAIL: report snapshot" >&2; exit 1; }
    echo "snapshot written to $E2E_SNAPSHOT" | tee -a "$SUMMARY"
fi
echo "total ${SECONDS}s" | tee -a "$SUMMARY"
echo "== PASS: ${#SVC_LIST[@]} services seeded, scan exit 0, output.zip has index.html and index-legacy.html"
