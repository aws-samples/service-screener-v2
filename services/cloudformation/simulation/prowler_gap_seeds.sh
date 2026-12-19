#!/bin/bash
###############################################################################
# CloudFormation seed for the Prowler-gap rule cfnCdkBootstrapOutdated (L6).
#
# The rule reads only the stack named CDKToolkit, one per Region, so one scan
# Region shows one state. This seeds the bad state: CDKToolkit with output
# BootstrapVersion=14 (minimum is 21). Set PG_CDK_BOOTSTRAP_VERSION=25 to seed
# the good state instead. The script skips when a real CDKToolkit stack exists.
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
VERSION="${PG_CDK_BOOTSTRAP_VERSION:-14}"

cfn() { aws cloudformation "$@" --region "$REGION"; }
save() { [ -n "$2" ] || { echo "no value for $1"; return 1; }; echo "$1=$2" >>"$STATE"; echo "  $1=$2"; }
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}

seed_cdktoolkit() {
    if cfn describe-stacks --stack-name CDKToolkit >/dev/null 2>&1; then
        echo "CDKToolkit already exists in $REGION; not touching it"
        return 0
    fi
    cat >"$TMP/cdktoolkit.json" <<EOF
{"Description":"ssv2-pg fake CDKToolkit (BootstrapVersion $VERSION) for cfnCdkBootstrapOutdated",
 "Resources":{"Handle":{"Type":"AWS::CloudFormation::WaitConditionHandle"}},
 "Outputs":{"BootstrapVersion":{"Value":"$VERSION"}}}
EOF
    cfn create-stack --stack-name CDKToolkit --template-body "file://$TMP/cdktoolkit.json" \
        --tags Key=ServiceScreenerTest,Value=prowler-gap >/dev/null
    save STACK CDKToolkit
    cfn wait stack-create-complete --stack-name CDKToolkit
}

cleanup() {
    [ -f "$STATE" ] || { echo "Nothing to clean ($STATE missing)"; return 0; }
    grep -q '^STACK=CDKToolkit' "$STATE" && cfn delete-stack --stack-name CDKToolkit 2>/dev/null
    rm -f "$STATE"
    echo "Prowler-gap CloudFormation seed cleaned up"
}

if [ "${1:-}" = "--cleanup" ]; then cleanup; exit 0; fi

: >"$STATE"
echo "=== Prowler-gap CloudFormation seed"
seed "cfnCdkBootstrapOutdated (BootstrapVersion $VERSION)" seed_cdktoolkit
echo "=== Prowler-gap CloudFormation seed done (IDs in $STATE)"
exit 0
