#!/bin/bash
# Local test gate: runs the pull request checks of .github/workflows the same way
# every time, then prints a "Local test results" block to paste into the PR body.
#
#   scripts/local-gate.sh                  # all steps except the e2e scan
#   scripts/local-gate.sh --quick          # venv, pytest and bandit only
#   scripts/local-gate.sh --e2e            # all steps plus the AWS Emulator e2e scan
#   scripts/local-gate.sh --out FILE       # also write the results block to FILE
#   scripts/local-gate.sh --e2e --snapshot FILE  # e2e also writes a report snapshot
#                                          # (scripts/report-snapshot.py) to FILE
#   scripts/local-gate.sh --dry-run [...]  # list the steps, run nothing
#
# Environment:
#   SSV2_GATE_VENV    venv to make or reuse (default: <repo>/.venv-gate, gitignored)
#   SSV2_GATE_PYTHON  Python 3.13+ that makes a new venv (default: python3)
#   SSV2_GATE_LOG_DIR step logs (default: a new mktemp dir under $TMPDIR)
#   AWS_EMULATOR_BIN  aws-emulator binary for --e2e (default: aws-emulator on PATH)
#   E2E_SERVICES      service set for --e2e (default: fast, as CI runs on pull requests)
#
# Exit code: 0 when no step failed, 1 when one failed, 2 on a usage error.

# The step functions run as "step_$s", which shellcheck cannot follow.
# shellcheck disable=SC2329
set -uo pipefail

usage() {
    sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
}

QUICK=0
E2E=0
DRY_RUN=0
OUT=""
SNAPSHOT=""
ARGS="$*"
while [ $# -gt 0 ]; do
    case "$1" in
        --quick) QUICK=1 ;;
        --e2e) E2E=1 ;;
        --dry-run) DRY_RUN=1 ;;
        --out)
            [ $# -ge 2 ] || { echo "--out needs a file path" >&2; exit 2; }
            OUT=$2; shift ;;
        --out=*) OUT=${1#--out=} ;;
        --snapshot)
            [ $# -ge 2 ] || { echo "--snapshot needs a file path" >&2; exit 2; }
            SNAPSHOT=$2; shift ;;
        --snapshot=*) SNAPSHOT=${1#--snapshot=} ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done
if [ "$QUICK" = 1 ] && [ "$E2E" = 1 ]; then
    echo "--quick and --e2e do not go together" >&2
    exit 2
fi

if [ -n "$SNAPSHOT" ] && [ "$E2E" != 1 ]; then
    echo "--snapshot needs --e2e" >&2
    exit 2
fi

case "$OUT" in ""|/*) ;; *) OUT="$PWD/$OUT" ;; esac
case "$SNAPSHOT" in ""|/*) ;; *) SNAPSHOT="$PWD/$SNAPSHOT" ;; esac
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 2
VENV="${SSV2_GATE_VENV:-$ROOT/.venv-gate}"
GATE_PYTHON="${SSV2_GATE_PYTHON:-python3}"

STEPS=(venv pytest bandit)
[ "$QUICK" = 1 ] || STEPS+=(vitest validators rulecount)
[ "$E2E" = 1 ] && STEPS+=(e2e)

describe() {
    case "$1" in
        venv)       echo "make or reuse $VENV; pip install requirements.txt, usecases/scheduler/src/infra/requirements.txt, usecases/mcp/mcp_server/requirements.txt and the test tools" ;;
        pytest)     echo "pytest -q -rs --ignore=tests/emulator (CI: pytest); fails on any skip other than shellcheck" ;;
        bandit)     echo "bandit -r . --skip B310 -lll -iii (CI: bandit)" ;;
        vitest)     echo "cloudscape-ui: npm ci, npm run test:run, npm run build (CI: vitest); skipped without npm" ;;
        validators) echo "scripts/validate_reporter.py and scripts/validate_frameworks.py on all files" ;;
        rulecount)  echo "checks and services in services/*/*.reporter.json match the README count" ;;
        e2e)        echo "scripts/e2e-emulator.sh, E2E_SERVICES=${E2E_SERVICES:-fast}, on a free port (never 9797) (CI: e2e)${SNAPSHOT:+; report snapshot to $SNAPSHOT, scan with --disable-content-enrichment 1}" ;;
    esac
}

if [ "$DRY_RUN" = 1 ]; then
    echo "Steps for: scripts/local-gate.sh $ARGS"
    i=1
    for s in "${STEPS[@]}"; do
        printf '%d. %-10s %s\n' "$i" "$s" "$(describe "$s")"
        i=$((i + 1))
    done
    [ -n "$OUT" ] && echo "Results block would be written to $OUT"
    echo "Dry run: nothing was run."
    exit 0
fi

LOG_DIR="${SSV2_GATE_LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ssv2-gate.XXXXXX")}"
mkdir -p "$LOG_DIR"
PY="$VENV/bin/python"
# The venv's tools (pytest, bandit, shellcheck from shellcheck-py) and python3 for
# scripts/e2e-emulator.sh come first.
export PATH="$VENV/bin:$PATH"

SHA=$(git rev-parse HEAD 2>/dev/null || echo unknown)
BRANCH=$(git branch --show-current 2>/dev/null || true)
DIRTY=""
[ -n "$(git status --porcelain 2>/dev/null)" ] && DIRTY=", uncommitted changes (results may not match the commit)"

LOG=""     # log file of the step that runs
DETAIL=""  # one line for the results table, set by each step

# ---- steps: return 0 pass, 1 fail, 3 skipped --------------------------------

step_venv() {
    if [ -x "$PY" ]; then
        DETAIL="reused"
    else
        "$GATE_PYTHON" -m venv "$VENV" || return 1
        DETAIL="new"
    fi
    # Service Screener needs Python 3.13 or newer (setup.py python_requires).
    if ! "$PY" -c 'import sys; sys.exit(sys.version_info < (3, 13))'; then
        echo "$VENV has Python $("$PY" -c 'import platform; print(platform.python_version())'); Python 3.13 or newer is needed. Set SSV2_GATE_PYTHON or SSV2_GATE_VENV." >&2
        DETAIL="Python older than 3.13"
        return 1
    fi
    # Same three installs as ci-tests.yml, then the tools bandit.yml and the
    # tests of the shell scripts use.
    "$PY" -m pip install -q --upgrade pip &&
    "$PY" -m pip install -q -r requirements.txt pytest==9.2.0 &&
    "$PY" -m pip install -q -r usecases/scheduler/src/infra/requirements.txt pyyaml==6.0.4 &&
    "$PY" -m pip install -q -r usecases/mcp/mcp_server/requirements.txt &&
    "$PY" -m pip install -q 'bandit[sarif]==1.9.4' shellcheck-py==0.11.0.1 || return 1
    DETAIL="$DETAIL, Python $("$PY" -c 'import platform; print(platform.python_version())')"
}

step_pytest() {
    env -u AWS_PROFILE -u AWS_ENDPOINT_URL JSII_RUNTIME_PACKAGE_CACHE=disabled SSV2_REQUIRE_IAC_TESTS=1 \
        "$PY" -m pytest -q -rs --ignore=tests/emulator
    local rc=$?
    DETAIL=$(grep -E '[0-9]+ (passed|failed|errors?)' "$LOG" | tail -1 | tr -d '=' | sed -E 's/ in [0-9.]+s.*//; s/^ +//')
    local bad
    bad=$(grep -E '^SKIPPED' "$LOG" | grep -vic shellcheck)
    if [ "$bad" -gt 0 ]; then
        echo "FAIL: $bad skip(s) other than shellcheck:"
        grep -E '^SKIPPED' "$LOG" | grep -vi shellcheck
        DETAIL="$DETAIL; $bad unexpected skip(s)"
        return 1
    fi
    [ "$(git rev-parse --is-shallow-repository)" = true ] && DETAIL="$DETAIL; shallow clone (tests that use git show need full history)"
    if [ "$rc" != 0 ]; then
        echo "Failed tests (full output above in this log):"
        grep -E '^_{3,} .+ _{3,}$' "$LOG" | sed -E 's/^_+ (.+) _+$/  \1/'
    fi
    return "$rc"
}

step_bandit() {
    # CI scans a fresh checkout. Leave out what only a local tree has: this venv
    # (when it sits in the repo) and cloudscape-ui/node_modules.
    # The default .venv-gate goes too when SSV2_GATE_VENV points elsewhere.
    local exclude="./cloudscape-ui/node_modules,./.venv-gate"
    case "$VENV" in "$ROOT"/.venv-gate) ;; "$ROOT"/*) exclude="$exclude,./${VENV#"$ROOT"/}" ;; esac
    bandit -r . --skip B310 -lll -iii -x "$exclude" -q -f json -o "$LOG_DIR/bandit.json"
    local rc=$?
    DETAIL=$("$PY" - "$LOG_DIR/bandit.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
for r in d['results']:
    print(f"{r['filename']}:{r['line_number']} {r['test_id']} {r['issue_text']}", file=sys.stderr)
loc = d['metrics']['_totals']['loc']
print(f"{len(d['results'])} high/high finding(s), {len(d['errors'])} error(s), {loc} lines scanned")
EOF
)
    return "$rc"
}

step_vitest() {
    if ! command -v npm >/dev/null; then
        DETAIL="skipped: npm not found (install Node.js 22.22+)"
        echo "$DETAIL"
        return 3
    fi
    local build="not run"
    (cd cloudscape-ui && npm ci --no-audit --no-fund && npm run test:run)
    local rc=$?
    if [ "$rc" = 0 ]; then
        (cd cloudscape-ui && npm run build)
        rc=$?
        build=$([ "$rc" = 0 ] && echo ok || echo failed)
    fi
    DETAIL="$(sed -E 's/\x1b\[[0-9;]*m//g' "$LOG" | grep -E '^ *Tests ' | tail -1 | sed -E 's/^ +//; s/ +/ /g'), build $build, Node $(node --version)"
    return "$rc"
}

step_validators() {
    "$PY" scripts/validate_reporter.py
    local r1=$?
    "$PY" scripts/validate_frameworks.py
    local r2=$?
    DETAIL="$(grep -c 'Validation passed' "$LOG") reporter files passed, $(grep -cE '^✅ .* entries' "$LOG") framework maps resolve"
    [ "$r1" = 0 ] && [ "$r2" = 0 ]
}

step_rulecount() {
    # Counts the way scripts/RuleCount.py does (one reporter.json per services/ folder),
    # without writing info.json.
    DETAIL=$("$PY" - <<'EOF'
import json, os, re, sys
checks = services = 0
for d in sorted(os.scandir('services'), key=lambda e: e.name):
    if d.is_dir():
        for f in os.scandir(d.path):
            if f.is_file() and f.name.endswith('reporter.json'):
                checks += len(json.load(open(f.path)))
                services += 1
m = re.search(r'([\d,]+) checks across (\d+) services', open('README.md').read())
if not m:
    print('README has no "<N> checks across <M> services" line')
    sys.exit(1)
rc, rs = int(m.group(1).replace(',', '')), int(m.group(2))
print(f'{checks} checks, {services} services; README says {rc:,} / {rs}')
sys.exit(0 if (checks, services) == (rc, rs) else 1)
EOF
)
    local rc=$?
    echo "$DETAIL"
    return "$rc"
}

free_port() {
    "$PY" - <<'EOF'
import socket
while True:
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    if port != 9797:
        print(port)
        break
EOF
}

port_open() {
    "$PY" -c "import socket, sys; s = socket.socket(); sys.exit(0 if s.connect_ex(('127.0.0.1', $1)) == 0 else 1)"
}

# Tracked file the ec2 seed appends to.
SIMLOG=services/ec2/simulation/simulation.log

# Untracked files where seeds and the scan write: services/*/simulation/ and
# usecases/wa-summarizer/wafr_report/. output.zip, __fork/ and adminlte/aws/ are gitignored.
untracked_run_files() {
    git ls-files --others --exclude-standard -- services usecases/wa-summarizer/wafr_report |
        grep -E '^services/[^/]+/simulation/|^usecases/wa-summarizer/wafr_report/' | sort
}

E2E_PORT=""
stop_e2e_emulator() {
    # scripts/e2e-emulator.sh stops the emulator it started; this is the backstop for
    # an interrupted run. The port was free when picked, so only our emulator is on it.
    if [ -n "$E2E_PORT" ] && port_open "$E2E_PORT"; then
        pkill -f -- "-b 127.0.0.1 -p $E2E_PORT\$" || true
    fi
}

step_e2e() {
    local bin="${AWS_EMULATOR_BIN:-$(command -v aws-emulator || true)}"
    if [ ! -x "$bin" ]; then
        DETAIL="no aws-emulator binary: set AWS_EMULATOR_BIN (see docs/dev-agents.md, AWS Emulator tests)"
        echo "$DETAIL"
        return 1
    fi
    E2E_PORT=$(free_port)
    local before after simlog_clean=0 emu_dir_new=0
    # The emulator keeps per-port state in this dir; a new port each run would leave
    # one empty dir behind per run.
    local emu_dir="$HOME/.aws/emulator/$E2E_PORT"
    [ -e "$emu_dir" ] || emu_dir_new=1
    before=$(untracked_run_files)
    git diff --quiet -- "$SIMLOG" && simlog_clean=1
    echo "== e2e on 127.0.0.1:$E2E_PORT with $bin"
    EMU_PORT=$E2E_PORT E2E_SERVICES="${E2E_SERVICES:-fast}" AWS_EMULATOR_BIN="$bin" \
        E2E_LOG_DIR="$LOG_DIR/e2e" E2E_SNAPSHOT="$SNAPSHOT" bash scripts/e2e-emulator.sh
    local rc=$?
    sleep 1
    if port_open "$E2E_PORT"; then
        echo "Emulator still listening on $E2E_PORT after the run; stopping it"
        stop_e2e_emulator
    fi
    DETAIL="port $E2E_PORT, $(grep -m1 -oE '[0-9]+ services seeded' "$LOG" || echo 'seed or scan failed')"
    local total
    total=$(grep -m1 -oE 'Total Resources scanned: [0-9]+' "$LOG_DIR/e2e/summary.txt" 2>/dev/null)
    [ -n "$total" ] && DETAIL="$DETAIL, $total"
    [ -n "$SNAPSHOT" ] && [ -f "$SNAPSHOT" ] && DETAIL="$DETAIL, snapshot $(basename "$SNAPSHOT")"
    # Undo what the seeds and the scan wrote (docs/dev-agents.md, End-to-end scan),
    # but only files that were not there before this run.
    after=$(untracked_run_files)
    local f n=0
    while IFS= read -r f; do
        [ -n "$f" ] && rm -f -- "$f" && n=$((n + 1))
    done < <(comm -13 <(printf '%s\n' "$before") <(printf '%s\n' "$after"))
    rmdir usecases/wa-summarizer/wafr_report 2>/dev/null
    # rmdir: only an empty dir goes; anything the emulator left in it stays.
    [ "$emu_dir_new" = 1 ] && rmdir "$emu_dir" 2>/dev/null
    [ "$simlog_clean" = 1 ] && git checkout -q -- "$SIMLOG"
    echo "Removed $n file(s) the run created; restored $SIMLOG: $simlog_clean"
    DETAIL="$DETAIL, removed $n seed/report file(s) it made"
    E2E_PORT=""
    return "$rc"
}

# ---- runner ------------------------------------------------------------------

trap 'stop_e2e_emulator; exit 130' INT TERM

declare -a RESULT TIME INFO
FAILED=0
SKIPPED=""
START=$SECONDS
echo "Local gate on $SHA${BRANCH:+ ($BRANCH)}$DIRTY; logs in $LOG_DIR"
for i in "${!STEPS[@]}"; do
    s=${STEPS[$i]}
    if [ "$s" != venv ] && [ "${RESULT[0]}" = fail ]; then
        RESULT[i]="not run"; TIME[i]=0; INFO[i]="venv failed"
        continue
    fi
    LOG="$LOG_DIR/$s.log"
    DETAIL=""
    t0=$SECONDS
    printf '== %-10s ... ' "$s"
    "step_$s" >"$LOG" 2>&1
    rc=$?
    TIME[i]=$((SECONDS - t0))
    INFO[i]=$DETAIL
    case "$rc" in
        0) RESULT[i]=pass ;;
        3) RESULT[i]=skipped; SKIPPED="$SKIPPED $s" ;;
        *) RESULT[i]=fail; FAILED=1 ;;
    esac
    printf '%s (%ss) %s\n' "${RESULT[i]}" "${TIME[i]}" "$DETAIL"
    if [ "${RESULT[i]}" = fail ]; then
        echo "---- last 25 lines of $LOG"
        tail -25 "$LOG"
        echo "----"
    fi
done
TOTAL=$((SECONDS - START))

if [ "$FAILED" = 1 ]; then
    OVERALL="**FAIL**"
elif [ -n "$SKIPPED" ]; then
    OVERALL="**PASS**, skipped:$SKIPPED"
else
    OVERALL="**PASS**"
fi
PYV=$("$PY" -c 'import platform; print(platform.python_version())' 2>/dev/null || echo unknown)
NODEV=$(node --version 2>/dev/null || echo none)

BLOCK=$(
    echo "### Local test results"
    echo
    echo "- Commit: \`$SHA\`${BRANCH:+ (\`$BRANCH\`)}$DIRTY"
    echo "- Command: \`scripts/local-gate.sh${ARGS:+ $ARGS}\`"
    echo "- Python $PYV, Node $NODEV, $(uname -sm)"
    echo "- Date: $(date -u '+%Y-%m-%d %H:%M UTC'), total ${TOTAL}s"
    echo
    echo "| Step | Result | Time | Details |"
    echo "|---|---|---|---|"
    for i in "${!STEPS[@]}"; do
        echo "| ${STEPS[$i]} | ${RESULT[$i]} | ${TIME[$i]}s | ${INFO[$i]//|/\\|} |"
    done
    echo
    echo "Overall: $OVERALL"
)
echo
echo "$BLOCK"
if [ -n "$OUT" ]; then
    printf '%s\n' "$BLOCK" >"$OUT" && echo && echo "Results block written to $OUT"
fi
exit "$FAILED"
