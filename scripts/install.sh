#!/usr/bin/env bash
# Install Service Screener from this clone: a Python venv with the
# requirements, the Cloudscape report UI, and a `screener` command.
# Safe to run again. See docs/INSTALL.md for the same steps by hand.
# shellcheck disable=SC2016  # single-quoted lines are shell code written out to run later
set -euo pipefail
trap 'echo "ERROR: scripts/install.sh stopped at line $LINENO. Fix the error above and run it again." >&2' ERR

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UI_DIR="$REPO/cloudscape-ui"
VENV="$REPO/.venv"
PY=""
BUILD_UI=1
DRY_RUN=0
PY_MIN=3.13
NODE_MIN=22.22.0
NVM_VERSION=v0.41.0
NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
BIN_DIR="$HOME/.local/bin"
WRAPPER="$BIN_DIR/screener"
PATH_MARKER="# service-screener-v2: add ~/.local/bin to PATH"

usage() {
  cat <<EOF
Usage: bash scripts/install.sh [options]

Sets up Service Screener in this clone ($REPO):
  1. Python $PY_MIN (on Amazon Linux / CloudShell: sudo yum install -y python3.13 if missing)
  2. A venv at $VENV, then pip install -r requirements.txt
  3. Node.js $NODE_MIN+ (nvm $NVM_VERSION into ~/.nvm if missing or older), then
     npm ci and npm run build in cloudscape-ui
  4. A 'screener' command at $WRAPPER

Options:
  --no-ui         Skip Node.js and the Cloudscape UI build. The scan then
                  writes the AdminLTE report as index.html.
  --venv DIR      Put the venv in DIR (default: $VENV)
  --python CMD    Python to build the venv with (default: python3.13)
  --dry-run       Print the steps without running them
  -h, --help      Show this help
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
say() { printf '\n==> %s\n' "$*"; }

# Print a command, then run it (unless --dry-run).
run() {
  printf '+ %s\n' "$*"
  if [ "$DRY_RUN" -eq 0 ]; then "$@"; fi
}

# Same as run, inside directory $1.
run_in() {
  local dir="$1"; shift
  printf '+ (cd %s && %s)\n' "$dir" "$*"
  if [ "$DRY_RUN" -eq 0 ]; then (cd "$dir" && "$@"); fi
}

# version_ge HAVE WANT: true when HAVE >= WANT (dotted numbers, leading v ok).
version_ge() {
  local have="${1#v}" want="${2#v}"
  [ "$(printf '%s\n%s\n' "$want" "$have" | sort -V | head -n 1)" = "$want" ]
}

# Python checks against PY_MIN (major.minor).
py_at_least_min() {
  "$1" -c "import sys; sys.exit(sys.version_info[:2] < tuple(int(x) for x in '$PY_MIN'.split('.')))" 2>/dev/null
}
py_version() {
  "$1" -c 'import platform; print(platform.python_version())' 2>/dev/null || echo unknown
}

is_amazon_linux() { grep -qs '^ID="\{0,1\}amzn' /etc/os-release; }

while [ $# -gt 0 ]; do
  case "$1" in
    --no-ui) BUILD_UI=0 ;;
    --dry-run) DRY_RUN=1 ;;
    --venv) [ $# -ge 2 ] || die "--venv needs a directory"; VENV="$2"; shift ;;
    --python) [ $# -ge 2 ] || die "--python needs a command"; PY="$2"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
  shift
done

[ -f "$REPO/main.py" ] && [ -f "$REPO/requirements.txt" ] \
  || die "$REPO does not look like a service-screener-v2 clone"
[ "$DRY_RUN" -eq 1 ] && say "Dry run: printing the steps only"

# --- 1. Python --------------------------------------------------------------
say "Python $PY_MIN"
if [ -x "$VENV/bin/python" ]; then
  echo "Reusing venv $VENV"
elif [ -n "$PY" ]; then
  command -v "$PY" >/dev/null || die "--python $PY not found"
elif command -v python3.13 >/dev/null; then
  PY="$(command -v python3.13)"
elif is_amazon_linux; then
  sudo_cmd=()
  [ "$(id -u)" -ne 0 ] && sudo_cmd=(sudo)
  run ${sudo_cmd[@]+"${sudo_cmd[@]}"} yum install -y python3.13
  PY=python3.13
else
  die "Python $PY_MIN not found. Install python3.13 (or pass --python), then run this again."
fi
[ -n "$PY" ] && echo "Using $PY"

# --- 2. venv and Python packages --------------------------------------------
say "venv and Python packages"
if [ ! -x "$VENV/bin/python" ]; then
  # Checked in --dry-run too: it only asks the interpreter its version.
  if [ "$DRY_RUN" -eq 0 ] || command -v "$PY" >/dev/null; then
    py_at_least_min "$PY" \
      || die "$PY is Python $(py_version "$PY"). Service Screener needs Python $PY_MIN or newer. Install python3.13 (Amazon Linux: sudo yum install -y python3.13) or pass --python, then run this again."
  fi
  run "$PY" -m venv "$VENV"
fi
if [ "$DRY_RUN" -eq 0 ]; then
  py_at_least_min "$VENV/bin/python" \
    || die "venv $VENV has Python $(py_version "$VENV/bin/python"). Service Screener needs Python $PY_MIN or newer. Remove the venv, or pass --venv with a new directory."
fi
run "$VENV/bin/python" -m pip install --upgrade pip
# requirements.txt ends with `-e .`, which pip reads from the current directory.
run_in "$REPO" "$VENV/bin/python" -m pip install -r requirements.txt

# --- 3. Node.js and the Cloudscape UI ---------------------------------------
node_ok() { command -v node >/dev/null && version_ge "$(node --version)" "$NODE_MIN"; }

# nvm is a shell function and is not safe under `set -eu`, so it runs in its
# own bash; this shell then puts the node that nvm chose first on PATH.
use_nvm_node() {
  local node_bin
  # `. nvm.sh` returns 3 when no node is installed yet, so no `&&` after it.
  run_in "$UI_DIR" bash -c '. "$NVM_DIR/nvm.sh"; nvm install'
  if [ "$DRY_RUN" -eq 1 ]; then return; fi
  node_bin="$(cd "$UI_DIR" && bash -c '. "$NVM_DIR/nvm.sh" >/dev/null; nvm which' | tail -n 1)"
  PATH="$(dirname "$node_bin"):$PATH"
}

if [ "$BUILD_UI" -eq 1 ]; then
  say "Node.js $NODE_MIN+ and the Cloudscape UI"
  export NVM_DIR
  if node_ok; then
    echo "Using node $(node --version)"
  else
    echo "Node.js is missing or older than $NODE_MIN; using nvm $NVM_VERSION (installs into $NVM_DIR)."
    if [ ! -s "$NVM_DIR/nvm.sh" ]; then
      echo "Installing nvm $NVM_VERSION from its pinned GitHub tag. It adds nvm lines to ~/.bashrc."
      nvm_installer="$(mktemp)"
      run curl -fsSL -o "$nvm_installer" "https://raw.githubusercontent.com/nvm-sh/nvm/$NVM_VERSION/install.sh"
      run bash "$nvm_installer"
      rm -f "$nvm_installer"
    fi
    use_nvm_node
    if [ "$DRY_RUN" -eq 0 ]; then
      node_ok || die "node is still older than $NODE_MIN after nvm install"
      echo "Using node $(node --version)"
    fi
  fi
  if [ -f "$UI_DIR/package-lock.json" ]; then
    run_in "$UI_DIR" npm ci
  else
    run_in "$UI_DIR" npm install
  fi
  run_in "$UI_DIR" npm run build
else
  say "Skipping the Cloudscape UI (--no-ui). The scan writes the AdminLTE report."
fi

# --- 4. screener command ----------------------------------------------------
say "screener command"
echo "Writing $WRAPPER"
if [ "$DRY_RUN" -eq 0 ]; then
  mkdir -p "$BIN_DIR"
  {
    echo '#!/usr/bin/env bash'
    echo '# Written by service-screener-v2 scripts/install.sh. Run it again to update.'
    printf 'venv_python=%q\n' "$VENV/bin/python"
    printf 'main=%q\n' "$REPO/main.py"
    echo 'if [ ! -x "$venv_python" ] || [ ! -f "$main" ]; then'
    echo '  echo "screener: $main or its venv is gone (CloudShell clears /tmp between sessions)." >&2'
    echo '  echo "Clone the repo and run scripts/install.sh again." >&2'
    echo '  exit 1'
    echo 'fi'
    echo '# main.py reads services/ and writes output.zip relative to the current folder.'
    echo 'cd "${main%/*}" || exit 1'
    echo 'exec "$venv_python" "$main" "$@"'
  } > "$WRAPPER"
  chmod +x "$WRAPPER"
fi

need_source=0
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    need_source=1
    if grep -qsF "$PATH_MARKER" "$HOME/.bashrc"; then
      echo "$HOME/.bashrc already adds $BIN_DIR to PATH"
    else
      echo "Adding $BIN_DIR to PATH in ~/.bashrc"
      if [ "$DRY_RUN" -eq 0 ]; then
        printf '\n%s\nexport PATH="$HOME/.local/bin:$PATH"\n' "$PATH_MARKER" >> "$HOME/.bashrc"
      fi
    fi
    ;;
esac

# --- Done -------------------------------------------------------------------
say "Done"
if [ "$need_source" -eq 1 ]; then
  echo "Next, in this shell:"
  echo "  source ~/.bashrc && screener --regions ap-southeast-1"
else
  echo "Next:"
  echo "  screener --regions ap-southeast-1"
fi
echo
echo "Long scan or large account in CloudShell? If it fails with CredentialRetrievalError,"
echo "export the session credentials first (they expire with the session, 1-3 hours):"
echo '  eval "$(aws configure export-credentials --format env)"'
