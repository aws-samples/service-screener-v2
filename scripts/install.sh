#!/usr/bin/env bash
# Install Service Screener from this clone: a Python venv with the
# requirements, the Cloudscape report UI, and a `screener` command.
# The UI comes prebuilt from the GitHub release when one matches this clone's
# UI source; otherwise it is built here with Node.js. A scan never needs Node.
# Safe to run again: it updates the install in place.
# See docs/INSTALL.md for the same steps by hand.
# shellcheck disable=SC2016  # single-quoted lines are shell code written out to run later
set -euo pipefail
trap 'echo "ERROR: scripts/install.sh stopped at line $LINENO. Fix the error above and run it again." >&2' ERR

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UI_DIR="$REPO/cloudscape-ui"
VENV="$REPO/.venv"
PY=""
BUILD_UI=1
FORCE_BUILD=0
UI_RELEASE_URL=""
UI_ASSET=cloudscape-ui-dist.tar.gz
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
  3. The Cloudscape UI: the prebuilt $UI_ASSET from the latest GitHub
     release, checked by its sha256 and used only when it was built from the
     same UI source as this clone. Otherwise Node.js $NODE_MIN+ (nvm
     $NVM_VERSION into ~/.nvm if missing or older), npm ci and npm run build.
     Skipped when the UI is already built from this source.
  4. A 'screener' command at $WRAPPER

In AWS CloudShell, clone into your home folder (~/service-screener-v2):
CloudShell keeps it between sessions and clears /tmp.

Options:
  --no-ui         Skip the Cloudscape UI. The scan then writes the AdminLTE
                  report as index.html.
  --build-ui      Build the UI here with Node.js; do not download it.
  --ui-release-url URL
                  Where to get $UI_ASSET and its .sha256 (default: the
                  latest release of this clone's GitHub repo)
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
is_cloudshell() { [ "${AWS_EXECUTION_ENV:-}" = CloudShell ]; }

while [ $# -gt 0 ]; do
  case "$1" in
    --no-ui) BUILD_UI=0 ;;
    --build-ui) FORCE_BUILD=1 ;;
    --ui-release-url) [ $# -ge 2 ] || die "--ui-release-url needs a URL"; UI_RELEASE_URL="$2"; shift ;;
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

if is_cloudshell; then
  case "$REPO/" in
    "$HOME"/*) ;;
    *)
      echo "WARNING: this clone is in $REPO. CloudShell keeps only your home folder"
      echo "between sessions, so you would install again next time. Clone into ~ instead:"
      echo "  git clone https://github.com/aws-samples/service-screener-v2.git ~/service-screener-v2"
      echo "  bash ~/service-screener-v2/scripts/install.sh"
      ;;
  esac
  # The home folder is 1 GB: keep pip's and npm's download caches out of it.
  export PIP_NO_CACHE_DIR=1
fi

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

# The UI source hash the dist was built from; scripts/build-ui-asset.sh writes
# the same file into the release asset.
UI_STAMP="$UI_DIR/dist/UI_SOURCE_SHA256"
UI_TMP=""
trap 'if [ -n "$UI_TMP" ]; then rm -rf "$UI_TMP"; fi' EXIT

ui_hash() { "$VENV/bin/python" "$REPO/scripts/ui_source_hash.py" "$UI_DIR"; }
sha256_of() {
  "$VENV/bin/python" -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
}

# The latest release of the GitHub repo this clone came from. Prints nothing
# when origin is not on GitHub, so the UI is built here rather than taken from
# another repo. A copy with no git origin (a source zip) uses aws-samples.
default_release_url() {
  local url slug=aws-samples/service-screener-v2
  url="$(git -C "$REPO" remote get-url origin 2>/dev/null || true)"
  if [ -n "$url" ]; then
    url="${url%/}"
    url="${url%.git}"
    if [[ "$url" =~ ^(https://([^/@]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)$ ]]; then
      slug="${BASH_REMATCH[3]}"
    else
      return 0
    fi
  fi
  echo "https://github.com/$slug/releases/latest/download"
}

# Download the prebuilt UI into $UI_DIR/dist. Returns 1, with the reason, when
# there is none, its sha256 is wrong, or it was built from other UI source.
try_prebuilt_ui() {
  local base want got built local_hash="$1"
  base="${UI_RELEASE_URL:-$(default_release_url)}"
  base="${base%/}"
  if [ -z "$base" ]; then
    echo "This clone's origin is not on GitHub, so there is no release UI to use."
    return 1
  fi
  # The default URL is HTTPS; keep it so through GitHub's redirect to its asset host.
  local -a proto=()
  if [[ "$base" == https://* ]]; then proto=(--proto "=https" --proto-redir "=https"); fi
  echo "Looking for a prebuilt UI at $base/$UI_ASSET"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "+ curl -fsSL -o <temp>/$UI_ASSET $base/$UI_ASSET"
    echo "+ curl -fsSL -o <temp>/$UI_ASSET.sha256 $base/$UI_ASSET.sha256"
    echo "Uses it when its sha256 and UI source hash match; otherwise builds the UI:"
    return 1
  fi
  command -v curl >/dev/null || { echo "curl not found."; return 1; }
  UI_TMP="$(mktemp -d)"
  if ! curl -fsSL "${proto[@]}" --retry 2 --connect-timeout 15 --max-time 300 -o "$UI_TMP/$UI_ASSET" "$base/$UI_ASSET" \
     || ! curl -fsSL "${proto[@]}" --retry 2 --connect-timeout 15 --max-time 300 -o "$UI_TMP/$UI_ASSET.sha256" "$base/$UI_ASSET.sha256"; then
    echo "No prebuilt UI there (no release asset, or GitHub is unreachable)."
    return 1
  fi
  read -r want _ < "$UI_TMP/$UI_ASSET.sha256" || true
  got="$(sha256_of "$UI_TMP/$UI_ASSET")"
  if ! [[ "$want" =~ ^[0-9a-f]{64}$ ]] || [ "$got" != "$want" ]; then
    echo "WARNING: $UI_ASSET does not match its sha256 (got $got). Not using it."
    return 1
  fi
  # Only plain files and folders under dist/: no absolute paths, '..', links,
  # devices or pipes.
  local names long
  names="$(tar -tzf "$UI_TMP/$UI_ASSET")" && long="$(tar -tvzf "$UI_TMP/$UI_ASSET")" \
    || { echo "WARNING: could not read $UI_ASSET."; return 1; }
  if grep -qvE '^dist(/[A-Za-z0-9._-]+)*/?$' <<<"$names" \
     || grep -qE '(^|/)\.\.(/|$)' <<<"$names" \
     || grep -qvE '^[-d]' <<<"$long"; then
    echo "WARNING: $UI_ASSET has files outside dist/ or links. Not using it."
    return 1
  fi
  mkdir "$UI_TMP/x"
  # -m: the files get the time of unpacking, so the scan's stale-build check
  # compares the UI source with this install, not with the release build.
  tar -xzmf "$UI_TMP/$UI_ASSET" --no-same-owner -C "$UI_TMP/x" \
    || { echo "WARNING: could not unpack $UI_ASSET."; return 1; }
  [ -f "$UI_TMP/x/dist/index.html" ] && [ -f "$UI_TMP/x/dist/UI_SOURCE_SHA256" ] \
    || { echo "WARNING: $UI_ASSET has no dist/index.html or dist/UI_SOURCE_SHA256."; return 1; }
  read -r built _ < "$UI_TMP/x/dist/UI_SOURCE_SHA256" || true
  if [ "$built" != "$local_hash" ]; then
    echo "The release UI was built from other UI source than this clone (a newer or older commit)."
    return 1
  fi
  rm -rf "$UI_DIR/dist"
  mv "$UI_TMP/x/dist" "$UI_DIR/dist" || { echo "WARNING: could not move the prebuilt UI into $UI_DIR."; return 1; }
  echo "Using the prebuilt UI (sha256 $got). Node.js is not needed."
}

build_ui_here() {
  say "Node.js $NODE_MIN+ and the Cloudscape UI build"
  export NVM_DIR
  if is_cloudshell; then
    # npm's cache would take a few hundred MB of the 1 GB home folder.
    if [ -z "$UI_TMP" ]; then UI_TMP="$(mktemp -d)"; fi
    export npm_config_cache="$UI_TMP/npm-cache"
  fi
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
  if [ "$DRY_RUN" -eq 0 ]; then printf '%s\n' "$1" > "$UI_STAMP"; fi
  if is_cloudshell; then
    echo "Removing node_modules (~320 MB): a scan does not need it."
    run rm -rf "$UI_DIR/node_modules"
  fi
}

if [ "$BUILD_UI" -eq 1 ]; then
  say "Cloudscape UI"
  local_hash=""
  if [ "$DRY_RUN" -eq 0 ]; then local_hash="$(ui_hash)"; fi
  stamp=""
  if [ -f "$UI_STAMP" ]; then read -r stamp _ < "$UI_STAMP" || true; fi
  if [ "$FORCE_BUILD" -eq 0 ] && [ -n "$local_hash" ] && [ -f "$UI_DIR/dist/index.html" ] \
     && [ "$stamp" = "$local_hash" ]; then
    echo "The UI in $UI_DIR/dist is already built from this source."
  elif [ "$FORCE_BUILD" -eq 1 ] || ! try_prebuilt_ui "$local_hash"; then
    build_ui_here "$local_hash"
  fi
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
    echo '  echo "Clone the repo into ~/service-screener-v2 and run scripts/install.sh again." >&2'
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
if [ "$DRY_RUN" -eq 0 ]; then
  echo "Install size: $(du -sh "$REPO" 2>/dev/null | cut -f1) in $REPO"
fi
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
