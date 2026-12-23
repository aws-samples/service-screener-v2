#!/usr/bin/env bash
# Build the Cloudscape UI and pack it as the release asset that
# scripts/install.sh downloads, so users need no Node.js. The maintainer runs
# this at release time and attaches both files with `gh release upload`
# (docs/RELEASING.md). It never creates or changes a release itself.
#
#   bash scripts/build-ui-asset.sh [--out DIR] [--no-build]
#
#   --out DIR    where to write the asset (default: <repo>/release-assets)
#   --no-build   pack the existing cloudscape-ui/dist instead of building
#
# Writes DIR/cloudscape-ui-dist.tar.gz (dist/index.html and
# dist/UI_SOURCE_SHA256) and DIR/cloudscape-ui-dist.tar.gz.sha256.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UI_DIR="$REPO/cloudscape-ui"
OUT="$REPO/release-assets"
ASSET=cloudscape-ui-dist.tar.gz
BUILD=1

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --out) [ $# -ge 2 ] || die "--out needs a directory"; OUT="$2"; shift ;;
    --no-build) BUILD=0 ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
  shift
done

PY="$(command -v python3.13 || command -v python3)" || die "python3 not found"

# The asset must match the committed UI source, or install.sh would pair it
# with code it was not built from.
if git -C "$REPO" rev-parse --git-dir >/dev/null 2>&1 \
   && [ -n "$(git -C "$REPO" status --porcelain -- cloudscape-ui)" ]; then
  die "cloudscape-ui has uncommitted changes. Commit or stash them first."
fi

if [ "$BUILD" -eq 1 ]; then
  (cd "$UI_DIR" && npm ci && npm run build)
fi
[ -f "$UI_DIR/dist/index.html" ] || die "$UI_DIR/dist/index.html not found. Build the UI first."

"$PY" "$REPO/scripts/ui_source_hash.py" "$UI_DIR" > "$UI_DIR/dist/UI_SOURCE_SHA256"

mkdir -p "$OUT"
# COPYFILE_DISABLE: no macOS ._ files in the tarball.
COPYFILE_DISABLE=1 tar -C "$UI_DIR" -czf "$OUT/$ASSET" dist
sum="$("$PY" -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$OUT/$ASSET")"
printf '%s  %s\n' "$sum" "$ASSET" > "$OUT/$ASSET.sha256"

echo "Wrote $OUT/$ASSET ($(du -h "$OUT/$ASSET" | cut -f1))"
echo "  UI source sha256: $(cat "$UI_DIR/dist/UI_SOURCE_SHA256")"
echo "  asset sha256:     $sum"
echo "Attach both to the release (replace vX.Y.Z):"
echo "  gh release upload vX.Y.Z $OUT/$ASSET $OUT/$ASSET.sha256"
