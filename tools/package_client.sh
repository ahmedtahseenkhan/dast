#!/usr/bin/env bash
#
# Build a client-ready bundle of NovaScan: source needed to run, a client
# quickstart, a simplified docker-compose, and a signed evaluation licence that
# expires on a date you choose. Produces a directory and a .zip you can send.
#
#   tools/package_client.sh --client "Acme Corp" --days 14
#
# What is deliberately LEFT OUT of the bundle: the vendor signing key, the licence
# issuer (so the client cannot mint their own licences), internal planning docs,
# the test suite, sample reports, and your local .env / secrets.
#
# Re-running for the same client reuses the same signing key, so an already
# installed bundle keeps working with a renewed licence file.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CLIENT=""
DAYS=14
OUT="$ROOT/dist"
KEY="$ROOT/vendor-license-key.pem"
NOTE=""

usage() {
  cat <<'EOF'
Usage: tools/package_client.sh --client "Client Name" [options]

  --client NAME    Client name recorded in the licence (required)
  --days N         Evaluation length in days (default: 14)
  --out DIR        Where to write the bundle (default: ./dist)
  --key PATH       Vendor signing key (default: ./vendor-license-key.pem,
                   generated on first use)
  --note TEXT      Free-text note embedded in the licence
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --client) CLIENT="${2:?}"; shift 2 ;;
    --days)   DAYS="${2:?}";   shift 2 ;;
    --out)    OUT="${2:?}";    shift 2 ;;
    --key)    KEY="${2:?}";    shift 2 ;;
    --note)   NOTE="${2:?}";   shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

[ -n "$CLIENT" ] || { echo "error: --client is required" >&2; usage; exit 2; }

PY="$ROOT/.venv/bin/python"
[ -x "$PY" ] || PY="$(command -v python3)"
"$PY" -c "import cryptography" 2>/dev/null || {
  echo "error: the 'cryptography' package is required to sign licences." >&2
  echo "       pip install cryptography  (or run from the project's .venv)" >&2
  exit 1
}

# --- 1. Signing key -------------------------------------------------------
# The private key stays here, outside the bundle. If it leaks, anyone can mint
# licences; if it is lost, previously shipped bundles can never be renewed.
if [ ! -f "$KEY" ]; then
  echo "No signing key at $KEY — generating one (keep it safe and backed up)."
  "$PY" -m licensing.issuer keygen --out "$KEY" >/dev/null
fi
PUBKEY="$("$PY" -m licensing.issuer pubkey --key "$KEY")"

SLUG="$(printf '%s' "$CLIENT" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-' | sed 's/^-//; s/-$//')"
VERSION="$("$PY" - <<'EOF'
import re, pathlib
print(re.search(r'^version = "([^"]+)"', pathlib.Path("pyproject.toml").read_text(), re.M).group(1))
EOF
)"
STAMP="$(date +%Y%m%d)"
NAME="novascan-${SLUG}-${STAMP}"
DEST="$OUT/$NAME"

rm -rf "$DEST"
mkdir -p "$DEST"

# --- 2. Copy the runnable source -----------------------------------------
# ALLOWLIST, deliberately. This used to be an rsync denylist, and it leaked twice:
# CHECKLIST_*/DEPTH_ROADMAP into the OneTech bundle (2026-08-28), then
# API_SCAN_PLAN.md, which names what the scanner cannot yet prove. A denylist fails
# toward disclosure — every new top-level doc ships until someone remembers to add an
# --exclude. An allowlist fails toward a broken build instead: forget to add a new
# runtime package here and the bundle raises ImportError on first start, which is
# loud, local and cheap. That is the right direction to fail in.
#
# Adding a new top-level runtime package? Add it here.
RUNTIME_PATHS=(
  Dockerfile alembic.ini pyproject.toml
  api benchmark ci cli detection docs integrations licensing migrations
  mobile oast recon reports scanner scheduling storage ui worker
)

missing=()
for path in "${RUNTIME_PATHS[@]}"; do
  [ -e "$path" ] || missing+=("$path")
done
if [ ${#missing[@]} -gt 0 ]; then
  echo "error: allowlisted paths are missing from the repo: ${missing[*]}" >&2
  echo "       packaging aborted rather than shipping an incomplete bundle." >&2
  exit 1
fi

# Hygiene within the allowlisted trees: caches, local secrets and build output.
rsync -a \
  --exclude '__pycache__' --exclude '*.py[cod]' \
  --exclude '.pytest_cache' --exclude '.ruff_cache' --exclude '.mypy_cache' \
  --exclude '*.egg-info' \
  --exclude 'node_modules' --exclude 'ui/dist' \
  --exclude '*.jsonl' \
  --exclude '.DS_Store' \
  --exclude '.env' --exclude '.env.example' --exclude '.secret_key' \
  --exclude '*.license-key.pem' --exclude 'license.key' \
  "${RUNTIME_PATHS[@]}" "$DEST/"

# Vendor-only tooling: without the issuer the client cannot mint a licence even
# with the source in hand.
rm -f "$DEST/licensing/issuer.py"

# --- 3. Lock the build to our signing key --------------------------------
# With a key embedded the gate "fails closed": a missing, forged or expired
# licence blocks the API. Without one, any checkout would run unlocked.
"$PY" - "$DEST/licensing/gate.py" "$PUBKEY" <<'EOF'
import pathlib, sys
p, pub = pathlib.Path(sys.argv[1]), sys.argv[2]
src = p.read_text()
needle = 'EMBEDDED_PUBKEY_HEX = ""'
if needle not in src:
    sys.exit(f"could not find {needle} in {p} — packaging aborted")
p.write_text(src.replace(needle, f'EMBEDDED_PUBKEY_HEX = "{pub}"'))
EOF

# --- 4. Issue the licence ------------------------------------------------
"$PY" -m licensing.issuer issue \
  --key "$KEY" --client "$CLIENT" --days "$DAYS" \
  ${NOTE:+--note "$NOTE"} \
  --out "$DEST/license.key"

EXPIRES_HUMAN="$("$PY" - "$DAYS" <<'EOF'
import sys
from datetime import UTC, datetime, timedelta
print((datetime.now(UTC) + timedelta(days=float(sys.argv[1]))).strftime("%d %B %Y"))
EOF
)"

# --- 5. Client-facing files ----------------------------------------------
TPL="$ROOT/tools/client_templates"
sed -e "s|__VERSION__|$VERSION|g" "$TPL/docker-compose.yml" > "$DEST/docker-compose.yml"
sed -e "s|__CLIENT__|$CLIENT|g" \
    -e "s|__EXPIRES_HUMAN__|$EXPIRES_HUMAN|g" \
    -e "s|__DAYS__|$DAYS|g" \
    -e "s|__ZIPNAME__|$NAME.zip|g" \
    -e "s|__DIRNAME__|$NAME|g" \
    "$TPL/START_HERE.md" > "$DEST/START_HERE.md"
cp "$TPL/start.sh" "$TPL/stop.sh" "$TPL/start.ps1" "$TPL/stop.ps1" "$DEST/"
chmod +x "$DEST/start.sh" "$DEST/stop.sh"

# --- 6. Zip it -----------------------------------------------------------
( cd "$OUT" && rm -f "$NAME.zip" && zip -qr "$NAME.zip" "$NAME" )

echo
echo "Bundle:  $DEST"
echo "Zip:     $OUT/$NAME.zip  ($(du -h "$OUT/$NAME.zip" | cut -f1))"
echo "Licence: $CLIENT — expires $EXPIRES_HUMAN ($DAYS days)"
echo "Key:     $KEY  (keep secret; needed to renew this client's licence)"
