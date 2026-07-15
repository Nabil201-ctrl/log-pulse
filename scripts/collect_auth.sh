#!/usr/bin/env bash
# Pull auth-ish lines into one place. Works offline with sample logs too.
set -euo pipefail

OUT_DIR="${1:-./sample_data}"
OUT_FILE="$OUT_DIR/auth_events.log"
mkdir -p "$OUT_DIR"

# Prefer real system logs if we can read them; otherwise leave sample alone
if [[ -r /var/log/auth.log ]]; then
  echo "[collect] reading /var/log/auth.log"
  grep -E "Failed password|Invalid user|Accepted password|session opened" /var/log/auth.log \
    | tail -n 500 > "$OUT_FILE"
elif [[ -r /var/log/secure ]]; then
  echo "[collect] reading /var/log/secure"
  grep -E "Failed password|Invalid user|Accepted password|session opened" /var/log/secure \
    | tail -n 500 > "$OUT_FILE"
else
  echo "[collect] no system auth log readable — keeping sample at $OUT_FILE"
  if [[ ! -f "$OUT_FILE" ]]; then
    echo "[collect] missing sample. run from repo root after clone."
    exit 1
  fi
fi

echo "[collect] wrote $(wc -l < "$OUT_FILE") lines -> $OUT_FILE"
