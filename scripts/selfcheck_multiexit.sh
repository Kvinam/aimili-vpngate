#!/usr/bin/env bash
set -euo pipefail
BIN="/usr/local/bin/aimili"
[[ -x "$BIN" ]] || BIN="$(command -v aimili || true)"
if [[ -z "$BIN" ]]; then
  echo "未找到 aimili 二进制（请先运行 install.sh）" >&2
  exit 2
fi
exec "$BIN" "$@" selfcheck
