#!/usr/bin/env bash
# Rebuild the LittleFS image from data/ (web UI + empty databases).
# Usage: ./tools/build_fs.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MKLITTLEFS="${MKLITTLEFS:-$(ls -d "$HOME"/.arduino15/packages/esp32/tools/mklittlefs/*/mklittlefs 2>/dev/null | tail -1)}"

if [[ -z "${MKLITTLEFS:-}" || ! -x "$MKLITTLEFS" ]]; then
  echo "mklittlefs not found. Install the ESP32 core or set MKLITTLEFS=/path/to/mklittlefs" >&2
  exit 1
fi

echo ">> Building $ROOT/firmware/littlefs.bin"
"$MKLITTLEFS" -c "$ROOT/data" -b 4096 -p 256 -s 1966080 "$ROOT/firmware/littlefs.bin"
echo "Done. Flash it at 0x210000."
