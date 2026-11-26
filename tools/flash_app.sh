#!/usr/bin/env bash
# Update the application only (bootloader, partitions and WiFi config are kept).
# Usage: ./tools/flash_app.sh [PORT]
set -euo pipefail

PORT="${1:-/dev/ttyUSB0}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ESPTOOL="${ESPTOOL:-esptool.py}"

echo ">> Flashing application (0x10000)..."
"$ESPTOOL" --chip esp32 --port "$PORT" --baud 460800 \
  --before=default-reset --after=hard-reset write-flash \
  --flash-mode dio --flash-freq 80m --flash-size 4MB \
  0x10000 "$ROOT/firmware/EspChat.ino.bin"

echo "Done."
