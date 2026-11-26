#!/usr/bin/env bash
# Flash the complete EspChat image (bootloader + partitions + app) and the web UI.
# Usage: ./tools/flash_full.sh [PORT]
# WARNING: this erases the saved WiFi configuration (wizard runs again).
set -euo pipefail

PORT="${1:-/dev/ttyUSB0}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ESPTOOL="${ESPTOOL:-esptool.py}"
FLASH_ARGS=(--chip esp32 --port "$PORT" --baud 460800
            --before=default-reset --after=hard-reset write-flash
            --flash-mode dio --flash-freq 80m --flash-size 4MB)

echo ">> Flashing full firmware image (merged, 0x0)..."
"$ESPTOOL" "${FLASH_ARGS[@]}" 0x0 "$ROOT/firmware/EspChat.ino.merged.bin"

echo ">> Flashing web UI (LittleFS, 0x210000)..."
"$ESPTOOL" "${FLASH_ARGS[@]}" 0x210000 "$ROOT/firmware/littlefs.bin"

echo
echo "Done. Open the serial monitor at 115200 baud to run the setup wizard."
