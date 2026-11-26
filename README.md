# EspChat — Discord-like Chat Server on ESP32

A standalone Discord-like chat server running entirely on an **ESP32 WROOM-32** (4 MB flash, no PSRAM). Real-time messaging, file sharing, collaborative documents, games, and a local OLED + keypad interface.

**English UI · green theme (`#1a9e52`) · first-boot configuration wizard.**

## Use it as a base — make your own server

EspChat is **not a hosted service**: it is an open-source base you fork and make your own.

1. Click **“Use this template”** (or fork this repo) to get your own copy.
2. Set your hardware pins and timings in `config.h` (no credentials live there).
3. Flash it, then run the first-boot wizard over serial (or the `EspChat-Setup` access point) to enter **your** WiFi, mode and tokens.
4. Customize the UI, features and branding freely — the `data/` folder holds the web interface.

You are free to create, modify and redistribute your own server under the MIT license
(keep the attribution — see [Credits](#credits)). Contributions and forks are welcome;
see [CONTRIBUTING.md](CONTRIBUTING.md).

## Features

### Core chat
- **Real-time messaging** via WebSocket (LAN) or HTTP long-polling (public tunnel)
- **User accounts** with PBKDF2-SHA256 password hashing (20,000 iterations)
- **Admin roles** with user management
- **Sessions** via `sessionStorage` + `localStorage` (`espchat_*` keys)

### Communication
- **File sharing** (`.txt` uploads, 32 KB max)
- **Collaborative documents** (`/doc` overlay, real-time sync, 16 KB per document, 50 KB/account quota)
- **Reactions** (👍, ❤️, 😂), **reply/quote** system

### Games & fun
- **Tic-tac-toe** (`/morpion @user`)
- **Chess** (`/échec @user`)
- **Troll effects** (`/troll @user [flip|shake|fake_ban|rain]`)

### Network
- **Two access modes** chosen at first boot:
  - **1 = Local only** — LAN access, no tunnel, no DDNS (recommended)
  - **2 = Internet** — SuperDMZ tunnel + DuckDNS (both optional)
- **IPv6** support
- **HTTP long-polling** fallback for public access

### Local hardware interface
- **OLED SSD1306 128×64** (I²C)
- **4×4 matrix keypad** (8 functional keys: `*`, `0`, `1`, `2`, `4`, `5`, `7`, `8`) ( a bit buggy )
- **Menus**: Users, Server, System, Actions, Screen sleep
- **Night mode**: screen off 20:00–07:00, wake on key press, auto-off after 15 s

## Hardware

```
ESP32 WROOM-32 (4 MB flash, no PSRAM)
  OLED SSD1306 (I2C): SDA=GPIO21, SCL=GPIO22, VCC=3V3, GND=GND
  4x4 keypad: R1=GPIO14, R2=GPIO27, R3=GPIO26, R4=GPIO25
              C1=GPIO33, C2=GPIO32, C3=GPIO35, C4=GPIO34
  Note: GPIO35/34 are input-only; C3/C4 need 2x10k pull-ups to 3V3,
        otherwise leave KEYPAD_USE_COL34 = false (default).
```

## Configuration model

- `config.h` contains **hardware pins and timing only** (no credentials).
- WiFi credentials, access mode, DuckDNS and SuperDMZ tokens are stored in
  `/config.json` on LittleFS and are created by:
  - the **serial wizard** at first boot (115200 baud), or
  - the **`EspChat-Setup` WiFi access point** (password `espchat123`,
    open `http://192.168.4.1/`) if the wizard times out with no SSID.

Re-run the serial wizard at any time by typing `config` in the serial monitor.

## Build & flash

```bash
# Dependencies
arduino-cli core install esp32:esp32
arduino-cli lib install "Adafruit SSD1306" "Adafruit GFX Library" \
                        "ArduinoJson" "ESP Async WebServer" "Async TCP" "SuperDMZ"

# Compile (produces .bin, .bootloader.bin, .partitions.bin and .merged.bin)
arduino-cli compile --fqbn "esp32:esp32:esp32:PartitionScheme=no_ota" --build-path build .

# Copy the fresh binaries to firmware/ if you want to redistribute them
cp build/EspChat.ino.bin build/EspChat.ino.bootloader.bin \
   build/EspChat.ino.partitions.bin build/EspChat.ino.merged.bin firmware/
```

Pre-built binaries are already in `firmware/`, and helper scripts are in
`tools/` (`flash_full.sh`, `flash_app.sh`, `build_fs.sh`).

### Option A — single merged image (simplest, erases config)

```bash
esptool.py --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
  --before=default-reset --after=hard-reset write-flash \
  --flash-mode dio --flash-freq 80m --flash-size 4MB \
  0x0 firmware/EspChat.ino.merged.bin
```

`merged.bin` must be written at **0x0**: it contains the bootloader, the
partition table and the application. Flashing only the application
(`0x10000`) on a blank/erased chip leaves the chip unbootable
(`invalid header 0xffffffff`).

### Option B — update the application only (keeps WiFi config)

```bash
esptool.py --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
  --before=default-reset --after=hard-reset write-flash \
  --flash-mode dio --flash-freq 80m --flash-size 4MB \
  0x10000 firmware/EspChat.ino.bin
```

### Web UI (LittleFS) — required once

```bash
./tools/build_fs.sh     # rebuilds firmware/littlefs.bin from data/

esptool.py --chip esp32 --port /dev/ttyUSB0 --baud 460800 \
  --before=default-reset --after=hard-reset write-flash \
  --flash-mode dio --flash-freq 80m --flash-size 4MB \
  0x210000 firmware/littlefs.bin
```

Or do everything at once with:

```bash
./tools/flash_full.sh /dev/ttyUSB0
```

## First boot

1. Open the serial monitor at **115200 baud**.
2. Answer the wizard:
   - WiFi SSID (2.4 GHz only) and password
   - Access mode: `1` local only / `2` internet
   - If mode 2: DuckDNS subdomain + token, SuperDMZ token (all optional)
   - Hostname (default `espchat`)
3. The device saves `/config.json`, connects and starts the HTTP server.
4. Open `http://<ESP_IP>/` on the same network.

If nothing is entered, the device starts the `EspChat-Setup` access point
instead, with a configuration page at `http://192.168.4.1/`.

## Serial commands

| Command | Description |
|---------|-------------|
| `status` | Show network information |
| `config` | Re-run the configuration wizard |
| `/op "user"` | Promote to admin |
| `/unop "user"` | Demote admin |
| `/acclist` | List all accounts |
| `/del "user"` | Delete account |
| `/limitmsg "50-200"` | Set history limit |
| `/resetdb` | Wipe accounts & restart |
| `/formatfs` | Format LittleFS & restart |

## Web interface

- **Login/Register** (per-tab sessions)
- **Chat** with reactions, replies, file uploads
- **`/doc`** overlay for collaborative documents
- **Games**: `/morpion @user`, `/échec @user`, `/troll @user [effect]`
- **Admin panel**: user management, history limit, CPU frequency, reboot

## Project structure

```
EspChat/
├── EspChat.ino              # Firmware
├── config.h                 # Pins + timing (no credentials)
├── data/                    # Web UI (LittleFS source)
│   ├── index.html           # Login page
│   ├── chat.html            # Chat page
│   ├── doc.html             # Shared documents
│   ├── comptes/
│   │   └── users.json       # Empty accounts DB
│   └── data/
│       └── history.json     # Empty history
├── firmware/                # Ready-to-flash binaries
│   ├── EspChat.ino.bin
│   ├── EspChat.ino.bootloader.bin
│   ├── EspChat.ino.partitions.bin
│   ├── EspChat.ino.merged.bin   # built locally, not committed
│   └── littlefs.bin             # built locally, not committed
├── tools/
│   ├── flash_full.sh        # Full image + web UI
│   ├── flash_app.sh         # App only (keeps WiFi config)
│   └── build_fs.sh          # Rebuild LittleFS image
├── README.md
├── CONTRIBUTING.md
├── LICENSE
└── .gitignore
```

## Libraries

- `ESPAsyncWebServer` + `AsyncTCP` (ESP32Async forks)
- `ArduinoJson` (6.21+ or 7.x)
- `Adafruit GFX Library` + `Adafruit SSD1306`
- `SuperDMZ` (public tunnel, internet mode only)

## License

MIT License — free to use, modify and distribute.

## Credits

- Based on WhyNotChat (Discord clone on ESP32)
- EspChat: English UI, green theme, serial/AP configuration wizard, local/internet modes
- Libraries: ESPAsyncWebServer, ArduinoJson, Adafruit GFX/SSD1306, SuperDMZ
