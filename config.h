#pragma once
#include <Arduino.h>

// ============================================================
//  EspChat - Hardware Pin Configuration Only
//  All credentials (WiFi, DuckDNS, SuperDMZ) are configured
//  via serial wizard at first boot and stored in LittleFS.
// ============================================================

// ESP32 WROOM-32 only supports 2.4 GHz WiFi (no 5 GHz).
// Max WiFi connection timeout at startup.
static constexpr uint32_t WIFI_TIMEOUT_MS = 12000;

// DDNS refresh interval (30 min) and retry delay (1 min)
static constexpr uint32_t DDNS_INTERVAL_MS = 30UL * 60UL * 1000UL;
static constexpr uint32_t DDNS_RETRY_MS    = 60UL * 1000UL;

// Port HTTP. 80 if your ISP allows it, else 8080.
static constexpr uint16_t HTTP_PORT = 80;

// ============================================================
//  OLED SSD1306 128x64 (I2C) + 4x4 Keypad
// ============================================================
// Wiring:
//   OLED : GND -> GND, VDD -> 3V3, SCK -> GPIO22, SDA -> GPIO21
static constexpr uint8_t OLED_SDA_PIN   = 21;
static constexpr uint8_t OLED_SCL_PIN   = 22;
static constexpr uint8_t OLED_I2C_ADDR  = 0x3C;
static constexpr uint16_t OLED_WIDTH    = 128;
static constexpr uint16_t OLED_HEIGHT   = 64;

// 4x4 Matrix Keypad: pins 1-4 = rows, 5-8 = columns.
// NOTE: GPIO34 and GPIO35 are "input only" with NO internal pull-up.
// If using columns on GPIO34/35 -> solder 2x 10kΩ to 3V3 or move wires.
static constexpr uint8_t KEYPAD_ROW_PINS[4] = {14, 27, 26, 25};
static constexpr uint8_t KEYPAD_COL_PINS[4] = {33, 32, 35, 34};

// GPIO34/35 have NO internal pull-up: set true ONLY if 10kΩ resistors soldered.
static constexpr bool KEYPAD_USE_COL34 = false;

// LittleFS config file paths
static const char CONFIG_FILE[]   = "/config.json";
static const char CONFIG_TMP[]    = "/config.tmp";

// Screen sleep behavior:
//   - day (07:00-20:00) : always on
//   - night (20:00-07:00) : off, any key wakes, 15s inactivity -> off
static constexpr uint8_t  SCREEN_NIGHT_START_H = 20;
static constexpr uint8_t  SCREEN_NIGHT_END_H   = 7;
static constexpr uint32_t SCREEN_TIMEOUT_MS    = 15000UL;
static constexpr uint32_t SCREEN_DIM_AFTER_MS  = 0UL;   // 0 = no dimming

// Fallback defaults (used only when no LittleFS config exists yet).
// Leave empty: the first-boot wizard asks for WiFi and access mode.
// These values are NEVER saved in the source code.
static const char DEFAULT_WIFI_SSID[]     = "";
static const char DEFAULT_WIFI_PASSWORD[] = "";
static const char DEFAULT_DUCKDNS_DOMAIN[] = "";
static const char DEFAULT_DUCKDNS_TOKEN[]  = "";
static const char DEFAULT_SUPERDMZ_TOKEN[] = "";
static const char DEFAULT_HOSTNAME[]       = "espchat";

// Access modes
static constexpr uint8_t ACCESS_MODE_LOCAL    = 1;  // LAN only (no tunnel)
static constexpr uint8_t ACCESS_MODE_INTERNET = 2;  // SuperDMZ + DuckDNS