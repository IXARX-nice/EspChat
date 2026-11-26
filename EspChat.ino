/*
 * ============================================================
 *  EspChat — a Discord-like chat server running on an ESP32 WROOM-32
 *  Accounts (PBKDF2), sessions, WebSocket chat, /chat page
 *  English UI, green theme, first-boot serial configuration wizard
 * ============================================================
 *
 *  Target board: ESP32 Dev Module (WROOM-32, 4 MB flash, no PSRAM)
 *  Framework    : Arduino-ESP32 (core 3.x)
 *  Libraries    : ESPAsyncWebServer + AsyncTCP (ESP32Async forks)
 *                 ArduinoJson (6.21+ or 7.x)
 *
 *  LittleFS layout:
 *    /comptes/users.json   accounts + servers
 *    /data/history.json    message history
 *    /data/settings.json   persistent settings
 *    /index.html           login page
 *    /chat.html            chat page
 *    /doc.html             shared documents page
 *    /config.json          WiFi + access mode (written by the wizard)
 *
 *  See README.md for compilation and LittleFS upload instructions.
 */

#include <Arduino.h>
#include <WiFi.h>
#include <LittleFS.h>
#include <ESPAsyncWebServer.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <ArduinoJson.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <esp_system.h>
#include <strings.h>
#include <ctype.h>
#include <SuperDMZ.h>
#include <stdarg.h>
#include <time.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/idf_additions.h>
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>

#include "config.h"

// ------------------------------------------------------------
//  Constantes
// ------------------------------------------------------------
static const char FW_VERSION[]  = "1.0.0";
// Arborescence LittleFS :
//   /comptes/users.json    comptes + serveurs
//   /data/history.json     historique des messages
//   /data/settings.json    reglages persistants
//   /fichiers/             fichiers .txt partages
static const char COMPTES_DIR[]  = "/comptes";
static const char USERS_FILE[]  = "/comptes/users.json";
static const char USERS_TMP[]   = "/comptes/users.tmp";
static const char USERS_BAK[]   = "/comptes/users.bak";
static const char HIST_DIR[]    = "/data";
static const char HISTORY_FILE[] = "/data/history.json";
static const char HISTORY_TMP[]  = "/data/history.tmp";
static const char FILES_DIR[]   = "/fichiers";
static const char FILES_TMP[]   = "/fichiers/upload.tmp";
// Documents collaboratifs (/doc) : un dossier par compte, quota 50 Ko/compte.
static const char DOCS_DIR[]    = "/docs";
static constexpr size_t MAX_DOC_BYTES    = 16 * 1024;  // 16 Ko par document
static constexpr size_t DOC_QUOTA_BYTES  = 50 * 1024;  // 50 Ko par compte
static constexpr size_t MAX_DOCS_PER_USER = 32;
static constexpr size_t MAX_LIVE_DOCS    = 2;          // RAM limitee
static constexpr size_t MAX_FS_EDIT_BYTES = 32 * 1024; // editeur de fichiers admin

// Types definis plus bas (documents collaboratifs) : declarations anticipees
// pour les prototypes automatiques d'Arduino.
struct DocInfo;
struct LiveDoc;
// Anciens emplacements (migration automatique au premier demarrage).
static const char LEGACY_USERS_FILE[]   = "/users.json";
static const char LEGACY_USERS_TMP[]    = "/users.tmp";
static const char LEGACY_USERS_BAK[]    = "/users.bak";
static const char LEGACY_HISTORY_FILE[] = "/history.json";
static const char LEGACY_HISTORY_TMP[]  = "/history.tmp";
// Reglages persistants (limite de messages, etc.) : survives aux redemarrages.
static const char SETTINGS_DIR[]  = "/data";
static const char SETTINGS_FILE[] = "/data/settings.json";
static const char SETTINGS_TMP[]  = "/data/settings.tmp";

static const char USERS_SEED[] PROGMEM =
    R"JSON({"version":1,"nextUserId":1,"nextServerId":1,"users":[],"servers":[]})JSON";

static constexpr size_t   DB_JSON_CAPACITY   = 24576;  // ArduinoJson 6 uniquement
static constexpr size_t   SMALL_JSON_CAPACITY = 6144;
static constexpr size_t   MAX_BODY_BYTES     = 1024;  // anti-DoS : corps JSON max
static constexpr size_t   MAX_USERS          = 32;
static constexpr size_t   MAX_SERVERS        = 16;
static constexpr size_t   MAX_MEMBERS        = 32;
static constexpr size_t   MAX_HISTORY        = 200;   // capacite maximale
static constexpr size_t   HISTORY_TEXT_MAX   = 512;
static constexpr uint32_t HISTORY_SAVE_INTERVAL_MS = 30000UL;
static constexpr size_t   MAX_SESSIONS       = 8;
static constexpr size_t   MAX_WS_USERS       = 8;      // DEFAULT_MAX_WS_CLIENTS
static constexpr size_t   MAX_MSG_BYTES      = 150;
static constexpr size_t   MAX_BIO_CHARS      = 100;    // bio : 100 caracteres max
static constexpr size_t   MAX_BIO_BYTES      = 300;    // marge UTF-8
static constexpr uint32_t SESSION_TTL_MS     = 24UL * 60UL * 60UL * 1000UL;
static constexpr uint32_t PBKDF2_ITERATIONS  = 20000;
static constexpr size_t   SALT_LEN           = 16;
static constexpr size_t   HASH_LEN           = 32;

// Rate limit des connexions : 5 echecs -> IP bloquee 5 minutes.
static constexpr size_t   MAX_LOGIN_ATTEMPTS = 8;
static constexpr uint8_t  LOGIN_MAX_FAILS    = 5;
static constexpr uint32_t LOGIN_BLOCK_MS     = 5UL * 60UL * 1000UL;

// Limite courante de l'historique (50 a 200), ajustable par /limitmsg.
static size_t historyLimit = 100;

// Reactions supportees (barre sous les messages).
static constexpr uint16_t REACTION_MAX_COUNT = 999;

// ------------------------------------------------------------
//  ArduinoJson 6 / 7
// ------------------------------------------------------------
#if ARDUINOJSON_VERSION_MAJOR >= 7
using JsonDoc      = JsonDocument;
using SmallJsonDoc = JsonDocument;
using HistoryJsonDoc = JsonDocument;
#else
class JsonDoc : public DynamicJsonDocument {
 public:
  JsonDoc() : DynamicJsonDocument(DB_JSON_CAPACITY) {}
};
class SmallJsonDoc : public DynamicJsonDocument {
 public:
  SmallJsonDoc() : DynamicJsonDocument(SMALL_JSON_CAPACITY) {}
};
class HistoryJsonDoc : public DynamicJsonDocument {
 public:
  HistoryJsonDoc() : DynamicJsonDocument(32768) {}
};
#endif

// ------------------------------------------------------------
//  Objets globaux
// ------------------------------------------------------------
AsyncWebServer server(HTTP_PORT);
AsyncWebSocket ws("/ws");
SuperDMZ tunnel;

// ------------------------------------------------------------
//  Runtime configuration (LittleFS /config.json)
//  Values come from the serial wizard / setup portal at first
//  boot. Nothing sensitive is compiled into the firmware.
// ------------------------------------------------------------
struct RuntimeConfig {
  char     ssid[33];
  char     pass[65];
  char     ddnsDomain[64];
  char     ddnsToken[40];
  char     dmzToken[48];
  char     hostname[32];
  uint8_t  mode;        // ACCESS_MODE_LOCAL / ACCESS_MODE_INTERNET
};

static RuntimeConfig cfg;
static bool tunnelStarted = false;
static bool portalMode    = false;
static uint32_t portalRestartAt = 0;

static uint32_t nextDdnsAttempt = 0;
static uint32_t lastWifiRetry   = 0;
static bool     wasConnected    = false;
static uint32_t lastWsActivity  = 0;

struct Session {
  bool     used;
  char     token[33];
  char     pseudo[21];
  bool     isAdmin;
  uint32_t expiresAt;
};
static Session sessions[MAX_SESSIONS];

struct WsUser {
  bool     active;
  bool     isAdmin;
  uint32_t clientId;
  char     pseudo[21];
};
static WsUser wsUsers[MAX_WS_USERS];

// Presence des clients qui utilisent le polling HTTP (tunnel public).
struct PollUser {
  bool     active;
  char     pseudo[21];
  uint32_t lastSeen;
};
static PollUser pollUsers[MAX_WS_USERS];

// Trolls en attente d'un client qui utilise le polling HTTP (le tunnel ne
// relaie pas les WebSockets). Consommes au prochain /api/chat/poll de la cible.
struct TrollEvent {
  bool active;
  char target[21];
  char effect[16];
};
static TrollEvent trollQueue[8];

// Cooldown global des trolls : 10 secondes par utilisateur emetteur.
struct TrollCooldown {
  bool     used;
  char     pseudo[21];
  uint32_t lastAt;
};
static TrollCooldown trollCooldowns[MAX_WS_USERS];
static constexpr uint32_t TROLL_COOLDOWN_MS = 10000UL;

// Invitations et coups : simples relais cibles, sans calcul.
// Le champ game distingue le Morpion ("morpion") des echecs ("echecs").
struct GameEvent {
  bool     active;
  char     type[12];    // game_invite / game_move / game_end
  char     game[10];    // morpion / echecs
  char     target[21];
  char     from[21];
  char     gameId[25];
  int8_t   index;       // -1 acceptation / -2 refus / 0..8 case
  char     mark[2];     // X ou O (vide pour les controles)
  char     move[8];     // coup d'echecs (ex: e2e4)
  char     state[100];  // etat du plateau (FEN echecs ou 9 cases morpion)
  char     winner[21];  // game_end : gagnant ou "draw"
  char     loser[21];   // game_end : perdant ou "draw"
  char     reason[12];  // game_end : victory / draw / abandon
  uint32_t queuedAt;
};
static GameEvent gameQueue[12];

// Parties en cours, diffusees aux spectateurs (lecture seule).
struct ActiveGame {
  bool     active;
  char     id[25];
  char     game[10];      // morpion / echecs (protocole)
  char     game_type[10]; // morpion / echec (affichage)
  char     a[21];
  char     b[21];
  char     state[100];
  uint32_t updatedAt;
  uint32_t aOfflineSince;  // 0 = joueur A present, sinon date de disparition
  uint32_t bOfflineSince;  // 0 = joueur B present, sinon date de disparition
};
static ActiveGame activeGames[4];

// Indicateur "est en train d'ecrire" (WebSocket et polling).
struct TypingUser {
  bool     active;
  char     pseudo[21];
  uint32_t lastTyping;
};
static TypingUser typingUsers[MAX_WS_USERS];

// Echecs de connexion par adresse IP (rate limit anti brute-force).
struct LoginAttempt {
  bool     used;
  char     ip[46];
  uint8_t  fails;
  uint32_t blockedUntil;
  uint32_t lastFail;
};
static LoginAttempt loginAttempts[MAX_LOGIN_ATTEMPTS];

// Adresse IPv6 globale publique (vide si la box n'en attribue pas).
static char publicIPv6[40] = {0};

// Historique circulaire FIFO : 200 messages max (limite courante 100),
// 512 octets de texte max. Les textes sont alloues dynamiquement.
struct HistoryEntry {
  String   from;
  String   text;
  uint32_t ts;
  uint32_t seq;   // numero croissant, utilise par le polling HTTP
  // Citation de reponse eventuelle.
  String   replyName;
  String   replyText;
  // Compteurs de reactions (0 = absente).
  uint16_t reactThumbs;
  uint16_t reactHeart;
  uint16_t reactLaugh;
  uint32_t reactSeq;  // version pour la synchro du polling
};
static HistoryEntry historyBuf[MAX_HISTORY];
static size_t       historyCount = 0;
static size_t       historyNext  = 0;  // index d'ecriture
static uint32_t     historySeq   = 0;  // dernier numero de message emis
static bool         historyDirty = false;
static uint32_t     lastHistorySave = 0;
static uint32_t     reactionSeq = 0;  // version globale des reactions

// ------------------------------------------------------------
//  Journalisation : moniteur serie USB + capture pour la console web
// ------------------------------------------------------------
static String *logCapture = nullptr;

static void logPrint(const String &msg) {
  Serial.print(msg);
  if (logCapture) logCapture->concat(msg);
}

static void logPrintln(const String &msg) {
  Serial.println(msg);
  if (logCapture) {
    logCapture->concat(msg);
    logCapture->concat('\n');
  }
}

static void logPrintf(const char *fmt, ...) {
  char buf[256];
  va_list args;
  va_start(args, fmt);
  vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);
  Serial.print(buf);
  if (logCapture) logCapture->concat(buf);
}

// ------------------------------------------------------------
//  Utilitaires généraux
// ------------------------------------------------------------
static void sendJson(AsyncWebServerRequest *request, int code, const char *json) {
  AsyncWebServerResponse *response =
      request->beginResponse(code, "application/json; charset=utf-8", json);
  if (response) {
    response->addHeader("Cache-Control", "no-store");
    response->addHeader("X-Content-Type-Options", "nosniff");
    response->addHeader("X-Frame-Options", "DENY");
    response->addHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    response->addHeader("Strict-Transport-Security", "max-age=31536000");
    request->send(response);
  }
}

static void sendUnauthorized(AsyncWebServerRequest *request) {
  sendJson(request, 401,
           "{\"ok\":false,\"error\":\"unauthorized\","
           "\"message\":\"Invalid or expired session.\"}");
}

static void sendHtml(AsyncWebServerRequest *request, const char *path) {
  if (LittleFS.exists(path)) {
    AsyncWebServerResponse *response = request->beginResponse(LittleFS, path, "text/html; charset=utf-8");
    if (response) {
      response->addHeader("X-Content-Type-Options", "nosniff");
      response->addHeader("X-Frame-Options", "DENY");
      response->addHeader("Referrer-Policy", "strict-origin-when-cross-origin");
      response->addHeader("Strict-Transport-Security", "max-age=31536000");
      response->addHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws: wss: https://api.open-meteo.com;");
      request->send(response);
    } else {
      request->send(LittleFS, path, "text/html; charset=utf-8");
    }
  } else {
    request->send(404, "text/plain; charset=utf-8", "404 - Page not found");
  }
}

// beginResponse(LittleFS, ...) renvoie une reponse invalide pour un fichier de
// 0 octet (le constructeur teste available()). On sert alors un corps vide.
static bool sendEmptyFile(AsyncWebServerRequest *request, const String &path,
                          const char *type) {
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  bool empty = (f.size() == 0);
  f.close();
  if (!empty) return false;
  AsyncWebServerResponse *r = request->beginResponse(200, type, "");
  if (!r) return false;
  r->addHeader("Cache-Control", "no-store");
  r->addHeader("X-Content-Type-Options", "nosniff");
  request->send(r);
  return true;
}

static void logFsUsage() {
  size_t total = LittleFS.totalBytes();
  size_t used  = LittleFS.usedBytes();
  logPrintf("[FS] LittleFS: %u KB used / %u KB available\n",
                (unsigned)(used / 1024), (unsigned)(total / 1024));
}

static void toHex(const uint8_t *in, size_t len, char *out) {
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2]     = hex[(in[i] >> 4) & 0x0F];
    out[i * 2 + 1] = hex[in[i] & 0x0F];
  }
  out[len * 2] = '\0';
}

static int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool fromHex(const char *hex, uint8_t *out, size_t outLen) {
  if (!hex || strlen(hex) != outLen * 2) return false;
  for (size_t i = 0; i < outLen; i++) {
    int hi = hexNibble(hex[i * 2]);
    int lo = hexNibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return true;
}

static bool constantTimeEquals(const uint8_t *a, const uint8_t *b, size_t len) {
  uint8_t diff = 0;
  for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0;
}

static void trimInPlace(char *s) {
  size_t len = strlen(s);
  size_t start = 0;
  while (start < len && (s[start] == ' ' || s[start] == '\t' ||
                         s[start] == '\r' || s[start] == '\n')) {
    start++;
  }
  size_t end = len;
  while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' ||
                         s[end - 1] == '\r' || s[end - 1] == '\n')) {
    end--;
  }
  if (start > 0) memmove(s, s + start, end - start);
  s[end - start] = '\0';
}

static bool validPseudo(const char *pseudo) {
  size_t n = strlen(pseudo);
  if (n < 3 || n > 20) return false;
  for (size_t i = 0; i < n; i++) {
    char c = pseudo[i];
    if (!isalnum((unsigned char)c) && c != '_' && c != '-') return false;
  }
  return true;
}

static bool validPassword(const char *password) {
  size_t n = strlen(password);
  return n >= 6 && n <= 64;
}

// Nombre de caracteres Unicode (et non d'octets) d'une chaine UTF-8.
static size_t utf8Length(const char *s) {
  size_t n = 0;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if ((*p & 0xC0) != 0x80) n++;
  }
  return n;
}

// Nettoie une bio : retire les caracteres de controle, borne a maxChars
// caracteres Unicode sans couper un caractere multioctet.
static void sanitizeBio(const char *in, char *out, size_t outSize,
                        size_t maxChars = MAX_BIO_CHARS) {
  size_t j = 0;
  if (in) {
    for (size_t i = 0; in[i] && j + 1 < outSize; i++) {
      unsigned char c = (unsigned char)in[i];
      if (c < 0x20 && c != '\n' && c != '\t') continue;
      if (c == 0x7F) continue;
      out[j++] = (char)c;
    }
  }
  out[j] = '\0';
  trimInPlace(out);
  if (utf8Length(out) > maxChars) {
    size_t chars = 0, k = 0;
    while (out[k] && chars < maxChars) {
      k++;
      while (out[k] && ((unsigned char)out[k] & 0xC0) == 0x80) k++;
      chars++;
    }
    out[k] = '\0';
    trimInPlace(out);
  }
}

static bool cleanLabel(const char *in, char *out, size_t outSize) {
  size_t n = strlen(in);
  if (n == 0 || n > 32 || n + 1 > outSize) return false;
  size_t j = 0;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)in[i];
    if (c < 0x20 || c == 0x7F) continue;
    out[j++] = (char)c;
  }
  out[j] = '\0';
  trimInPlace(out);
  return strlen(out) >= 1;
}

// ------------------------------------------------------------
//  Mots de passe : PBKDF2-HMAC-SHA256
// ------------------------------------------------------------
static bool hashPassword(const char *password, const uint8_t *salt,
                         size_t saltLen, uint32_t iterations,
                         uint8_t out[HASH_LEN]) {
#if defined(MBEDTLS_VERSION_MAJOR) && (MBEDTLS_VERSION_MAJOR >= 3)
  int ret = mbedtls_pkcs5_pbkdf2_hmac_ext(
      MBEDTLS_MD_SHA256,
      (const unsigned char *)password, strlen(password),
      salt, saltLen,
      (unsigned int)iterations,
      HASH_LEN, out);
  return ret == 0;
#else
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);

  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!info) {
    mbedtls_md_free(&ctx);
    return false;
  }

  int ret = mbedtls_md_setup(&ctx, info, 1);
  if (ret == 0) {
    ret = mbedtls_pkcs5_pbkdf2_hmac(
        &ctx,
        (const unsigned char *)password, strlen(password),
        salt, saltLen,
        (unsigned int)iterations,
        HASH_LEN, out);
  }
  mbedtls_md_free(&ctx);
  return ret == 0;
#endif
}

// ------------------------------------------------------------
//  Sessions en RAM (perdues au redémarrage)
// ------------------------------------------------------------
static void newSessionToken(char out[33]) {
  uint8_t random[16];
  esp_fill_random(random, sizeof(random));
  toHex(random, sizeof(random), out);
}

static Session *createSession(const char *pseudo, bool isAdmin, char tokenOut[33]) {
  int slot = -1;
  uint32_t now = millis();

  for (size_t i = 0; i < MAX_SESSIONS; i++) {
    if (!sessions[i].used ||
        (int32_t)(now - sessions[i].expiresAt) >= 0) {
      slot = (int)i;
      break;
    }
  }
  if (slot < 0) {
    // Toutes occupées : on remplace la session qui expire le plus tôt.
    slot = 0;
    for (size_t i = 1; i < MAX_SESSIONS; i++) {
      if ((int32_t)(sessions[i].expiresAt - sessions[slot].expiresAt) < 0) slot = (int)i;
    }
  }

  Session &s = sessions[slot];
  s.used = true;
  newSessionToken(s.token);
  strlcpy(s.pseudo, pseudo, sizeof(s.pseudo));
  s.isAdmin = isAdmin;
  s.expiresAt = now + SESSION_TTL_MS;
  strlcpy(tokenOut, s.token, 33);
  return &s;
}

static Session *findSession(const char *token) {
  if (!token || strlen(token) != 32) return nullptr;
  for (size_t i = 0; i < MAX_SESSIONS; i++) {
    if (!sessions[i].used) continue;
    if ((int32_t)(millis() - sessions[i].expiresAt) >= 0) {
      sessions[i].used = false;
      continue;
    }
    if (strcmp(sessions[i].token, token) == 0) return &sessions[i];
  }
  return nullptr;
}

static void destroySession(const char *token) {
  Session *s = findSession(token);
  if (s) s->used = false;
}

// Invalide toutes les sessions d'un pseudo (appelé lors du changement de mot de passe).
static void revokeUserSessions(const char *pseudo) {
  for (size_t i = 0; i < MAX_SESSIONS; i++) {
    if (sessions[i].used && strcasecmp(sessions[i].pseudo, pseudo) == 0) {
      sessions[i].used = false;
    }
  }
}

static Session *sessionFromRequest(AsyncWebServerRequest *request) {
  if (!request->hasHeader("X-Auth-Token")) return nullptr;
  return findSession(request->header("X-Auth-Token").c_str());
}

// ------------------------------------------------------------
//  Stockage users.json
// ------------------------------------------------------------
static void initDbDoc(JsonDoc &db) {
  db.clear();
  db["version"]      = 1;
  db["nextUserId"]   = 1;
  db["nextServerId"] = 1;
  db["users"].to<JsonArray>();
  db["servers"].to<JsonArray>();
}

static bool saveDb(JsonDoc &db) {
  File f = LittleFS.open(USERS_TMP, "w");
  if (!f) {
    logPrintln("[DB] Cannot open users.tmp");
    return false;
  }
  size_t written = serializeJson(db, f);
  f.flush();
  f.close();

  if (written == 0) {
    LittleFS.remove(USERS_TMP);
    logPrintln("[DB] Empty serialization");
    return false;
  }

  bool hadOld = LittleFS.exists(USERS_FILE);
  LittleFS.remove(USERS_BAK);
  if (hadOld && !LittleFS.rename(USERS_FILE, USERS_BAK)) {
    LittleFS.remove(USERS_TMP);
    logPrintln("[DB] Backup rename failed");
    return false;
  }
  if (!LittleFS.rename(USERS_TMP, USERS_FILE)) {
    if (hadOld) LittleFS.rename(USERS_BAK, USERS_FILE);
    logPrintln("[DB] Final rename failed");
    return false;
  }
  if (hadOld) LittleFS.remove(USERS_BAK);
  return true;
}
static bool loadDb(JsonDoc &db) {
  File f = LittleFS.open(USERS_FILE, "r");
  if (!f) {
    initDbDoc(db);
    return saveDb(db);
  }

  DeserializationError err = deserializeJson(db, f);
  f.close();
  if (err) {
    logPrintf("[DB] Invalid users.json: %s\n", err.c_str());
    return false;
  }

  if (!db["users"].is<JsonArray>()) db["users"].to<JsonArray>();
  if (!db["servers"].is<JsonArray>()) db["servers"].to<JsonArray>();

  // Recalcule les compteurs si le fichier a été édité à la main.
  uint32_t nextUser = db["nextUserId"] | 1;
  for (JsonObject u : db["users"].as<JsonArray>()) {
    uint32_t id = u["id"] | 0;
    if (id >= nextUser) nextUser = id + 1;
  }
  db["nextUserId"] = nextUser;

  uint32_t nextServer = db["nextServerId"] | 1;
  for (JsonObject s : db["servers"].as<JsonArray>()) {
    uint32_t id = s["id"] | 0;
    if (id >= nextServer) nextServer = id + 1;
  }
  db["nextServerId"] = nextServer;

  return true;
}

static JsonObject findUser(JsonArray users, const char *pseudo) {
  for (JsonObject u : users) {
    const char *name = u["pseudo"] | "";
    if (strcasecmp(name, pseudo) == 0) return u;
  }
  return JsonObject();
}

static JsonObject findServer(JsonArray servers, uint32_t id) {
  for (JsonObject s : servers) {
    if ((s["id"] | 0) == id) return s;
  }
  return JsonObject();
}

static bool isMember(JsonObject server, const char *pseudo) {
  for (JsonVariant v : server["members"].as<JsonArray>()) {
    const char *name = v | "";
    if (strcasecmp(name, pseudo) == 0) return true;
  }
  return false;
}

// ------------------------------------------------------------
//  Rate limit des connexions (par adresse IP)
// ------------------------------------------------------------
static void clientIpString(AsyncWebServerRequest *request, char *out,
                           size_t cap) {
  out[0] = '\0';
  if (request->client()) {
    String ip = request->client()->remoteIP().toString();
    strlcpy(out, ip.c_str(), cap);
  }
  if (out[0] == '\0') strlcpy(out, "?", cap);
}

static LoginAttempt *loginAttemptSlot(const char *ip, bool create) {
  LoginAttempt *freeSlot = nullptr;
  LoginAttempt *oldest = nullptr;
  for (size_t i = 0; i < MAX_LOGIN_ATTEMPTS; i++) {
    LoginAttempt &a = loginAttempts[i];
    if (a.used && strcmp(a.ip, ip) == 0) return &a;
    if (!a.used && !freeSlot) freeSlot = &a;
    if (a.used && (!oldest || (int32_t)(a.lastFail - oldest->lastFail) < 0)) {
      oldest = &a;
    }
  }
  if (!create) return nullptr;
  LoginAttempt *slot = freeSlot ? freeSlot : oldest;
  if (!slot) return nullptr;
  slot->used         = true;
  strlcpy(slot->ip, ip, sizeof(slot->ip));
  slot->fails        = 0;
  slot->blockedUntil = 0;
  slot->lastFail     = millis();
  return slot;
}

static bool loginIpBlocked(const char *ip) {
  LoginAttempt *a = loginAttemptSlot(ip, false);
  if (!a || a->blockedUntil == 0) return false;
  if ((int32_t)(a->blockedUntil - millis()) > 0) return true;
  a->blockedUntil = 0;
  a->fails = 0;
  return false;
}

static uint32_t loginIpRetrySeconds(const char *ip) {
  LoginAttempt *a = loginAttemptSlot(ip, false);
  if (!a || a->blockedUntil == 0) return 0;
  int32_t remaining = (int32_t)(a->blockedUntil - millis());
  if (remaining <= 0) return 0;
  return (uint32_t)(remaining / 1000UL) + 1;
}

static void loginRecordFailure(const char *ip) {
  LoginAttempt *a = loginAttemptSlot(ip, true);
  if (!a) return;
  if (a->fails < 200) a->fails++;
  a->lastFail = millis();
  if (a->blockedUntil == 0 && a->fails >= LOGIN_MAX_FAILS) {
    a->blockedUntil = millis() + LOGIN_BLOCK_MS;
    logPrintf("[AUTH] IP %s blocked for 5 min after %u failures.\n",
                  a->ip, (unsigned)a->fails);
  }
}

static void loginRecordSuccess(const char *ip) {
  LoginAttempt *a = loginAttemptSlot(ip, false);
  if (!a) return;
  a->used         = false;
  a->fails        = 0;
  a->blockedUntil = 0;
}

// ------------------------------------------------------------
//  Handlers comptes
// ------------------------------------------------------------
static void handleRegister(AsyncWebServerRequest *request, const char *body) {
  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  const char *pseudo   = input["pseudo"] | "";
  const char *password = input["password"] | "";

  if (!validPseudo(pseudo)) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Invalid username (3-20 chars: letters, digits, _ or -).\"}");
    return;
  }
  if (!validPassword(password)) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Password: 6 to 64 characters.\"}");
    return;
  }

  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Storage error.\"}");
    return;
  }

  JsonArray users = db["users"].as<JsonArray>();
  if (users.size() >= MAX_USERS) {
    sendJson(request, 507,
             "{\"ok\":false,\"message\":\"Account limit reached on this ESP32.\"}");
    return;
  }
  if (findUser(users, pseudo)) {
    sendJson(request, 409,
             "{\"ok\":false,\"message\":\"That username is already taken.\"}");
    return;
  }

  uint8_t salt[SALT_LEN];
  uint8_t hash[HASH_LEN];
  char saltHex[SALT_LEN * 2 + 1];
  char hashHex[HASH_LEN * 2 + 1];

  esp_fill_random(salt, sizeof(salt));
  if (!hashPassword(password, salt, sizeof(salt), PBKDF2_ITERATIONS, hash)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Hashing error.\"}");
    return;
  }
  toHex(salt, sizeof(salt), saltHex);
  toHex(hash, sizeof(hash), hashHex);

  uint32_t id = db["nextUserId"] | 1;

  JsonObject u = users.add<JsonObject>();
  u["id"]       = id;
  u["pseudo"]   = pseudo;
  u["salt"]     = saltHex;
  u["hash"]     = hashHex;
  u["iter"]     = PBKDF2_ITERATIONS;
  u["is_admin"] = false;
  u["createdAt"] = millis() / 1000;
  char cleanBio[MAX_BIO_BYTES + 1];
  sanitizeBio(input["bio"] | "", cleanBio, sizeof(cleanBio));
  u["bio"] = cleanBio;
  u["created_at"] = ((uint32_t)time(nullptr) >= 1700000000UL)
                        ? (uint32_t)time(nullptr) : 0;
  db["nextUserId"] = id + 1;

  if (!saveDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot write users.json.\"}");
    return;
  }

  char token[33];
  if (!createSession(pseudo, false, token)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot create session.\"}");
    return;
  }

  logPrintf("[AUTH] Account created: %s (admin=0)\n", pseudo);

  SmallJsonDoc out;
  out["ok"]       = true;
  out["message"]  = "Account created.";
  out["token"]    = token;
  out["pseudo"]   = pseudo;
  out["is_admin"] = false;

  String payload;
  serializeJson(out, payload);
  sendJson(request, 201, payload.c_str());
}

static void handleLogin(AsyncWebServerRequest *request, const char *body) {
  char clientIp[46];
  clientIpString(request, clientIp, sizeof(clientIp));
  if (loginIpBlocked(clientIp)) {
    uint32_t retry = loginIpRetrySeconds(clientIp);
    char msg[160];
    snprintf(msg, sizeof(msg),
             "{\"ok\":false,\"message\":\"Too many attempts. Try again in %u minute(s).\",\"retry_after\":%u}",
             (unsigned)((retry + 59UL) / 60UL), (unsigned)retry);
    sendJson(request, 429, msg);
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  const char *pseudo   = input["pseudo"] | "";
  const char *password = input["password"] | "";

  if (!validPseudo(pseudo) || strlen(password) > 64) {
    loginRecordFailure(clientIp);
    sendJson(request, 401, "{\"ok\":false,\"message\":\"Incorrect username or password.\"}");
    return;
  }

  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Storage error.\"}");
    return;
  }

  JsonObject user = findUser(db["users"].as<JsonArray>(), pseudo);

  // Pseudo inconnu : on fait quand même un PBKDF2 pour lisser le temps de réponse.
  if (!user) {
    uint8_t dummySalt[SALT_LEN] = {0};
    uint8_t dummyHash[HASH_LEN];
    hashPassword(password, dummySalt, sizeof(dummySalt), PBKDF2_ITERATIONS, dummyHash);
    loginRecordFailure(clientIp);
    sendJson(request, 401, "{\"ok\":false,\"message\":\"Incorrect username or password.\"}");
    return;
  }

  uint8_t salt[SALT_LEN];
  uint8_t expected[HASH_LEN];
  uint8_t actual[HASH_LEN];

  const char *saltHex = user["salt"] | "";
  const char *hashHex = user["hash"] | "";
  uint32_t iterations = user["iter"] | PBKDF2_ITERATIONS;
  if (iterations < 1000 || iterations > 200000) iterations = PBKDF2_ITERATIONS;

  if (!fromHex(saltHex, salt, sizeof(salt)) ||
      !fromHex(hashHex, expected, sizeof(expected))) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Corrupted account.\"}");
    return;
  }

  if (!hashPassword(password, salt, sizeof(salt), iterations, actual) ||
      !constantTimeEquals(expected, actual, HASH_LEN)) {
    loginRecordFailure(clientIp);
    sendJson(request, 401, "{\"ok\":false,\"message\":\"Incorrect username or password.\"}");
    return;
  }

  bool isAdmin = user["is_admin"] | false;
  const char *canonicalPseudo = user["pseudo"] | pseudo;

  char token[33];
  if (!createSession(canonicalPseudo, isAdmin, token)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot create session.\"}");
    return;
  }

  logPrintf("[AUTH] Login: %s\n", canonicalPseudo);
  loginRecordSuccess(clientIp);

  SmallJsonDoc out;
  out["ok"]       = true;
  out["message"]  = "Login successful.";
  out["token"]    = token;
  out["pseudo"]   = canonicalPseudo;
  out["is_admin"] = isAdmin;

  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

static void handleLogout(AsyncWebServerRequest *request) {
  if (request->hasHeader("X-Auth-Token")) {
    destroySession(request->header("X-Auth-Token").c_str());
  }
  sendJson(request, 200, "{\"ok\":true,\"message\":\"Disconnected.\"}");
}

// Revoque toutes les sessions du compte (tous les appareils).
static void handleLogoutAll(AsyncWebServerRequest *request) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  char pseudo[21];
  strlcpy(pseudo, s->pseudo, sizeof(pseudo));
  uint8_t count = 0;
  for (size_t i = 0; i < MAX_SESSIONS; i++) {
    if (!sessions[i].used) continue;
    if (strcasecmp(sessions[i].pseudo, pseudo) == 0) {
      sessions[i].used = false;
      count++;
    }
  }
  char out[96];
  snprintf(out, sizeof(out),
           "{\"ok\":true,\"revoked\":%u,\"message\":\"Sessions revoked.\"}",
           (unsigned)count);
  sendJson(request, 200, out);
}

// ------------------------------------------------------------
//  Profils : bio, date d'inscription, modification, suppression
// ------------------------------------------------------------
static bool isUserOnline(const char *pseudo);
static void broadcastUsersList();
static size_t historyOldest();
static bool saveHistory();

// Documents collaboratifs et explorateur de fichiers (definis plus bas).
static void handleDocCreate(AsyncWebServerRequest *request, const char *body);
static void handleDocShare(AsyncWebServerRequest *request, const char *body);
static void handleDocDelete(AsyncWebServerRequest *request, const char *body);
static void handleDocRename(AsyncWebServerRequest *request, const char *body);
static void handleFsMkdir(AsyncWebServerRequest *request, const char *body);
static void handleFsDelete(AsyncWebServerRequest *request, const char *body);
static void handleFsRename(AsyncWebServerRequest *request, const char *body);
static void handleAdminWipe(AsyncWebServerRequest *request, const char *body);

// Migration douce : ajoute bio / created_at aux comptes existants sans
// ecraser les valeurs deja presentes (les anciennes dates restent inconnues).
static void migrateUsersSchema() {
  JsonDoc db;
  if (!loadDb(db)) return;
  bool changed = false;
  for (JsonObject u : db["users"].as<JsonArray>()) {
    const char *pseudo = u["pseudo"] | "";
    if (!*pseudo) continue;
    if (!u.containsKey("bio")) { u["bio"] = ""; changed = true; }
    if (!u.containsKey("created_at")) {
      u["created_at"] = 0;  // date d'inscription inconnue (compte anterieur)
      changed = true;
    }
  }
  if (changed) {
    if (saveDb(db)) logPrintln("[DB] Profile migration: bio + created_at added.");
    else logPrintln("[DB] Profile migration failed.");
  }
}

static bool verifyPasswordFor(JsonObject user, const char *password) {
  if (!password || !*password) return false;
  uint8_t salt[SALT_LEN];
  uint8_t expected[HASH_LEN];
  uint8_t actual[HASH_LEN];
  const char *saltHex = user["salt"] | "";
  const char *hashHex = user["hash"] | "";
  uint32_t iterations = user["iter"] | PBKDF2_ITERATIONS;
  if (iterations < 1000 || iterations > 200000) iterations = PBKDF2_ITERATIONS;
  if (!fromHex(saltHex, salt, sizeof(salt)) ||
      !fromHex(hashHex, expected, sizeof(expected))) {
    return false;
  }
  if (!hashPassword(password, salt, sizeof(salt), iterations, actual)) return false;
  return constantTimeEquals(expected, actual, HASH_LEN);
}

// Renomme un compte partout en memoire (sessions, presence, historique).
static void renameAccountEverywhere(const char *oldPseudo,
                                    const char *newPseudo) {
  for (size_t i = 0; i < MAX_SESSIONS; i++) {
    if (sessions[i].used &&
        strcasecmp(sessions[i].pseudo, oldPseudo) == 0) {
      strlcpy(sessions[i].pseudo, newPseudo, sizeof(sessions[i].pseudo));
    }
  }
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (wsUsers[i].active &&
        strcasecmp(wsUsers[i].pseudo, oldPseudo) == 0) {
      strlcpy(wsUsers[i].pseudo, newPseudo, sizeof(wsUsers[i].pseudo));
    }
    if (pollUsers[i].active &&
        strcasecmp(pollUsers[i].pseudo, oldPseudo) == 0) {
      strlcpy(pollUsers[i].pseudo, newPseudo, sizeof(pollUsers[i].pseudo));
    }
    if (typingUsers[i].active &&
        strcasecmp(typingUsers[i].pseudo, oldPseudo) == 0) {
      strlcpy(typingUsers[i].pseudo, newPseudo, sizeof(typingUsers[i].pseudo));
    }
  }
  bool historyChanged = false;
  for (size_t i = 0; i < historyCount; i++) {
    HistoryEntry &e = historyBuf[(historyOldest() + i) % MAX_HISTORY];
    if (strcasecmp(e.from.c_str(), oldPseudo) == 0) {
      e.from = newPseudo;
      historyChanged = true;
    }
    if (e.replyName.length() > 0 &&
        strcasecmp(e.replyName.c_str(), oldPseudo) == 0) {
      e.replyName = newPseudo;
      historyChanged = true;
    }
  }
  if (historyChanged) {
    historyDirty = true;
    saveHistory();
  }
}

// POST /api/profile/update {pseudo?, password?, current_password, bio?}
static void handleProfileUpdate(AsyncWebServerRequest *request,
                                const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  const char *newPseudo = input["pseudo"] | "";
  const char *newPassword = input["password"] | "";
  const char *current = input["current_password"] | "";
  bool hasBio = input.containsKey("bio");

  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Storage error.\"}");
    return;
  }
  JsonArray users = db["users"].as<JsonArray>();
  JsonObject user = findUser(users, session->pseudo);
  if (!user) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Account not found.\"}");
    return;
  }

  char oldPseudo[21];
  strlcpy(oldPseudo, session->pseudo, sizeof(oldPseudo));

  bool wantsPseudo = *newPseudo && strcmp(newPseudo, oldPseudo) != 0;
  bool wantsPassword = *newPassword;

  if ((wantsPseudo || wantsPassword) && !verifyPasswordFor(user, current)) {
    sendJson(request, 401,
             "{\"ok\":false,\"message\":\"Current password incorrect.\"}");
    return;
  }
  if (wantsPseudo) {
    if (!validPseudo(newPseudo)) {
      sendJson(request, 400,
               "{\"ok\":false,\"message\":\"Invalid username (3-20 characters).\"}");
      return;
    }
    if (findUser(users, newPseudo)) {
      sendJson(request, 409,
               "{\"ok\":false,\"message\":\"That username is already taken.\"}");
      return;
    }
  }
  if (wantsPassword && !validPassword(newPassword)) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Password: 6 to 64 characters.\"}");
    return;
  }

  char finalPseudo[21];
  strlcpy(finalPseudo, oldPseudo, sizeof(finalPseudo));

  if (wantsPassword) {
    uint8_t salt[SALT_LEN];
    uint8_t hash[HASH_LEN];
    char saltHex[SALT_LEN * 2 + 1];
    char hashHex[HASH_LEN * 2 + 1];
    esp_fill_random(salt, sizeof(salt));
    if (!hashPassword(newPassword, salt, sizeof(salt), PBKDF2_ITERATIONS, hash)) {
      sendJson(request, 500, "{\"ok\":false,\"message\":\"Hashing error.\"}");
      return;
    }
    toHex(salt, sizeof(salt), saltHex);
    toHex(hash, sizeof(hash), hashHex);
    user["salt"] = saltHex;
    user["hash"] = hashHex;
    user["iter"] = PBKDF2_ITERATIONS;
    // Révoque toutes les sessions existantes pour ce compte (sécurité).
    revokeUserSessions(oldPseudo);
  }

  char cleanBio[MAX_BIO_BYTES + 1];
  strlcpy(cleanBio, user["bio"] | "", sizeof(cleanBio));
  if (hasBio) {
    sanitizeBio(input["bio"] | "", cleanBio, sizeof(cleanBio));
    user["bio"] = cleanBio;
  }
  if (!user.containsKey("created_at")) user["created_at"] = 0;

  if (wantsPseudo) {
    user["pseudo"] = newPseudo;
    strlcpy(finalPseudo, newPseudo, sizeof(finalPseudo));
    // Renomme aussi le membre dans les serveurs.
    for (JsonObject s : db["servers"].as<JsonArray>()) {
      JsonArray members = s["members"].as<JsonArray>();
      for (JsonVariant v : members) {
        const char *name = v | "";
        if (strcasecmp(name, oldPseudo) == 0) v.set(finalPseudo);
      }
    }
  }

  if (!saveDb(db)) {
    sendJson(request, 500,
             "{\"ok\":false,\"message\":\"Cannot write users.json.\"}");
    return;
  }

  if (wantsPseudo) {
    renameAccountEverywhere(oldPseudo, finalPseudo);
    logPrintf("[PROFILE] %s renamed to %s\n", oldPseudo, finalPseudo);
  }
  logPrintf("[PROFILE] %s updated\n", finalPseudo);

  broadcastUsersList();

  SmallJsonDoc out;
  out["ok"] = true;
  out["message"] = "Profil mis a jour.";
  out["pseudo"] = finalPseudo;
  out["bio"] = cleanBio;
  out["created_at"] = user["created_at"] | 0;
  out["is_admin"] = user["is_admin"] | false;
  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

// POST /api/profile/delete {password}
static void handleProfileDelete(AsyncWebServerRequest *request,
                                const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  char pseudo[21];
  strlcpy(pseudo, session->pseudo, sizeof(pseudo));

  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Storage error.\"}");
    return;
  }
  JsonArray users = db["users"].as<JsonArray>();
  JsonObject user = findUser(users, pseudo);
  if (!user) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Account not found.\"}");
    return;
  }
  if (!verifyPasswordFor(user, input["password"] | "")) {
    sendJson(request, 401, "{\"ok\":false,\"message\":\"Incorrect password.\"}");
    return;
  }

  for (size_t i = 0; i < users.size(); i++) {
    const char *name = users[i]["pseudo"] | "";
    if (strcasecmp(name, pseudo) == 0) {
      users.remove(i);
      break;
    }
  }
  // Retire le compte des listes de membres des serveurs.
  for (JsonObject s : db["servers"].as<JsonArray>()) {
    JsonArray members = s["members"].as<JsonArray>();
    for (size_t i = 0; i < members.size();) {
      const char *name = members[i] | "";
      if (strcasecmp(name, pseudo) == 0) members.remove(i);
      else i++;
    }
  }
  if (!saveDb(db)) {
    sendJson(request, 500,
             "{\"ok\":false,\"message\":\"Cannot write users.json.\"}");
    return;
  }

  for (size_t i = 0; i < MAX_SESSIONS; i++) {
    if (sessions[i].used && strcasecmp(sessions[i].pseudo, pseudo) == 0) {
      sessions[i].used = false;
    }
  }
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (wsUsers[i].active && strcasecmp(wsUsers[i].pseudo, pseudo) == 0) {
      ws.close(wsUsers[i].clientId);
      wsUsers[i].active = false;
      wsUsers[i].clientId = 0;
    }
    if (pollUsers[i].active && strcasecmp(pollUsers[i].pseudo, pseudo) == 0) {
      pollUsers[i].active = false;
    }
    if (typingUsers[i].active && strcasecmp(typingUsers[i].pseudo, pseudo) == 0) {
      typingUsers[i].active = false;
    }
  }
  logPrintf("[PROFILE] Account deleted by owner: %s\n", pseudo);
  broadcastUsersList();
  sendJson(request, 200, "{\"ok\":true,\"message\":\"Account deleted.\"}");
}

// GET /api/profile?pseudo=... : fiche publique (bio + date d'inscription).
static void handleProfileGet(AsyncWebServerRequest *request) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!request->hasParam("pseudo")) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Missing username.\"}");
    return;
  }
  String wanted = request->getParam("pseudo")->value();
  if (!validPseudo(wanted.c_str())) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid username.\"}");
    return;
  }
  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Storage error.\"}");
    return;
  }
  JsonObject user = findUser(db["users"].as<JsonArray>(), wanted.c_str());
  if (!user) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"User not found.\"}");
    return;
  }
  char bio[MAX_BIO_BYTES + 1];
  strlcpy(bio, user["bio"] | "", sizeof(bio));

  SmallJsonDoc out;
  out["ok"] = true;
  out["pseudo"] = user["pseudo"] | "";
  out["bio"] = bio;
  out["created_at"] = user["created_at"] | 0;
  out["is_admin"] = user["is_admin"] | false;
  out["online"] = isUserOnline(user["pseudo"] | "");
  // Statistiques de jeu persistantes (mises a jour par finishGame).
  out["game_stats"]["games"]  = user["g_games"] | 0;
  out["game_stats"]["wins"]   = user["g_wins"] | 0;
  out["game_stats"]["losses"] = user["g_losses"] | 0;
  out["game_stats"]["draws"]  = user["g_draws"] | 0;

  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

// ------------------------------------------------------------
//  Handlers serveurs
// ------------------------------------------------------------
static void handleServersList(AsyncWebServerRequest *request) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Storage error.\"}");
    return;
  }

  SmallJsonDoc out;
  out["ok"] = true;
  JsonArray list = out["servers"].to<JsonArray>();

  for (JsonObject server : db["servers"].as<JsonArray>()) {
    const char *name = server["name"] | "";
    if (!session->isAdmin && !isMember(server, session->pseudo)) continue;

    JsonObject item = list.add<JsonObject>();
    item["id"]   = server["id"] | 0;
    item["name"] = name;
    item["description"] = server["description"] | "";
    JsonArray members = item["members"].to<JsonArray>();
    const char *owner = "";
    for (JsonVariant v : server["members"].as<JsonArray>()) {
      const char *member = v | "";
      if (!*member) continue;
      if (!*owner) owner = member;
      members.add(member);
    }
    item["owner"]    = owner;
    item["is_owner"] = (*owner && strcasecmp(owner, session->pseudo) == 0);
  }

  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

static void handleServerCreate(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  char name[33];
  if (!cleanLabel(input["name"] | "", name, sizeof(name))) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Invalid server name (1-32 characters).\"}");
    return;
  }

  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Storage error.\"}");
    return;
  }

  JsonArray servers = db["servers"].as<JsonArray>();
  if (servers.size() >= MAX_SERVERS) {
    sendJson(request, 507,
             "{\"ok\":false,\"message\":\"Server limit reached.\"}");
    return;
  }

  uint32_t id = db["nextServerId"] | 1;
  JsonObject server = servers.add<JsonObject>();
  server["id"]   = id;
  server["name"] = name;
  JsonArray members = server["members"].to<JsonArray>();
  members.add(session->pseudo);
  db["nextServerId"] = id + 1;

  if (!saveDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot write.\"}");
    return;
  }

  SmallJsonDoc out;
  out["ok"]        = true;
  out["message"]   = "Serveur cree.";
  out["server_id"] = id;
  out["name"]      = name;

  String payload;
  serializeJson(out, payload);
  sendJson(request, 201, payload.c_str());
}

static void handleServerDelete(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  uint32_t id = input["id"] | 0;
  const char *name = input["name"] | "";
  if (id == 0 && !*name) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Server not specified.\"}");
    return;
  }

  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Storage error.\"}");
    return;
  }

  JsonArray servers = db["servers"].as<JsonArray>();
  bool removed = false;
  for (size_t i = 0; i < servers.size(); i++) {
    JsonObject sv = servers[i];
    bool match = (id != 0 && (uint32_t)(sv["id"] | 0) == id) ||
                 (*name && strcasecmp(sv["name"] | "", name) == 0);
    if (!match) continue;
    servers.remove(i);
    removed = true;
    break;
  }
  if (!removed) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Server not found.\"}");
    return;
  }
  if (!saveDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot write.\"}");
    return;
  }
  sendJson(request, 200, "{\"ok\":true,\"message\":\"Server deleted.\"}");
}

static void handleServerInvite(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  uint32_t serverId = input["serverId"] | 0;
  const char *wantedPseudo = input["pseudo"] | "";
  if (serverId == 0 || !validPseudo(wantedPseudo)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid parameters.\"}");
    return;
  }

  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Storage error.\"}");
    return;
  }

  JsonObject server = findServer(db["servers"].as<JsonArray>(), serverId);
  if (!server) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Server not found.\"}");
    return;
  }

  JsonObject user = findUser(db["users"].as<JsonArray>(), wantedPseudo);
  if (!user) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"User not found.\"}");
    return;
  }

  const char *canonicalPseudo = user["pseudo"] | wantedPseudo;
  if (isMember(server, canonicalPseudo)) {
    sendJson(request, 409, "{\"ok\":false,\"message\":\"Already a member of this server.\"}");
    return;
  }

  JsonArray members = server["members"].to<JsonArray>();
  if (members.size() >= MAX_MEMBERS) {
    sendJson(request, 507, "{\"ok\":false,\"message\":\"Member limit reached.\"}");
    return;
  }
  members.add(canonicalPseudo);

  if (!saveDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot write.\"}");
    return;
  }

  SmallJsonDoc out;
  out["ok"]      = true;
  out["message"] = "Membre invite.";
  out["pseudo"]  = canonicalPseudo;

  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

// ------------------------------------------------------------
//  Collecte du corps JSON des POST
// ------------------------------------------------------------
static void handleChatSend(AsyncWebServerRequest *request, const char *body);
static void handleChatGame(AsyncWebServerRequest *request, const char *body);
static void handleChatTyping(AsyncWebServerRequest *request, const char *body);
static void handleChatDelete(AsyncWebServerRequest *request, const char *body);
static void handleChatReaction(AsyncWebServerRequest *request, const char *body);
static void handleAdminAdd(AsyncWebServerRequest *request, const char *body);
static void handleAdminDelete(AsyncWebServerRequest *request, const char *body);
static void handleAdminCmd(AsyncWebServerRequest *request, const char *body);
static void handleAdminTroll(AsyncWebServerRequest *request, const char *body);
static void handleTroll(AsyncWebServerRequest *request, const char *body);
static void handleAdminCpu(AsyncWebServerRequest *request, const char *body);
static void handleAdminDeleteFile(AsyncWebServerRequest *request, const char *body);
static void serialDeleteAccount(const char *pseudo);
static void serialSetAdmin(const char *pseudo, bool admin);

static void processApiBody(AsyncWebServerRequest *request, const char *body) {
  const String &url = request->url();
  if (url == "/api/register") {
    handleRegister(request, body);
  } else if (url == "/api/login") {
    handleLogin(request, body);
  } else if (url == "/api/profile/update") {
    handleProfileUpdate(request, body);
  } else if (url == "/api/profile/delete") {
    handleProfileDelete(request, body);
  } else if (url == "/api/troll") {
    handleTroll(request, body);
  } else if (url == "/api/servers") {
    handleServerCreate(request, body);
  } else if (url == "/api/servers/invite") {
    handleServerInvite(request, body);
  } else if (url == "/api/servers/delete") {
    handleServerDelete(request, body);
  } else if (url == "/api/chat/send") {
    handleChatSend(request, body);
  } else if (url == "/api/chat/game") {
    handleChatGame(request, body);
  } else if (url == "/api/chat/typing") {
    handleChatTyping(request, body);
  } else if (url == "/api/chat/delete") {
    handleChatDelete(request, body);
  } else if (url == "/api/chat/reaction") {
    handleChatReaction(request, body);
  } else if (url == "/api/admin/add") {
    handleAdminAdd(request, body);
  } else if (url == "/api/admin/delete") {
    handleAdminDelete(request, body);
  } else if (url == "/api/admin/cmd") {
    handleAdminCmd(request, body);
  } else if (url == "/api/admin/troll") {
    handleAdminTroll(request, body);
  } else if (url == "/api/admin/cpu") {
    handleAdminCpu(request, body);
  } else if (url == "/api/admin/delete_file") {
    handleAdminDeleteFile(request, body);
  } else if (url == "/api/doc/create") {
    handleDocCreate(request, body);
  } else if (url == "/api/doc/share") {
    handleDocShare(request, body);
  } else if (url == "/api/doc/delete") {
    handleDocDelete(request, body);
  } else if (url == "/api/doc/rename") {
    handleDocRename(request, body);
  } else if (url == "/api/admin/fs/mkdir") {
    handleFsMkdir(request, body);
  } else if (url == "/api/admin/fs/delete") {
    handleFsDelete(request, body);
  } else if (url == "/api/admin/fs/rename") {
    handleFsRename(request, body);
  } else if (url == "/api/admin/maintenance") {
    handleAdminWipe(request, body);
  } else {
    sendJson(request, 404, "{\"ok\":false,\"error\":\"not_found\"}");
  }
}

static void prepareApiRequest(AsyncWebServerRequest *request) {
  request->onDisconnect([request]() {
    if (request->_tempObject) {
      free(request->_tempObject);
      request->_tempObject = nullptr;
    }
  });

  if (request->contentLength() == 0) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Missing JSON body.\"}");
  }
}

static void onApiBody(AsyncWebServerRequest *request, uint8_t *data,
                      size_t len, size_t index, size_t total) {
  if (index == 0) {
    // Anti-DoS : rejette tout corps JSON annonce au-dela de 1024 octets.
    if (request->contentLength() > 1024 || total == 0 || total > MAX_BODY_BYTES) {
      sendJson(request, 413, "{\"ok\":false,\"message\":\"Request too large.\"}");
      return;
    }
    char *buffer = (char *)malloc(total + 1);
    if (!buffer) {
      sendJson(request, 500, "{\"ok\":false,\"message\":\"Not enough memory.\"}");
      return;
    }
    request->_tempObject = buffer;
  }

  char *buffer = (char *)request->_tempObject;
  if (!buffer) return;

  if (index + len > MAX_BODY_BYTES) {
    free(buffer);
    request->_tempObject = nullptr;
    sendJson(request, 413, "{\"ok\":false,\"message\":\"Request too large.\"}");
    return;
  }

  memcpy(buffer + index, data, len);

  if (index + len == total) {
    buffer[total] = '\0';
    processApiBody(request, buffer);
    free(buffer);
    request->_tempObject = nullptr;
  }
}

// ------------------------------------------------------------
//  Historique persistant (FIFO, 50 messages max)
// ------------------------------------------------------------
static size_t historyOldest() {
  return (historyNext + MAX_HISTORY - historyCount) % MAX_HISTORY;
}

// Reduit l'historique a la limite courante : supprime les plus anciens.
static void trimHistoryToLimit() {
  bool trimmed = false;
  while (historyCount > historyLimit && historyCount > 0) {
    size_t idx = historyOldest();
    historyBuf[idx].from = "";
    historyBuf[idx].text = "";
    historyBuf[idx].ts = 0;
    historyCount--;
    trimmed = true;
  }
  if (trimmed) historyDirty = true;
}

static void addHistoryEntry(const char *from, const char *text, uint32_t ts,
                            const char *replyName = nullptr,
                            const char *replyText = nullptr) {
  HistoryEntry &e = historyBuf[historyNext];
  e.from = from ? from : "";
  e.text = text ? text : "";
  if (e.text.length() > HISTORY_TEXT_MAX) e.text.remove(HISTORY_TEXT_MAX);
  e.ts = ts;
  e.seq = ++historySeq;
  e.replyName = replyName ? replyName : "";
  e.replyText = replyText ? replyText : "";
  if (e.replyText.length() > 120) e.replyText.remove(120);
  e.reactThumbs = 0;
  e.reactHeart  = 0;
  e.reactLaugh  = 0;
  e.reactSeq    = 0;
  historyNext = (historyNext + 1) % MAX_HISTORY;
  if (historyCount < historyLimit) historyCount++;
  historyDirty = true;
}

// 0 = 👍, 1 = ❤️, 2 = 😂 ; -1 = emoji non supporte.
static int reactionIndex(const char *emoji) {
  if (!emoji) return -1;
  if (strcmp(emoji, "👍") == 0) return 0;
  if (strcmp(emoji, "❤️") == 0 || strcmp(emoji, "❤") == 0) return 1;
  if (strcmp(emoji, "😂") == 0) return 2;
  return -1;
}

static void fillReactionCounts(JsonObject reactions, const HistoryEntry &e) {
  if (e.reactThumbs) reactions["👍"] = e.reactThumbs;
  if (e.reactHeart)  reactions["❤️"] = e.reactHeart;
  if (e.reactLaugh)  reactions["😂"] = e.reactLaugh;
}

static bool hasReactions(const HistoryEntry &e) {
  return e.reactThumbs || e.reactHeart || e.reactLaugh;
}

static void fillMessageExtras(JsonObject item, const HistoryEntry &e) {
  if (e.replyName.length() > 0) {
    JsonObject reply = item["reply_to"].to<JsonObject>();
    reply["name"] = e.replyName;
    reply["text"] = e.replyText;
  }
  if (hasReactions(e)) {
    JsonObject reactions = item["reactions"].to<JsonObject>();
    fillReactionCounts(reactions, e);
  }
}

// Incremente le compteur d'une reaction sur le message ts.
static bool applyReaction(uint32_t ts, const char *emoji, uint32_t &outSeq) {
  int idx = reactionIndex(emoji);
  if (idx < 0) return false;
  for (size_t i = 0; i < historyCount; i++) {
    HistoryEntry &e = historyBuf[(historyOldest() + i) % MAX_HISTORY];
    if (e.ts != ts) continue;
    uint16_t *counter = (idx == 0) ? &e.reactThumbs
                       : (idx == 1) ? &e.reactHeart
                                    : &e.reactLaugh;
    if (*counter < REACTION_MAX_COUNT) (*counter)++;
    e.reactSeq = ++reactionSeq;
    outSeq = e.reactSeq;
    historyDirty = true;
    return true;
  }
  return false;
}

static void broadcastReaction(uint32_t ts, uint32_t rseq,
                              const HistoryEntry &e) {
  SmallJsonDoc out;
  out["type"] = "reaction_update";
  out["ts"]   = ts;
  out["rseq"] = rseq;
  JsonObject reactions = out["reactions"].to<JsonObject>();
  fillReactionCounts(reactions, e);
  String payload;
  serializeJson(out, payload);
  ws.textAll(payload);
}

static bool saveHistory() {
  File f = LittleFS.open(HISTORY_TMP, "w");
  if (!f) {
    logPrintln("[HIST] Cannot open history.tmp");
    return false;
  }

  f.print('[');
  bool first = true;
  for (size_t i = 0; i < historyCount; i++) {
    const HistoryEntry &e = historyBuf[(historyOldest() + i) % MAX_HISTORY];
    if (!first) f.print(',');
    first = false;

    SmallJsonDoc item;
    item["from"] = e.from;
    item["text"] = e.text;
    item["ts"]   = e.ts;
    fillMessageExtras(item.as<JsonObject>(), e);
    serializeJson(item, f);
  }
  f.print(']');
  f.flush();
  f.close();

  LittleFS.remove(HISTORY_FILE);
  if (!LittleFS.rename(HISTORY_TMP, HISTORY_FILE)) {
    logPrintln("[HIST] history.json rename failed");
    return false;
  }

  historyDirty = false;
  lastHistorySave = millis();
  logPrintf("[HIST] %u message(s) saved to history.json\n",
                (unsigned)historyCount);
  return true;
}

// Supprime le message correspondant au ts. 1 = ok, 0 = introuvable,
// -1 = suppression non autorisee (ni auteur ni admin).
static int deleteHistoryEntry(uint32_t seq, const char *pseudo, bool admin) {
  for (size_t i = 0; i < historyCount; i++) {
    size_t idx = (historyOldest() + i) % MAX_HISTORY;
    if (historyBuf[idx].seq != seq) continue;
    if (!admin && strcasecmp(historyBuf[idx].from.c_str(), pseudo) != 0) {
      return -1;
    }
    // Décale les entrées suivantes d'un cran vers l'arrière.
    for (size_t j = i; j + 1 < historyCount; j++) {
      size_t cur = (historyOldest() + j) % MAX_HISTORY;
      size_t nxt = (historyOldest() + j + 1) % MAX_HISTORY;
      historyBuf[cur].from = historyBuf[nxt].from;
      historyBuf[cur].text = historyBuf[nxt].text;
      historyBuf[cur].ts   = historyBuf[nxt].ts;
      historyBuf[cur].seq  = historyBuf[nxt].seq;
    }
    size_t last = (historyOldest() + historyCount - 1) % MAX_HISTORY;
    historyBuf[last].from = "";
    historyBuf[last].text = "";
    historyBuf[last].ts   = 0;
    historyBuf[last].seq  = 0;
    historyCount--;
    historyNext = (historyNext + MAX_HISTORY - 1) % MAX_HISTORY;
    historyDirty = true;
    saveHistory();
    return 1;
  }
  return 0;
}

static void loadHistory() {
  historyCount = 0;
  historyNext  = 0;
  historyDirty = false;

  if (!LittleFS.exists(HISTORY_FILE)) {
    logPrintln("[HIST] history.json missing, creating an empty array.");
    saveHistory();
    return;
  }

  File f = LittleFS.open(HISTORY_FILE, "r");
  if (!f) {
    logPrintln("[HIST] Cannot open history.json.");
    return;
  }

  HistoryJsonDoc doc;
  DeserializationError err = deserializeJson(doc, f);
  f.close();
  if (err) {
    logPrintf("[HIST] Invalid history.json: %s\n", err.c_str());
    return;
  }

  JsonArray arr = doc.as<JsonArray>();
  bool truncated = false;
  for (JsonObject o : arr) {
    if (historyCount >= historyLimit) { truncated = true; break; }
    addHistoryEntry(o["from"] | "", o["text"] | "", o["ts"] | 0);
    HistoryEntry &e =
        historyBuf[(historyNext + MAX_HISTORY - 1) % MAX_HISTORY];

    JsonObject reply = o["reply_to"].as<JsonObject>();
    if (!reply.isNull()) {
      e.replyName = (const char *)(reply["name"] | "");
      e.replyText = (const char *)(reply["text"] | "");
      if (e.replyText.length() > 120) e.replyText.remove(120);
    }

    JsonObject reactions = o["reactions"].as<JsonObject>();
    if (!reactions.isNull()) {
      e.reactThumbs = reactions["👍"] | 0;
      e.reactHeart  = reactions["❤️"] | 0;
      e.reactLaugh  = reactions["😂"] | 0;
    }
  }
  historyDirty = truncated;
  lastHistorySave = millis();
  logPrintf("[HIST] %u message(s) loaded from history.json (limit %u)\n",
                (unsigned)historyCount, (unsigned)historyLimit);
}

// Pagination : seuls les 20 derniers messages sont envoyes d'un coup, les
// precedents sont demandes via /api/chat/history?before_seq=...
static constexpr size_t HISTORY_PAGE = 20;

static void appendHistoryRange(JsonArray arr, size_t startIdx, size_t endIdx,
                               uint32_t *oldestSeq) {
  for (size_t i = startIdx; i < endIdx; i++) {
    const HistoryEntry &e = historyBuf[(historyOldest() + i) % MAX_HISTORY];
    JsonObject item = arr.add<JsonObject>();
    item["seq"]  = e.seq;
    item["from"] = e.from;
    item["text"] = e.text;
    item["ts"]   = e.ts;
    fillMessageExtras(item, e);
    if (*oldestSeq == 0) *oldestSeq = e.seq;
  }
}

static void sendHistory(AsyncWebSocketClient *client) {
  HistoryJsonDoc doc;
  doc["type"] = "history";
  JsonArray arr = doc["messages"].to<JsonArray>();

  size_t startIdx = historyCount > HISTORY_PAGE ? historyCount - HISTORY_PAGE : 0;
  uint32_t oldestSeq = 0;
  appendHistoryRange(arr, startIdx, historyCount, &oldestSeq);

  doc["has_more"]   = startIdx > 0;
  doc["oldest_seq"] = oldestSeq;

  String payload;
  serializeJson(doc, payload);
  client->text(payload);
}

// GET /api/chat/history?before_seq=N&limit=20
static void handleChatHistory(AsyncWebServerRequest *request) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  uint32_t beforeSeq = 0;
  if (request->hasParam("before_seq")) {
    beforeSeq = strtoul(request->getParam("before_seq")->value().c_str(),
                        nullptr, 10);
  }
  size_t limit = HISTORY_PAGE;
  if (request->hasParam("limit")) {
    long v = strtol(request->getParam("limit")->value().c_str(), nullptr, 10);
    if (v > 0 && v <= 50) limit = (size_t)v;
  }

  // endIdx = index juste apres le dernier message plus ancien que before_seq.
  size_t endIdx = historyCount;
  if (beforeSeq > 0) {
    while (endIdx > 0) {
      const HistoryEntry &e =
          historyBuf[(historyOldest() + endIdx - 1) % MAX_HISTORY];
      if (e.seq < beforeSeq) break;
      endIdx--;
    }
  }
  size_t startIdx = endIdx > limit ? endIdx - limit : 0;

  HistoryJsonDoc out;
  out["ok"] = true;
  JsonArray arr = out["messages"].to<JsonArray>();
  uint32_t oldestSeq = 0;
  appendHistoryRange(arr, startIdx, endIdx, &oldestSeq);
  out["has_more"]   = startIdx > 0;
  out["oldest_seq"] = oldestSeq;

  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

// ------------------------------------------------------------
//  Liste des utilisateurs (en ligne / hors ligne)
// ------------------------------------------------------------
static bool isPseudoOnline(const char *pseudo) {
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (wsUsers[i].active && strcasecmp(wsUsers[i].pseudo, pseudo) == 0) {
      return true;
    }
  }
  return false;
}

static bool isUserOnline(const char *pseudo) {
  if (isPseudoOnline(pseudo)) return true;
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (pollUsers[i].active && strcasecmp(pollUsers[i].pseudo, pseudo) == 0) {
      return true;
    }
  }
  return false;
}

// Met a jour l'état "en train d'écrire". Retourne true si l'état a changé.
static bool setTyping(const char *pseudo, bool typing) {
  uint32_t now = millis();
  int freeSlot = -1;
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (typingUsers[i].active && strcasecmp(typingUsers[i].pseudo, pseudo) == 0) {
      if (typing) {
        typingUsers[i].lastTyping = now;
        return false;
      }
      typingUsers[i].active = false;
      return true;
    }
    if (!typingUsers[i].active && freeSlot < 0) freeSlot = (int)i;
  }
  if (typing && freeSlot >= 0) {
    typingUsers[freeSlot].active     = true;
    typingUsers[freeSlot].lastTyping = now;
    strlcpy(typingUsers[freeSlot].pseudo, pseudo,
            sizeof(typingUsers[freeSlot].pseudo));
    return true;
  }
  return false;
}

// Pseudos en train d'écrire (fenêtre de 2,5 s).
static void fillTypingList(JsonArray arr) {
  uint32_t now = millis();
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (typingUsers[i].active &&
        (uint32_t)(now - typingUsers[i].lastTyping) < 2500UL) {
      arr.add(typingUsers[i].pseudo);
    }
  }
}

static void broadcastTyping(const char *pseudo, bool typing) {
  SmallJsonDoc out;
  out["type"]      = "typing";
  out["pseudo"]    = pseudo;
  out["is_typing"] = typing;
  String payload;
  serializeJson(out, payload);
  ws.textAll(payload);
}

// Messages supprimés récemment : permet aux clients polling de les retirer.
static constexpr size_t MAX_DELETED_SEQ = 32;
static uint32_t deletedSeq[MAX_DELETED_SEQ];
static size_t   deletedSeqCount = 0;
static size_t   deletedSeqNext  = 0;

static void rememberDeletedSeq(uint32_t seq) {
  if (deletedSeqCount < MAX_DELETED_SEQ) deletedSeqCount++;
  deletedSeq[deletedSeqNext] = seq;
  deletedSeqNext = (deletedSeqNext + 1) % MAX_DELETED_SEQ;
}

static void fillDeletedList(JsonArray arr) {
  for (size_t i = 0; i < deletedSeqCount; i++) {
    size_t idx =
        (deletedSeqNext + MAX_DELETED_SEQ - deletedSeqCount + i) % MAX_DELETED_SEQ;
    arr.add(deletedSeq[idx]);
  }
}

static void broadcastUsersList() {
  JsonDoc db;
  if (!loadDb(db)) return;

  SmallJsonDoc out;
  out["type"] = "users_list";
  JsonArray arr = out["users"].to<JsonArray>();

  for (JsonObject u : db["users"].as<JsonArray>()) {
    const char *pseudo = u["pseudo"] | "";
    if (!*pseudo) continue;
    JsonObject item = arr.add<JsonObject>();
    item["pseudo"]   = pseudo;
    item["is_admin"] = u["is_admin"] | false;
    item["online"]   = isUserOnline(pseudo);
  }

  String payload;
  serializeJson(out, payload);
  ws.textAll(payload);
}

// ------------------------------------------------------------
//  WebSocket : authentification + chat
// ------------------------------------------------------------
static WsUser *findWsUser(uint32_t clientId) {
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (wsUsers[i].active && wsUsers[i].clientId == clientId) return &wsUsers[i];
  }
  return nullptr;
}

static WsUser *addWsUser(uint32_t clientId, const char *pseudo) {
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (!wsUsers[i].active) {
      wsUsers[i].active   = true;
      wsUsers[i].clientId = clientId;
      strlcpy(wsUsers[i].pseudo, pseudo, sizeof(wsUsers[i].pseudo));
      return &wsUsers[i];
    }
  }
  return nullptr;
}

// ------------------------------------------------------------
//  Trolls cibles (flip / shake / fake_ban / rain)
//  Jamais sauvegardes dans l'historique.
// ------------------------------------------------------------
static bool validTrollEffect(const char *effect) {
  return strcmp(effect, "flip") == 0 || strcmp(effect, "shake") == 0 ||
         strcmp(effect, "fake_ban") == 0 || strcmp(effect, "rain") == 0;
}

static bool sendTrollWs(const char *target, const char *effect) {
  bool sent = false;
  char payload[128];
  snprintf(payload, sizeof(payload),
           "{\"type\":\"troll\",\"target\":\"%s\",\"effect\":\"%s\"}",
           target, effect);
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (wsUsers[i].active && strcasecmp(wsUsers[i].pseudo, target) == 0) {
      ws.text(wsUsers[i].clientId, payload);
      sent = true;
    }
  }
  return sent;
}

static bool queueTroll(const char *target, const char *effect) {
  for (size_t i = 0; i < sizeof(trollQueue) / sizeof(trollQueue[0]); i++) {
    if (!trollQueue[i].active) {
      trollQueue[i].active = true;
      strlcpy(trollQueue[i].target, target, sizeof(trollQueue[i].target));
      strlcpy(trollQueue[i].effect, effect, sizeof(trollQueue[i].effect));
      return true;
    }
  }
  return false;
}

static bool takeTroll(const char *pseudo, char *effectOut, size_t effectSize) {
  for (size_t i = 0; i < sizeof(trollQueue) / sizeof(trollQueue[0]); i++) {
    if (trollQueue[i].active &&
        strcasecmp(trollQueue[i].target, pseudo) == 0) {
      strlcpy(effectOut, trollQueue[i].effect, effectSize);
      trollQueue[i].active = false;
      return true;
    }
  }
  return false;
}

// ------------------------------------------------------------
//  Morpion : relais d'invitations et de coups entre deux joueurs.
//  L'ESP32 ne calcule rien, il transmet uniquement aux interesses.
// ------------------------------------------------------------
static constexpr uint32_t GAME_EVENT_TTL_MS = 120000;  // 2 minutes

static bool validGameId(const char *id) {
  size_t n = strlen(id);
  if (n < 1 || n > 24) return false;
  for (size_t i = 0; i < n; i++) {
    char c = id[i];
    if (!isalnum((unsigned char)c) && c != '-' && c != '_') return false;
  }
  return true;
}

static bool sendGameWs(const char *target, const char *payload) {
  bool sent = false;
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (wsUsers[i].active && strcasecmp(wsUsers[i].pseudo, target) == 0) {
      ws.text(wsUsers[i].clientId, payload);
      sent = true;
    }
  }
  return sent;
}

static bool validGameKind(const char *game) {
  return strcmp(game, "morpion") == 0 || strcmp(game, "echecs") == 0;
}

// Type de jeu tel qu'affiche par les clients : "morpion" ou "echec".
static const char *normalizeGameType(const char *game) {
  return (game && strcmp(game, "echecs") == 0) ? "echec" : "morpion";
}

// Etat transmis par le client : FEN d'echecs ou 9 cases "X/O/." du Morpion.
static bool validGameState(const char *state) {
  size_t n = strlen(state);
  if (n < 1 || n > 96) return false;
  for (size_t i = 0; i < n; i++) {
    char c = state[i];
    if (!(isalnum((unsigned char)c) || c == '/' || c == '-' ||
          c == '+' || c == ' ' || c == '.')) {
      return false;
    }
  }
  return true;
}

static const char CHESS_START_FEN[] =
    "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

static void expireActiveGames() {
  uint32_t now = millis();
  for (size_t i = 0; i < sizeof(activeGames) / sizeof(activeGames[0]); i++) {
    if (activeGames[i].active &&
        (uint32_t)(now - activeGames[i].updatedAt) > 10UL * 60UL * 1000UL) {
      activeGames[i].active = false;
    }
  }
}

static void fillActiveGames(JsonArray arr) {
  expireActiveGames();
  for (size_t i = 0; i < sizeof(activeGames) / sizeof(activeGames[0]); i++) {
    ActiveGame &g = activeGames[i];
    if (!g.active) continue;
    JsonObject o = arr.add<JsonObject>();
    o["game_id"] = g.id;
    o["game"]    = g.game;
    o["game_type"] = g.game_type;
    o["a"]       = g.a;
    o["b"]       = g.b;
    o["state"]   = g.state;
  }
}

static void broadcastSpectate() {
  SmallJsonDoc out;
  out["type"] = "game_spectate";
  JsonArray arr = out["spectate"].to<JsonArray>();
  fillActiveGames(arr);
  String payload;
  serializeJson(out, payload);
  ws.textAll(payload);
}

// Envoie l'etat des parties en cours a un seul client (a la connexion).
static void sendSpectateTo(AsyncWebSocketClient *client) {
  JsonDoc out;
  out["type"] = "game_spectate";
  JsonArray arr = out["spectate"].to<JsonArray>();
  fillActiveGames(arr);
  String payload;
  serializeJson(out, payload);
  client->text(payload);
}

static ActiveGame *findActiveGame(const char *id) {
  for (size_t i = 0; i < sizeof(activeGames) / sizeof(activeGames[0]); i++) {
    if (activeGames[i].active && strcmp(activeGames[i].id, id) == 0) {
      return &activeGames[i];
    }
  }
  return nullptr;
}

static void startActiveGame(const char *id, const char *game, const char *inviter,
                            const char *invitee) {
  expireActiveGames();
  ActiveGame *slot = findActiveGame(id);
  if (!slot) {
    for (size_t i = 0; i < sizeof(activeGames) / sizeof(activeGames[0]); i++) {
      if (!activeGames[i].active) { slot = &activeGames[i]; break; }
    }
  }
  if (!slot) return;  // 4 parties simultanees maximum
  slot->active   = true;
  slot->updatedAt = millis();
  slot->aOfflineSince = 0;
  slot->bOfflineSince = 0;
  strlcpy(slot->id, id, sizeof(slot->id));
  strlcpy(slot->game, game, sizeof(slot->game));
  strlcpy(slot->game_type, normalizeGameType(game), sizeof(slot->game_type));
  strlcpy(slot->a, inviter, sizeof(slot->a));
  strlcpy(slot->b, invitee, sizeof(slot->b));
  if (strcmp(game, "echecs") == 0) {
    strlcpy(slot->state, CHESS_START_FEN, sizeof(slot->state));
  } else {
    strlcpy(slot->state, ".........", sizeof(slot->state));
  }
}

static void updateActiveGame(const char *id, const char *state) {
  ActiveGame *g = findActiveGame(id);
  if (!g) return;
  if (state && *state) strlcpy(g->state, state, sizeof(g->state));
  g->updatedAt = millis();
}

static void endActiveGame(const char *id) {
  ActiveGame *g = findActiveGame(id);
  if (g) {
    g->active = false;
    g->aOfflineSince = 0;
    g->bOfflineSince = 0;
  }
}

static bool queueGame(const char *type, const char *game, const char *target,
                      const char *from, const char *gameId, int8_t index,
                      const char *mark, const char *move, const char *state,
                      const char *winner, const char *loser,
                      const char *reason) {
  uint32_t now = millis();
  for (size_t i = 0; i < sizeof(gameQueue) / sizeof(gameQueue[0]); i++) {
    if (gameQueue[i].active &&
        (uint32_t)(now - gameQueue[i].queuedAt) > GAME_EVENT_TTL_MS) {
      gameQueue[i].active = false;
    }
  }
  for (size_t i = 0; i < sizeof(gameQueue) / sizeof(gameQueue[0]); i++) {
    if (!gameQueue[i].active) {
      gameQueue[i].active   = true;
      gameQueue[i].queuedAt = now;
      gameQueue[i].index    = index;
      strlcpy(gameQueue[i].type, type, sizeof(gameQueue[i].type));
      strlcpy(gameQueue[i].game, game, sizeof(gameQueue[i].game));
      strlcpy(gameQueue[i].target, target, sizeof(gameQueue[i].target));
      strlcpy(gameQueue[i].from, from, sizeof(gameQueue[i].from));
      strlcpy(gameQueue[i].gameId, gameId, sizeof(gameQueue[i].gameId));
      strlcpy(gameQueue[i].mark, mark ? mark : "", sizeof(gameQueue[i].mark));
      strlcpy(gameQueue[i].move, move ? move : "", sizeof(gameQueue[i].move));
      strlcpy(gameQueue[i].state, state ? state : "", sizeof(gameQueue[i].state));
      strlcpy(gameQueue[i].winner, winner ? winner : "", sizeof(gameQueue[i].winner));
      strlcpy(gameQueue[i].loser, loser ? loser : "", sizeof(gameQueue[i].loser));
      strlcpy(gameQueue[i].reason, reason ? reason : "", sizeof(gameQueue[i].reason));
      return true;
    }
  }
  return false;
}

// Ajoute au plus 4 evenements en attente pour ce pseudo (clients polling).
static void takeGames(const char *pseudo, JsonArray out) {
  uint32_t now = millis();
  size_t count = 0;
  for (size_t i = 0; i < sizeof(gameQueue) / sizeof(gameQueue[0]); i++) {
    GameEvent &g = gameQueue[i];
    if (!g.active) continue;
    if ((uint32_t)(now - g.queuedAt) > GAME_EVENT_TTL_MS) {
      g.active = false;
      continue;
    }
    if (strcasecmp(g.target, pseudo) != 0) continue;
    if (count >= 4) break;
    JsonObject item = out.add<JsonObject>();
    item["type"]    = g.type;
    item["game"]    = g.game;
    item["game_type"] = normalizeGameType(g.game);
    item["from"]    = g.from;
    item["to"]      = g.target;
    item["game_id"] = g.gameId;
    if (strcmp(g.type, "game_move") == 0) {
      item["index"] = g.index;
      if (g.mark[0]) item["mark"] = g.mark;
    }
    if (g.move[0])  item["move"] = g.move;
    if (g.state[0]) item["state"] = g.state;
    if (strcmp(g.type, "game_end") == 0) {
      item["winner"] = g.winner;
      item["loser"]  = g.loser;
      item["reason"] = g.reason;
    }
    g.active = false;
    count++;
  }
}

// Construit et relaie un evenement de jeu ; renvoie true si livre en direct.
static bool relayGame(const char *type, const char *game, const char *target,
                      const char *from, const char *gameId, int8_t index,
                      const char *mark, const char *move, const char *state,
                      const char *winner, const char *loser,
                      const char *reason) {
  char payload[512];
  int len = snprintf(payload, sizeof(payload),
                     "{\"type\":\"%s\",\"from\":\"%s\",\"to\":\"%s\","
                     "\"game_id\":\"%s\",\"game\":\"%s\"",
                     type, from, target, gameId, game);
  if (len < 0 || (size_t)len >= sizeof(payload)) return false;
  if (strcmp(type, "game_move") == 0) {
    len += snprintf(payload + len, sizeof(payload) - len, ",\"index\":%d",
                    (int)index);
  }
  if (mark && mark[0]) {
    len += snprintf(payload + len, sizeof(payload) - len, ",\"mark\":\"%s\"", mark);
  }
  if (move && move[0]) {
    len += snprintf(payload + len, sizeof(payload) - len, ",\"move\":\"%s\"", move);
  }
  if (state && state[0]) {
    len += snprintf(payload + len, sizeof(payload) - len, ",\"state\":\"%s\"", state);
  }
  if (strcmp(type, "game_end") == 0) {
    len += snprintf(payload + len, sizeof(payload) - len,
                    ",\"game_type\":\"%s\",\"winner\":\"%s\","
                    "\"loser\":\"%s\",\"reason\":\"%s\"",
                    normalizeGameType(game), winner ? winner : "",
                    loser ? loser : "", reason ? reason : "victory");
  }
  if (len < 0 || (size_t)len >= sizeof(payload) - 2) return false;
  snprintf(payload + len, sizeof(payload) - len, "}");
  return sendGameWs(target, payload);
}

// Fin de partie autoritaire et idempotente : previent les DEUX joueurs (avec
// "from" = l'adversaire pour chacun), libere le slot spectateur et rediffuse
// la liste. Ne fait rien si la partie est deja terminee.
// Met a jour les statistiques de jeu persistantes des deux joueurs.
static void recordGameStats(const char *a, const char *b, const char *winner,
                            const char *reason) {
  if (!a || !a[0] || !b || !b[0]) return;
  JsonDoc db;
  if (!loadDb(db)) return;
  JsonArray users = db["users"].as<JsonArray>();
  bool changed = false;
  bool draw = (reason && strcmp(reason, "draw") == 0);
  for (JsonObject u : users) {
    const char *p = u["pseudo"] | "";
    if (!p[0]) continue;
    bool isA = strcasecmp(p, a) == 0;
    bool isB = strcasecmp(p, b) == 0;
    if (!isA && !isB) continue;
    u["g_games"] = (uint32_t)(u["g_games"] | 0) + 1;
    if (draw) {
      u["g_draws"] = (uint32_t)(u["g_draws"] | 0) + 1;
    } else if (winner && strcasecmp(p, winner) == 0) {
      u["g_wins"] = (uint32_t)(u["g_wins"] | 0) + 1;
    } else {
      u["g_losses"] = (uint32_t)(u["g_losses"] | 0) + 1;
    }
    changed = true;
  }
  if (changed) saveDb(db);
}

static void finishGame(ActiveGame *g, const char *winner, const char *loser,
                       const char *reason) {
  if (!g || !g->active) return;
  char id[25], game[10], a[21], b[21];
  strlcpy(id, g->id, sizeof(id));
  strlcpy(game, g->game, sizeof(game));
  strlcpy(a, g->a, sizeof(a));
  strlcpy(b, g->b, sizeof(b));
  g->active = false;
  g->aOfflineSince = 0;
  g->bOfflineSince = 0;

  const char *w = (winner && winner[0]) ? winner : "draw";
  const char *l = (loser && loser[0]) ? loser : "draw";
  const char *r = (reason && reason[0]) ? reason : "victory";

  // Le client filtre sur "from === adversaire" : on personnalise l'expediteur.
  recordGameStats(a, b, w, r);
  if (!relayGame("game_end", game, a, b, id, -1, nullptr, nullptr, nullptr,
                 w, l, r)) {
    queueGame("game_end", game, a, b, id, -1, nullptr, nullptr, nullptr,
              w, l, r);
  }
  if (!relayGame("game_end", game, b, a, id, -1, nullptr, nullptr, nullptr,
                 w, l, r)) {
    queueGame("game_end", game, b, a, id, -1, nullptr, nullptr, nullptr,
              w, l, r);
  }
  broadcastSpectate();
}

// Watchdog des parties : si un joueur disparait (WS ferme / plus de poll) ou
// si plus aucun coup n'est joue, la partie est cloturee proprement au lieu de
// rester "en cours" jusqu'a l'expiration du slot spectateur.
static void checkGamePresence() {
  uint32_t now = millis();
  for (size_t i = 0; i < sizeof(activeGames) / sizeof(activeGames[0]); i++) {
    ActiveGame &g = activeGames[i];
    if (!g.active) continue;

    if (isUserOnline(g.a)) {
      g.aOfflineSince = 0;
    } else if (g.aOfflineSince == 0) {
      g.aOfflineSince = now;
    }
    if (isUserOnline(g.b)) {
      g.bOfflineSince = 0;
    } else if (g.bOfflineSince == 0) {
      g.bOfflineSince = now;
    }

    // 12 s de grace : un simple rechargement de page ne doit pas perdre la partie.
    if (g.aOfflineSince &&
        (uint32_t)(now - g.aOfflineSince) > 12000UL) {
      logPrintf("[GAME] %s disappeared, aborting game %s.\n", g.a, g.id);
      finishGame(&g, g.b, g.a, "abandon");
      continue;
    }
    if (g.bOfflineSince &&
        (uint32_t)(now - g.bOfflineSince) > 12000UL) {
      logPrintf("[GAME] %s disappeared, aborting game %s.\n", g.b, g.id);
      finishGame(&g, g.a, g.b, "abandon");
      continue;
    }

    // 2 min sans aucun coup : match nul (joueurs toujours connectes).
    if ((uint32_t)(now - g.updatedAt) > 2UL * 60UL * 1000UL) {
      logPrintf("[GAME] Game %s inactive, closing.\n", g.id);
      finishGame(&g, "draw", "draw", "draw");
    }
  }
}

// Valide puis relaie (WebSocket direct ou file pour les clients polling).
static bool processGameEvent(const char *from, const char *type,
                             const char *to, const char *gameId,
                             const char *game, int index, const char *mark,
                             const char *move, const char *state,
                             const char *winner, const char *loser,
                             const char *reason, const char **errorOut) {
  *errorOut = nullptr;
  if (!validPseudo(to) || strcasecmp(to, from) == 0 || !validGameId(gameId)) {
    *errorOut = "Evenement de jeu invalide.";
    return false;
  }
  if (!game || !*game) game = "morpion";
  if (!validGameKind(game)) {
    *errorOut = "Invalid game type.";
    return false;
  }
  bool isInvite = (strcmp(type, "game_invite") == 0);
  bool isEnd    = (strcmp(type, "game_end") == 0);
  if (!isInvite && !isEnd && strcmp(type, "game_move") != 0) {
    *errorOut = "Type d'evenement invalide.";
    return false;
  }
  if (strcmp(type, "game_move") == 0) {
    if (index < -2 || index > 8) {
      *errorOut = "Coup invalide.";
      return false;
    }
    if (index >= 0 && strcmp(game, "morpion") == 0 &&
        (!mark || (strcmp(mark, "X") != 0 && strcmp(mark, "O") != 0))) {
      *errorOut = "Marque invalide.";
      return false;
    }
  } else {
    index = -1;
  }
  if (state && *state && !validGameState(state)) {
    *errorOut = "Etat de jeu invalide.";
    return false;
  }

  const char *markArg  = (mark && mark[0]) ? mark : nullptr;
  const char *moveArg  = (move && move[0]) ? move : nullptr;
  const char *stateArg = (state && state[0]) ? state : nullptr;
  int8_t idx = (int8_t)(isInvite || isEnd ? -1 : index);

  char endWinner[21] = "";
  char endLoser[21]  = "";
  char endReason[12] = "victory";
  char endGame[10];
  strlcpy(endGame, game, sizeof(endGame));

  // Registre des spectateurs (aucun calcul de regle, simple memoire).
  if (isEnd) {
    ActiveGame *ag = findActiveGame(gameId);
    if (ag) strlcpy(endGame, ag->game, sizeof(endGame));

    const char *w = (winner && winner[0]) ? winner : "";
    const char *l = (loser && loser[0]) ? loser : "";
    const char *r = (reason && reason[0]) ? reason : "victory";
    if (strcmp(r, "victory") != 0 && strcmp(r, "draw") != 0 &&
        strcmp(r, "abandon") != 0) {
      *errorOut = "Raison de fin invalide.";
      return false;
    }
    strlcpy(endReason, r, sizeof(endReason));
    if (strcmp(r, "draw") == 0) {
      strlcpy(endWinner, "draw", sizeof(endWinner));
      strlcpy(endLoser, "draw", sizeof(endLoser));
    } else if (strcmp(r, "abandon") == 0) {
      // L'emetteur est le joueur qui abandonne.
      strlcpy(endWinner, to, sizeof(endWinner));
      strlcpy(endLoser, from, sizeof(endLoser));
    } else {
      if (!w[0]) w = from;
      if (!l[0]) l = to;
      bool pairOk;
      if (ag) {
        pairOk = (strcasecmp(w, ag->a) == 0 && strcasecmp(l, ag->b) == 0) ||
                 (strcasecmp(w, ag->b) == 0 && strcasecmp(l, ag->a) == 0);
      } else {
        pairOk = (strcasecmp(w, from) == 0 && strcasecmp(l, to) == 0) ||
                 (strcasecmp(w, to) == 0 && strcasecmp(l, from) == 0);
      }
      if (!validPseudo(w) || !validPseudo(l) ||
          strcasecmp(w, l) == 0 || !pairOk) {
        *errorOut = "Gagnant/perdant invalide.";
        return false;
      }
      strlcpy(endWinner, w, sizeof(endWinner));
      strlcpy(endLoser, l, sizeof(endLoser));
    }
    // Fin autoritaire : on previent les deux joueurs et on libere la partie.
    if (ag) {
      finishGame(ag, endWinner, endLoser, endReason);
      return true;
    }
    // Partie deja cloturee (watchdog, doublon) : simple relais vers 'to'.
  } else if (strcmp(type, "game_move") == 0) {
    if (index == -1) {
      startActiveGame(gameId, game, to, from);
    } else if (index == -2) {
      endActiveGame(gameId);
    } else {
      updateActiveGame(gameId, stateArg);
    }
  }

  const char *relayKind = isEnd ? endGame : game;
  if (!relayGame(type, relayKind, to, from, gameId, idx, markArg, moveArg,
                 stateArg, isEnd ? endWinner : nullptr,
                 isEnd ? endLoser : nullptr,
                 isEnd ? endReason : nullptr)) {
    if (!queueGame(type, relayKind, to, from, gameId, idx, markArg, moveArg,
                   stateArg, isEnd ? endWinner : nullptr,
                   isEnd ? endLoser : nullptr,
                   isEnd ? endReason : nullptr)) {
      *errorOut = "File de jeu pleine.";
      return false;
    }
  }
  if (!isInvite) broadcastSpectate();
  return true;
}

static void touchPollUser(const char *pseudo) {
  uint32_t now = millis();
  PollUser *slot = nullptr;
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (pollUsers[i].active &&
        strcasecmp(pollUsers[i].pseudo, pseudo) == 0) {
      pollUsers[i].lastSeen = now;
      return;
    }
    if (!pollUsers[i].active && !slot) slot = &pollUsers[i];
  }
  if (slot) {
    slot->active   = true;
    slot->lastSeen = now;
    strlcpy(slot->pseudo, pseudo, sizeof(slot->pseudo));
    // Previent les clients WebSocket qu'un utilisateur en polling est en ligne.
    broadcastUsersList();
  }
}

static void expirePollUsers() {
  uint32_t now = millis();
  bool changed = false;
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (pollUsers[i].active && (uint32_t)(now - pollUsers[i].lastSeen) > 8000UL) {
      pollUsers[i].active = false;
      changed = true;
    }
  }
  if (changed) broadcastUsersList();
}

static void fillOnlineList(SmallJsonDoc &doc) {
  JsonArray online = doc["online"].to<JsonArray>();
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (wsUsers[i].active) online.add(wsUsers[i].pseudo);
  }
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (pollUsers[i].active && !isPseudoOnline(pollUsers[i].pseudo)) {
      online.add(pollUsers[i].pseudo);
    }
  }
}

static void broadcastPresence(const char *type, const char *pseudo) {
  SmallJsonDoc out;
  out["type"] = type;
  if (pseudo && *pseudo) out["pseudo"] = pseudo;
  fillOnlineList(out);

  String payload;
  serializeJson(out, payload);
  ws.textAll(payload);
}

static void sendWsAuthError(AsyncWebSocketClient *client, const char *message) {
  SmallJsonDoc out;
  out["type"]    = "auth_error";
  out["message"] = message;
  String payload;
  serializeJson(out, payload);
  client->text(payload);
}

static bool sanitizeMessage(const char *in, char *out, size_t outSize) {
  size_t n = strlen(in);
  if (n == 0 || n > MAX_MSG_BYTES || n + 1 > outSize) return false;

  size_t j = 0;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)in[i];
    if (c < 0x20 && c != '\n' && c != '\t') continue;
    out[j++] = (char)c;
  }
  out[j] = '\0';
  trimInPlace(out);
  return strlen(out) > 0;
}

static void handleWsAuth(AsyncWebSocketClient *client, const char *token) {
  Session *session = findSession(token);
  if (!session) {
    sendWsAuthError(client, "Invalid or expired session.");
    return;
  }

  bool isNew = false;
  WsUser *user = findWsUser(client->id());
  if (!user) {
    user = addWsUser(client->id(), session->pseudo);
    if (!user) {
      sendWsAuthError(client, "Trop de connexions simultanees.");
      return;
    }
    isNew = true;
  } else if (strcmp(user->pseudo, session->pseudo) == 0) {
    // Deja authentifie (le client repond a auth_required apres son auth
    // spontane) : ne pas renvoyer un second message de bienvenue.
    return;
  } else {
    strlcpy(user->pseudo, session->pseudo, sizeof(user->pseudo));
  }
  user->isAdmin = session->isAdmin;

  SmallJsonDoc out;
  out["type"]     = "welcome";
  out["pseudo"]   = user->pseudo;
  out["is_admin"] = session->isAdmin;
  out["server_time"] = (uint32_t)time(nullptr);
  fillOnlineList(out);

  String payload;
  serializeJson(out, payload);
  client->text(payload);

  logPrintf("[WS] %s authenticated (client #%u)\n", user->pseudo, client->id());

  // Historique (jusqu'a la limite courante), puis etat de tous les comptes.
  sendHistory(client);
  sendSpectateTo(client);
  if (isNew) broadcastPresence("user_online", user->pseudo);
  broadcastUsersList();
}

static void handleWsText(AsyncWebSocketClient *client, const uint8_t *data, size_t len) {
  if (len > SMALL_JSON_CAPACITY) {
    client->text("{\"type\":\"error\",\"message\":\"Message too large.\"}");
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, data, len)) {
    client->text("{\"type\":\"error\",\"message\":\"Invalid JSON.\"}");
    return;
  }

  const char *type = input["type"] | "";

  if (strcmp(type, "auth") == 0) {
    handleWsAuth(client, input["token"] | "");
    return;
  }

  WsUser *user = findWsUser(client->id());
  if (!user) {
    client->text("{\"type\":\"auth_required\"}");
    return;
  }

  if (strcmp(type, "admin_restart") == 0) {
    if (user->isAdmin) {
      ws.textAll("{\"type\":\"info\",\"msg\":\"Redemarrage du serveur...\"}");
      delay(1000);
      ESP.restart();
    }
    return;
  }

  if (strcmp(type, "typing") == 0) {
    bool isTyping = input["is_typing"] | false;
    setTyping(user->pseudo, isTyping);
    broadcastTyping(user->pseudo, isTyping);
    return;
  }

  if (strcmp(type, "delete_message") == 0) {
    uint32_t seq = input["seq"] | 0;
    if (seq == 0) {
      client->text("{\"type\":\"error\",\"message\":\"Invalid message.\"}");
      return;
    }
    int result = deleteHistoryEntry(seq, user->pseudo, user->isAdmin);
    if (result == 1) {
      rememberDeletedSeq(seq);
      char payload[96];
      snprintf(payload, sizeof(payload),
               "{\"type\":\"message_deleted\",\"seq\":%u}", (unsigned)seq);
      ws.textAll(payload);
    } else if (result == -1) {
      client->text("{\"type\":\"error\",\"message\":\"Deletion not allowed.\"}");
    }
    return;
  }

  if (strcmp(type, "reaction") == 0) {
    uint32_t ts = input["ts"] | 0;
    const char *emoji = input["emoji"] | "";
    if (ts == 0 || reactionIndex(emoji) < 0) {
      client->text("{\"type\":\"error\",\"message\":\"Invalid reaction.\"}");
      return;
    }
    uint32_t rseq = 0;
    if (!applyReaction(ts, emoji, rseq)) {
      client->text("{\"type\":\"error\",\"message\":\"Message not found.\"}");
      return;
    }
    for (size_t i = 0; i < historyCount; i++) {
      const HistoryEntry &e = historyBuf[(historyOldest() + i) % MAX_HISTORY];
      if (e.ts == ts) {
        broadcastReaction(ts, rseq, e);
        break;
      }
    }
    return;
  }

  if (strcmp(type, "game_invite") == 0 || strcmp(type, "game_move") == 0 ||
      strcmp(type, "game_end") == 0) {
    bool isInvite   = (strcmp(type, "game_invite") == 0);
    const char *to  = input["to"] | "";
    const char *gid = input["game_id"] | "";
    const char *game = input["game"] | "morpion";
    const char *mark = input["mark"] | "";
    const char *move = input["move"] | "";
    const char *state = input["state"] | "";
    const char *winner = input["winner"] | "";
    const char *loser = input["loser"] | "";
    const char *reason = input["reason"] | "";
    int idx = isInvite ? -1 : (input["index"] | -99);
    const char *error = nullptr;
    if (!processGameEvent(user->pseudo, type, to, gid, game, idx,
                          mark[0] ? mark : nullptr,
                          move[0] ? move : nullptr,
                          state[0] ? state : nullptr,
                          winner[0] ? winner : nullptr,
                          loser[0] ? loser : nullptr,
                          reason[0] ? reason : nullptr, &error)) {
      char payload[128];
      snprintf(payload, sizeof(payload),
               "{\"type\":\"error\",\"message\":\"%s\"}", error);
      client->text(payload);
    }
    return;
  }

  if (strcmp(type, "message") == 0) {
    char text[MAX_MSG_BYTES + 1];
    if (!sanitizeMessage(input["text"] | "", text, sizeof(text))) {
      client->text("{\"type\":\"error\",\"message\":\"Empty or too long message.\"}");
      return;
    }

    // Citation de reponse eventuelle.
    char replyName[21] = "";
    char replyText[121] = "";
    JsonObject reply = input["reply_to"].as<JsonObject>();
    if (!reply.isNull()) {
      const char *rn = reply["name"] | "";
      const char *rt = reply["text"] | "";
      char cleanReply[161];
      if (validPseudo(rn) && sanitizeMessage(rt, cleanReply, sizeof(cleanReply))) {
        strlcpy(replyName, rn, sizeof(replyName));
        strlcpy(replyText, cleanReply, sizeof(replyText));
      }
    }

    SmallJsonDoc out;
    uint32_t ts = (uint32_t)time(nullptr);
    out["type"] = "message";
    out["from"] = user->pseudo;
    out["text"] = text;
    out["ts"]   = ts;
    if (replyName[0] != '\0') {
      JsonObject quote = out["reply_to"].to<JsonObject>();
      quote["name"] = replyName;
      quote["text"] = replyText;
    }

    String payload;
    serializeJson(out, payload);
    ws.textAll(payload);

    // Ajout en RAM seulement ; l'ecriture LittleFS est differee.
    addHistoryEntry(user->pseudo, text, ts,
                    replyName[0] ? replyName : nullptr,
                    replyName[0] ? replyText : nullptr);
  }
}

// ------------------------------------------------------------
//  Repli HTTP polling (pour les tunnels qui ne relayent pas le WS)
// ------------------------------------------------------------
static void handleChatPoll(AsyncWebServerRequest *request) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  uint32_t since = 0;
  if (request->hasParam("since")) {
    since = strtoul(request->getParam("since")->value().c_str(), nullptr, 10);
  }
  uint32_t rsince = 0;
  if (request->hasParam("rsince")) {
    rsince = strtoul(request->getParam("rsince")->value().c_str(), nullptr, 10);
  }
  touchPollUser(session->pseudo);

  HistoryJsonDoc out;
  out["ok"]       = true;
  out["pseudo"]   = session->pseudo;
  out["is_admin"] = session->isAdmin;
  out["server_time"] = (uint32_t)time(nullptr);
  out["seq"]      = historySeq;
  out["rseq"]     = reactionSeq;

  JsonArray online = out["online"].to<JsonArray>();
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (wsUsers[i].active) online.add(wsUsers[i].pseudo);
  }
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (pollUsers[i].active && !isPseudoOnline(pollUsers[i].pseudo)) {
      online.add(pollUsers[i].pseudo);
    }
  }

  // Tous les comptes inscrits : permet aux clients polling d'afficher les
  // utilisateurs hors ligne (pas seulement ceux qui ont deja ete vus).
  JsonArray users = out["users"].to<JsonArray>();
  JsonDoc db;
  if (loadDb(db)) {
    for (JsonObject u : db["users"].as<JsonArray>()) {
      const char *pseudo = u["pseudo"] | "";
      if (!*pseudo) continue;
      JsonObject item = users.add<JsonObject>();
      item["pseudo"]   = pseudo;
      item["is_admin"] = u["is_admin"] | false;
      item["online"]   = isUserOnline(pseudo);
    }
  }

  JsonArray typing = out["typing"].to<JsonArray>();
  fillTypingList(typing);
  JsonArray deleted = out["deleted"].to<JsonArray>();
  fillDeletedList(deleted);

  // Trolls cibles en attente pour ce pseudo (jamais ajoutes a l'historique).
  JsonArray trolls = out["trolls"].to<JsonArray>();
  char trollEffect[16];
  while (trolls.size() < 3 &&
         takeTroll(session->pseudo, trollEffect, sizeof(trollEffect))) {
    JsonObject item = trolls.add<JsonObject>();
    item["effect"] = trollEffect;
  }

  // Invitations / coups de Morpion ou d'echecs en attente pour ce pseudo.
  JsonArray games = out["games"].to<JsonArray>();
  takeGames(session->pseudo, games);

  // Parties en cours (bandeau spectateur, lecture seule).
  JsonArray spectate = out["spectate"].to<JsonArray>();
  fillActiveGames(spectate);

  // Reactions modifiees depuis le dernier poll (synchronisation des compteurs).
  JsonArray reactionUpdates = out["reaction_updates"].to<JsonArray>();
  for (size_t i = 0; i < historyCount; i++) {
    const HistoryEntry &e = historyBuf[(historyOldest() + i) % MAX_HISTORY];
    if (e.reactSeq == 0 || e.reactSeq <= rsince) continue;
    JsonObject item = reactionUpdates.add<JsonObject>();
    item["ts"]     = e.ts;
    item["rseq"]   = e.reactSeq;
    JsonObject reactions = item["reactions"].to<JsonObject>();
    fillReactionCounts(reactions, e);
  }

  // Troncature anti-DoS : seuls les 20 derniers messages sont renvoyes.
  // Les plus anciens sont charges via /api/chat/history?before_seq=...
  JsonArray msgs = out["messages"].to<JsonArray>();
  size_t startIdx = historyCount > HISTORY_PAGE ? historyCount - HISTORY_PAGE : 0;
  uint32_t oldestPollSeq = 0;
  for (size_t i = startIdx; i < historyCount; i++) {
    const HistoryEntry &e = historyBuf[(historyOldest() + i) % MAX_HISTORY];
    if (e.seq <= since) continue;
    JsonObject item = msgs.add<JsonObject>();
    item["seq"]  = e.seq;
    item["from"] = e.from;
    item["text"] = e.text;
    item["ts"]   = e.ts;
    fillMessageExtras(item, e);
    if (oldestPollSeq == 0) oldestPollSeq = e.seq;
  }
  out["has_more"]   = historyCount > HISTORY_PAGE;
  out["oldest_seq"] = oldestPollSeq;

  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

// POST /api/chat/game : meme relais que le WebSocket, pour les clients
// qui passent par le tunnel HTTP (polling).
static void handleChatGame(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  const char *type = input["type"] | "";
  if (strcmp(type, "game_invite") != 0 && strcmp(type, "game_move") != 0 &&
      strcmp(type, "game_end") != 0) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid game type.\"}");
    return;
  }

  bool isInvite    = (strcmp(type, "game_invite") == 0);
  const char *to   = input["to"] | "";
  const char *gid  = input["game_id"] | "";
  const char *game = input["game"] | "morpion";
  const char *mark = input["mark"] | "";
  const char *move = input["move"] | "";
  const char *state = input["state"] | "";
  const char *winner = input["winner"] | "";
  const char *loser = input["loser"] | "";
  const char *reason = input["reason"] | "";
  int idx = isInvite ? -1 : (input["index"] | -99);

  const char *error = nullptr;
  if (!processGameEvent(session->pseudo, type, to, gid, game, idx,
                        mark[0] ? mark : nullptr,
                        move[0] ? move : nullptr,
                        state[0] ? state : nullptr,
                        winner[0] ? winner : nullptr,
                        loser[0] ? loser : nullptr,
                        reason[0] ? reason : nullptr, &error)) {
    char payload[128];
    snprintf(payload, sizeof(payload),
             "{\"ok\":false,\"message\":\"%s\"}", error);
    sendJson(request, 400, payload);
    return;
  }
  sendJson(request, 200, "{\"ok\":true}");
}

static void handleChatSend(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  char text[MAX_MSG_BYTES + 1];
  if (!sanitizeMessage(input["text"] | "", text, sizeof(text))) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Empty or too long message.\"}");
    return;
  }

  // Citation de reponse eventuelle.
  char replyName[21] = "";
  char replyText[121] = "";
  JsonObject reply = input["reply_to"].as<JsonObject>();
  if (!reply.isNull()) {
    const char *rn = reply["name"] | "";
    const char *rt = reply["text"] | "";
    char cleanReply[161];
    if (validPseudo(rn) && sanitizeMessage(rt, cleanReply, sizeof(cleanReply))) {
      strlcpy(replyName, rn, sizeof(replyName));
      strlcpy(replyText, cleanReply, sizeof(replyText));
    }
  }

  SmallJsonDoc out;
  uint32_t ts = (uint32_t)time(nullptr);
  out["type"] = "message";
  out["from"] = session->pseudo;
  out["text"] = text;
  out["ts"]   = ts;
  if (replyName[0] != '\0') {
    JsonObject quote = out["reply_to"].to<JsonObject>();
    quote["name"] = replyName;
    quote["text"] = replyText;
  }

  String payload;
  serializeJson(out, payload);
  ws.textAll(payload);
  addHistoryEntry(session->pseudo, text, ts,
                  replyName[0] ? replyName : nullptr,
                  replyName[0] ? replyText : nullptr);

  char resp[64];
  snprintf(resp, sizeof(resp), "{\"ok\":true,\"seq\":%u,\"ts\":%u}",
           (unsigned)historySeq, (unsigned)ts);
  sendJson(request, 200, resp);
}

static void handleChatTyping(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  bool isTyping = input["is_typing"] | false;
  setTyping(session->pseudo, isTyping);
  broadcastTyping(session->pseudo, isTyping);
  sendJson(request, 200, "{\"ok\":true}");
}

static void handleChatDelete(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  uint32_t seq = input["seq"] | 0;
  if (seq == 0) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid message.\"}");
    return;
  }

  int result = deleteHistoryEntry(seq, session->pseudo, session->isAdmin);
  if (result == 1) {
    rememberDeletedSeq(seq);
    char payload[96];
    snprintf(payload, sizeof(payload),
             "{\"type\":\"message_deleted\",\"seq\":%u}", (unsigned)seq);
    ws.textAll(payload);
    sendJson(request, 200, "{\"ok\":true}");
  } else if (result == -1) {
    sendJson(request, 403,
             "{\"ok\":false,\"message\":\"Deletion not allowed.\"}");
  } else {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Message not found.\"}");
  }
}

static void handleChatReaction(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  uint32_t ts = input["ts"] | 0;
  const char *emoji = input["emoji"] | "";
  if (ts == 0 || reactionIndex(emoji) < 0) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid reaction.\"}");
    return;
  }

  uint32_t rseq = 0;
  if (!applyReaction(ts, emoji, rseq)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Message not found.\"}");
    return;
  }

  for (size_t i = 0; i < historyCount; i++) {
    const HistoryEntry &e = historyBuf[(historyOldest() + i) % MAX_HISTORY];
    if (e.ts == ts) {
      broadcastReaction(ts, rseq, e);
      break;
    }
  }
  sendJson(request, 200, "{\"ok\":true}");
}

static void handleAdminRestart(AsyncWebServerRequest *request) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }
  sendJson(request, 200, "{\"ok\":true,\"message\":\"Restarting...\"}");
  ws.textAll("{\"type\":\"info\",\"msg\":\"Redemarrage du serveur...\"}");
  delay(1000);
  ESP.restart();
}

static void handleAdminAdd(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  const char *pseudo = input["pseudo"] | "";
  if (!validPseudo(pseudo)) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Invalid username (3-20 characters).\"}");
    return;
  }

  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Database unreadable.\"}");
    return;
  }

  JsonObject user = findUser(db["users"].as<JsonArray>(), pseudo);
  if (!user) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Account not found.\"}");
    return;
  }

  bool already = user["is_admin"] | false;
  if (!already) {
    user["is_admin"] = true;
    if (!saveDb(db)) {
      sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot write.\"}");
      return;
    }
  }

  // Prise d'effet immediate : sessions HTTP et connexions WebSocket ouvertes.
  for (size_t i = 0; i < MAX_SESSIONS; i++) {
    if (sessions[i].used && strcasecmp(sessions[i].pseudo, pseudo) == 0) {
      sessions[i].isAdmin = true;
    }
  }
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (wsUsers[i].active && strcasecmp(wsUsers[i].pseudo, pseudo) == 0) {
      wsUsers[i].isAdmin = true;
    }
  }

  broadcastUsersList();

  char resp[128];
  snprintf(resp, sizeof(resp),
           "{\"ok\":true,\"pseudo\":\"%s\",\"already_admin\":%s}",
           (const char *)(user["pseudo"] | pseudo),
           already ? "true" : "false");
  sendJson(request, 200, resp);
  logPrintf("[ADMIN] %s promoted to admin by %s\n",
                pseudo, session->pseudo);
}

// Suppression d'un compte depuis la console admin graphique.
static void handleAdminDelete(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  const char *pseudo = input["pseudo"] | "";
  if (!validPseudo(pseudo)) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Invalid username (3-20 characters).\"}");
    return;
  }
  if (strcasecmp(pseudo, session->pseudo) == 0) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"You cannot delete your own account.\"}");
    return;
  }

  serialDeleteAccount(pseudo);
  sendJson(request, 200, "{\"ok\":true,\"message\":\"Account deleted.\"}");
}

// Liste des comptes pour la gestion graphique admin.
static void handleAdminUsers(AsyncWebServerRequest *request) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  JsonDoc db;
  if (!loadDb(db)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Database unreadable.\"}");
    return;
  }

  SmallJsonDoc out;
  out["ok"] = true;
  out["message_limit"] = (unsigned)historyLimit;
  JsonArray arr = out["users"].to<JsonArray>();
  for (JsonObject u : db["users"].as<JsonArray>()) {
    const char *pseudo = u["pseudo"] | "";
    if (!*pseudo) continue;
    JsonObject item = arr.add<JsonObject>();
    item["pseudo"]   = pseudo;
    item["is_admin"] = u["is_admin"] | false;
    item["online"]   = isUserOnline(pseudo);
  }

  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

static void onWsEvent(AsyncWebSocket *srv, AsyncWebSocketClient *client,
                      AwsEventType type, void *arg, uint8_t *data, size_t len) {
  (void)srv;

  switch (type) {
    case WS_EVT_CONNECT:
      logPrintf("[WS] Client #%u connected (%s)\n",
                    client->id(), client->remoteIP().toString().c_str());
      client->text("{\"type\":\"auth_required\"}");
      break;

    case WS_EVT_DISCONNECT: {
      WsUser *user = findWsUser(client->id());
      if (user) {
        char pseudo[21];
        strlcpy(pseudo, user->pseudo, sizeof(pseudo));
        user->active = false;
        user->clientId = 0;
        logPrintf("[WS] %s disconnected\n", pseudo);
        if (setTyping(pseudo, false)) broadcastTyping(pseudo, false);
        broadcastPresence("user_offline", pseudo);
        broadcastUsersList();
        if (historyDirty) saveHistory();
      }
      break;
    }

    case WS_EVT_DATA: {
      AwsFrameInfo *info = (AwsFrameInfo *)arg;
      if (info->final && info->index == 0 && info->len == len &&
          info->opcode == WS_TEXT) {
        handleWsText(client, data, len);
      }
      break;
    }

    case WS_EVT_PONG:
      break;

    case WS_EVT_ERROR:
      logPrintf("[WS] Client #%u error (code %u)\n",
                    client->id(), *((uint16_t *)arg));
      break;
  }
}

// ------------------------------------------------------------
//  LittleFS
// ------------------------------------------------------------
static bool usersFileValid() {
  // Fichier absent : base vide, ce n'est pas une corruption.
  if (!LittleFS.exists(USERS_FILE)) return true;

  File f = LittleFS.open(USERS_FILE, "r");
  if (!f) return false;

  JsonDoc db;
  DeserializationError err = deserializeJson(db, f);
  f.close();
  if (err) return false;
  if (!db["users"].is<JsonArray>()) return false;
  return true;
}

static bool initLittleFS() {
  bool mounted = LittleFS.begin(false);
  if (mounted) {
    logPrintln("[FS] LittleFS mounted.");
  } else {
    logPrintln("[FS] Mount failed, formatting partition...");
    logPrintln("[FS] WARNING: this format erases users.json and all messages.");
    if (!LittleFS.begin(true)) {
      logPrintln("[FS] ERROR: LittleFS format failed.");
      return false;
    }
    logPrintln("[FS] LittleFS formatted and mounted.");
  }

  // Verifie users.json 3 fois : si la lecture echoue a chaque tentative,
  // la partition est formatee automatiquement.
  for (int attempt = 1; attempt <= 3; attempt++) {
    if (usersFileValid()) return true;
    logPrintf("[FS] users.json unreadable (attempt %d/3).\n", attempt);
    delay(150);
  }

  logPrintln("[FS] users.json corrupted 3 times: formatting LittleFS automatically...");
  LittleFS.format();
  if (!LittleFS.begin(false)) {
    LittleFS.begin(true);
  }
  logPrintln("[FS] LittleFS formatted automatically.");
  return true;
}

// ------------------------------------------------------------
//  Arborescence /comptes, /data, /fichiers + migration des anciens fichiers
// ------------------------------------------------------------
static bool copyFile(const char *from, const char *to) {
  File src = LittleFS.open(from, "r");
  if (!src) return false;
  File dst = LittleFS.open(to, "w");
  if (!dst) {
    src.close();
    return false;
  }
  uint8_t buf[512];
  bool ok = true;
  while (src.available()) {
    size_t n = src.read(buf, sizeof(buf));
    if (n == 0) break;
    if (dst.write(buf, n) != n) {
      ok = false;
      break;
    }
  }
  dst.flush();
  dst.close();
  src.close();
  if (!ok) LittleFS.remove(to);
  return ok;
}

static void migrateFile(const char *from, const char *to, const char *label) {
  if (!LittleFS.exists(from)) return;
  if (LittleFS.exists(to)) return;  // le nouvel emplacement est prioritaire

  bool ok = LittleFS.rename(from, to);
  if (!ok) ok = copyFile(from, to);
  if (ok) {
    if (LittleFS.exists(from)) LittleFS.remove(from);
    logPrintf("[FS] %s migrated to %s\n", label, to);
  } else {
    logPrintf("[FS] Migration failed: %s to %s\n", label, to);
  }
}

static void initStorageLayout() {
  if (!LittleFS.exists(COMPTES_DIR)) LittleFS.mkdir(COMPTES_DIR);
  if (!LittleFS.exists(HIST_DIR)) LittleFS.mkdir(HIST_DIR);
  if (!LittleFS.exists(FILES_DIR)) LittleFS.mkdir(FILES_DIR);
  if (!LittleFS.exists(DOCS_DIR)) LittleFS.mkdir(DOCS_DIR);

  migrateFile(LEGACY_USERS_FILE, USERS_FILE, "users.json");
  migrateFile(LEGACY_HISTORY_FILE, HISTORY_FILE, "history.json");

  // Restes d'ecritures atomiques interrompues des anciens emplacements.
  LittleFS.remove(LEGACY_USERS_TMP);
  LittleFS.remove(LEGACY_USERS_BAK);
  LittleFS.remove(LEGACY_HISTORY_TMP);

  logPrintln("[FS] Directory tree /comptes, /data, /fichiers ready.");
}

static void ensureUsersFile() {
  if (LittleFS.exists(USERS_FILE)) return;
  File f = LittleFS.open(USERS_FILE, FILE_WRITE);
  if (!f) {
    logPrintln("[FS] Cannot create users.json");
    return;
  }
  f.print(USERS_SEED);
  f.close();
  logPrintln("[FS] users.json initialized (empty database).");
}

// ------------------------------------------------------------
//  Reglages persistants (/data/settings.json)
// ------------------------------------------------------------
static bool saveSettings() {
  if (!LittleFS.exists(SETTINGS_DIR)) LittleFS.mkdir(SETTINGS_DIR);

  File f = LittleFS.open(SETTINGS_TMP, "w");
  if (!f) {
    logPrintln("[SET] Cannot open settings.tmp");
    return false;
  }

  SmallJsonDoc doc;
  doc["message_limit"] = (unsigned)historyLimit;
  size_t written = serializeJson(doc, f);
  f.flush();
  f.close();

  if (written == 0) {
    LittleFS.remove(SETTINGS_TMP);
    return false;
  }

  if (LittleFS.exists(SETTINGS_FILE)) LittleFS.remove(SETTINGS_FILE);
  if (!LittleFS.rename(SETTINGS_TMP, SETTINGS_FILE)) {
    logPrintln("[SET] settings.json rename failed");
    return false;
  }

  logPrintf("[SET] History limit saved: %u\n",
                (unsigned)historyLimit);
  return true;
}

static void loadSettings() {
  if (!LittleFS.exists(SETTINGS_FILE)) {
    logPrintln("[SET] settings.json missing, creating with default limit.");
    saveSettings();
    return;
  }

  File f = LittleFS.open(SETTINGS_FILE, "r");
  if (!f) {
    logPrintln("[SET] Cannot open settings.json.");
    return;
  }

  SmallJsonDoc doc;
  DeserializationError err = deserializeJson(doc, f);
  f.close();
  if (err) {
    logPrintf("[SET] Invalid settings.json: %s\n", err.c_str());
    return;
  }

  long value = doc["message_limit"] | (long)historyLimit;
  if (value < 50) value = 50;
  if (value > 200) value = 200;
  historyLimit = (size_t)value;
  logPrintf("[SET] History limit loaded: %u\n", (unsigned)historyLimit);
}


// ------------------------------------------------------------
//  Wi-Fi / DuckDNS
// ------------------------------------------------------------
// ------------------------------------------------------------
//  Configuration: defaults, LittleFS load/save, serial wizard
// ------------------------------------------------------------
static void configDefaults() {
  memset(&cfg, 0, sizeof(cfg));
  strlcpy(cfg.ssid, DEFAULT_WIFI_SSID, sizeof(cfg.ssid));
  strlcpy(cfg.pass, DEFAULT_WIFI_PASSWORD, sizeof(cfg.pass));
  strlcpy(cfg.ddnsDomain, DEFAULT_DUCKDNS_DOMAIN, sizeof(cfg.ddnsDomain));
  strlcpy(cfg.ddnsToken, DEFAULT_DUCKDNS_TOKEN, sizeof(cfg.ddnsToken));
  strlcpy(cfg.dmzToken, DEFAULT_SUPERDMZ_TOKEN, sizeof(cfg.dmzToken));
  strlcpy(cfg.hostname, DEFAULT_HOSTNAME, sizeof(cfg.hostname));
  cfg.mode = ACCESS_MODE_LOCAL;
}

static bool loadConfig() {
  if (!LittleFS.exists(CONFIG_FILE)) return false;
  File f = LittleFS.open(CONFIG_FILE, "r");
  if (!f) return false;

  JsonDoc doc;
  DeserializationError err = deserializeJson(doc, f);
  f.close();
  if (err) {
    logPrintf("[CFG] config.json invalid: %s\n", err.c_str());
    return false;
  }

  strlcpy(cfg.ssid,       doc["wifi_ssid"]      | "", sizeof(cfg.ssid));
  strlcpy(cfg.pass,       doc["wifi_pass"]      | "", sizeof(cfg.pass));
  strlcpy(cfg.ddnsDomain, doc["duckdns_domain"] | "", sizeof(cfg.ddnsDomain));
  strlcpy(cfg.ddnsToken,  doc["duckdns_token"]  | "", sizeof(cfg.ddnsToken));
  strlcpy(cfg.dmzToken,   doc["superdmz_token"] | "", sizeof(cfg.dmzToken));
  strlcpy(cfg.hostname,   doc["hostname"]       | "espchat", sizeof(cfg.hostname));

  uint8_t mode = doc["access_mode"] | (int)ACCESS_MODE_LOCAL;
  cfg.mode = (mode == ACCESS_MODE_INTERNET) ? ACCESS_MODE_INTERNET : ACCESS_MODE_LOCAL;
  if (cfg.hostname[0] == '\0') strlcpy(cfg.hostname, "espchat", sizeof(cfg.hostname));

  return cfg.ssid[0] != '\0';
}

static bool saveConfig() {
  JsonDoc doc;
  doc["wifi_ssid"]      = cfg.ssid;
  doc["wifi_pass"]      = cfg.pass;
  doc["duckdns_domain"] = cfg.ddnsDomain;
  doc["duckdns_token"]  = cfg.ddnsToken;
  doc["superdmz_token"] = cfg.dmzToken;
  doc["hostname"]       = cfg.hostname;
  doc["access_mode"]    = cfg.mode;

  File f = LittleFS.open(CONFIG_TMP, "w");
  if (!f) {
    logPrintln("[CFG] Cannot open config.tmp for writing.");
    return false;
  }
  size_t written = serializeJson(doc, f);
  f.close();
  if (written == 0) {
    logPrintln("[CFG] Serialization failed.");
    return false;
  }
  LittleFS.remove(CONFIG_FILE);
  if (!LittleFS.rename(CONFIG_TMP, CONFIG_FILE)) {
    logPrintln("[CFG] Rename failed.");
    return false;
  }
  logPrintln("[CFG] Configuration saved to LittleFS.");
  return true;
}

static bool configIsInternet() { return cfg.mode == ACCESS_MODE_INTERNET; }

// Read one line from the serial port (blocking, with timeout). Empty result
// means "timeout" or "user pressed ENTER" (caller keeps current value).
static String serialReadLine(uint32_t timeoutMs) {
  String out;
  uint32_t start = millis();
  while ((uint32_t)(millis() - start) < timeoutMs) {
    while (Serial.available()) {
      int c = Serial.read();
      if (c == '\r') continue;
      if (c == '\n') { out.trim(); return out; }
      if (c == 8 || c == 127) {
        if (out.length()) out.remove(out.length() - 1);
        start = millis();
        continue;
      }
      if (c >= 32 && out.length() < 120) out += (char)c;
      start = millis();
    }
    delay(10);
  }
  out.trim();
  return out;
}

// Ask one value. ENTER (or timeout) keeps the current value.
static String serialAsk(const char *label, const char *current, bool secret,
                        uint32_t timeoutMs) {
  if (secret) {
    logPrintf("%s [%s]: ", label, current[0] ? "********" : "empty");
  } else {
    logPrintf("%s [%s]: ", label, current[0] ? current : "empty");
  }
  String v = serialReadLine(timeoutMs);
  if (v.length() == 0) {
    logPrintln("(kept)");
  } else {
    logPrintln("(ok)");
  }
  return v;
}

static void runConfigWizard(uint32_t timeoutMs) {
  logPrintln("");
  logPrintln("+----------------------------------------------------------+");
  logPrintln("|              EspChat - First-time setup wizard            |");
  logPrintln("+----------------------------------------------------------+");
  logPrintln("|  Type a value then press ENTER.                           |");
  logPrintln("|  Press ENTER alone to keep the value shown in brackets.   |");
  logPrintf("|  Timeout: %u s per field.                                 |\n",
            (unsigned)(timeoutMs / 1000));
  logPrintln("+----------------------------------------------------------+");

  int ssidTries = 0;
  while (cfg.ssid[0] == '\0' && ssidTries < 3) {
    ssidTries++;
    String v = serialAsk("WiFi SSID (2.4 GHz only)", cfg.ssid, false, timeoutMs);
    if (v.length()) strlcpy(cfg.ssid, v.c_str(), sizeof(cfg.ssid));
    if (cfg.ssid[0] == '\0') logPrintln("! SSID is required.");
  }
  if (cfg.ssid[0] == '\0') {
    logPrintln("[CFG] No SSID entered, aborting wizard.");
    return;
  }

  String v = serialAsk("WiFi password", cfg.pass, true, timeoutMs);
  if (v.length()) strlcpy(cfg.pass, v.c_str(), sizeof(cfg.pass));

  logPrintln("");
  logPrintln("Access mode:");
  logPrintln("  1 = Local network only (no tunnel) - recommended");
  logPrintln("  2 = Internet access (SuperDMZ + DuckDNS)");
  char modeStr[4];
  snprintf(modeStr, sizeof(modeStr), "%u", (unsigned)cfg.mode);
  v = serialAsk("Mode (1/2)", modeStr, false, timeoutMs);
  if (v.length()) cfg.mode = (v.toInt() == ACCESS_MODE_INTERNET)
                                ? ACCESS_MODE_INTERNET : ACCESS_MODE_LOCAL;

  if (cfg.mode == ACCESS_MODE_INTERNET) {
    logPrintln("");
    logPrintln("Internet mode: DuckDNS and SuperDMZ are optional, press ENTER to skip.");
    v = serialAsk("DuckDNS subdomain (without .duckdns.org)", cfg.ddnsDomain, false, timeoutMs);
    if (v.length()) strlcpy(cfg.ddnsDomain, v.c_str(), sizeof(cfg.ddnsDomain));
    v = serialAsk("DuckDNS token", cfg.ddnsToken, true, timeoutMs);
    if (v.length()) strlcpy(cfg.ddnsToken, v.c_str(), sizeof(cfg.ddnsToken));
    v = serialAsk("SuperDMZ token", cfg.dmzToken, true, timeoutMs);
    if (v.length()) strlcpy(cfg.dmzToken, v.c_str(), sizeof(cfg.dmzToken));
  } else {
    cfg.ddnsDomain[0] = '\0';
    cfg.ddnsToken[0]  = '\0';
    cfg.dmzToken[0]   = '\0';
  }

  v = serialAsk("Hostname", cfg.hostname, false, timeoutMs);
  if (v.length()) strlcpy(cfg.hostname, v.c_str(), sizeof(cfg.hostname));

  saveConfig();
}

// ------------------------------------------------------------
//  Fallback setup portal (WiFi access point) when no config exists
// ------------------------------------------------------------
static void portalOledMessage(const String &ip);

static const char SETUP_PAGE[] PROGMEM = R"HTML(<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>EspChat setup</title>
<style>
:root{--bg:#1d221d;--card:#2a312a;--field:#1d221d;--txt:#f0f5f0;--muted:#b5bac1;--g:#1a9e52;--g2:#157d3e}
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(1000px 500px at 50% -10%,#313338,#1d221d 60%);color:var(--txt);font:15px/1.45 system-ui,Segoe UI,sans-serif;display:grid;place-items:center;padding:20px}
.card{width:100%;max-width:440px;background:var(--card);border:1px solid #2d3e2d;border-radius:16px;padding:26px}
h1{margin:0 0 4px;font-size:21px}.sub{margin:0 0 18px;color:var(--muted);font-size:13px}
label{display:block;font-size:12px;font-weight:700;text-transform:uppercase;color:var(--muted);margin:0 0 6px}
input,select{width:100%;background:var(--field);border:1px solid #1a1b1e;border-radius:10px;color:var(--txt);font:inherit;padding:11px 12px;outline:none}
input:focus,select:focus{border-color:var(--g);box-shadow:0 0 0 3px #1a9e5233}
.field{margin-bottom:14px}
.row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
button{width:100%;border:0;border-radius:10px;background:var(--g);color:#fff;font:inherit;font-weight:700;padding:12px;cursor:pointer;margin-top:6px}
button:hover{background:var(--g2)}
.hide{display:none}.hint{color:var(--muted);font-size:12px;margin:4px 0 12px}
</style></head><body>
<div class="card">
<h1>EspChat setup</h1>
<p class="sub">Connect the device to your WiFi network.</p>
<form method="POST" action="/save">
<div class="field"><label>WiFi SSID (2.4 GHz)</label><input name="ssid" required autocomplete="off"></div>
<div class="field"><label>WiFi password</label><input name="pass" type="password" autocomplete="off"></div>
<div class="field"><label>Access mode</label>
<select name="mode" id="mode" onchange="document.getElementById('inet').className=this.value=='2'?'':'hide'">
<option value="1">1 - Local network only</option>
<option value="2">2 - Internet (SuperDMZ + DuckDNS)</option>
</select></div>
<div id="inet" class="hide">
<div class="field"><label>DuckDNS subdomain (optional)</label><input name="domain" placeholder="myespchat"></div>
<div class="field"><label>DuckDNS token (optional)</label><input name="dtoken" type="password"></div>
<div class="field"><label>SuperDMZ token (optional)</label><input name="dmz" type="password"></div>
</div>
<div class="field"><label>Hostname</label><input name="host" value="espchat"></div>
<button type="submit">Save and reboot</button>
</form>
<p class="hint">After saving, reconnect your phone/PC to your normal WiFi and open the IP shown on the OLED.</p>
</div></body></html>)HTML";

static void startConfigPortal() {
  portalMode = true;
  WiFi.persistent(false);
  WiFi.mode(WIFI_AP);
  WiFi.softAP("EspChat-Setup", "espchat123");
  IPAddress apIp = WiFi.softAPIP();

  logPrintln("");
  logPrintln("==============================================");
  logPrintln("  No configuration found.");
  logPrintln("  WiFi access point started:");
  logPrintln("    SSID     : EspChat-Setup");
  logPrintln("    Password : espchat123");
  logPrintf("    URL      : http://%s/\n", apIp.toString().c_str());
  logPrintln("  Open this URL to configure EspChat.");
  logPrintln("  (You can also press the reset button and use the serial wizard.)");
  logPrintln("==============================================");

  portalOledMessage(apIp.toString());

  server.on("/", HTTP_GET, [](AsyncWebServerRequest *request) {
    request->send_P(200, "text/html", SETUP_PAGE);
  });

  server.on("/save", HTTP_POST, [](AsyncWebServerRequest *request) {
    if (request->hasParam("ssid", true)) {
      strlcpy(cfg.ssid, request->getParam("ssid", true)->value().c_str(), sizeof(cfg.ssid));
    }
    if (request->hasParam("pass", true)) {
      strlcpy(cfg.pass, request->getParam("pass", true)->value().c_str(), sizeof(cfg.pass));
    }
    if (request->hasParam("mode", true)) {
      int m = request->getParam("mode", true)->value().toInt();
      cfg.mode = (m == ACCESS_MODE_INTERNET) ? ACCESS_MODE_INTERNET : ACCESS_MODE_LOCAL;
    }
    if (request->hasParam("domain", true)) {
      strlcpy(cfg.ddnsDomain, request->getParam("domain", true)->value().c_str(), sizeof(cfg.ddnsDomain));
    }
    if (request->hasParam("dtoken", true)) {
      strlcpy(cfg.ddnsToken, request->getParam("dtoken", true)->value().c_str(), sizeof(cfg.ddnsToken));
    }
    if (request->hasParam("dmz", true)) {
      strlcpy(cfg.dmzToken, request->getParam("dmz", true)->value().c_str(), sizeof(cfg.dmzToken));
    }
    if (request->hasParam("host", true)) {
      String h = request->getParam("host", true)->value();
      if (h.length()) strlcpy(cfg.hostname, h.c_str(), sizeof(cfg.hostname));
    }
    if (cfg.mode != ACCESS_MODE_INTERNET) {
      cfg.ddnsDomain[0] = '\0';
      cfg.ddnsToken[0]  = '\0';
      cfg.dmzToken[0]   = '\0';
    }
    bool ok = (cfg.ssid[0] != '\0') && saveConfig();
    request->send(200, "text/html",
        ok ? "<meta charset=utf-8><body style='background:#1d221d;color:#f0f5f0;font-family:sans-serif;padding:32px'><h2>Saved</h2><p>Rebooting...</p></body>"
           : "<meta charset=utf-8><body style='background:#1d221d;color:#f0f5f0;font-family:sans-serif;padding:32px'><h2>Error</h2><p>SSID is required. Go back and retry.</p></body>");
    if (ok) portalRestartAt = millis() + 1500;
  });

  server.begin();
}

static void refreshIPv6Address() {
  publicIPv6[0] = '\0';

  if (WiFi.status() != WL_CONNECTED) return;

  // Core ESP32 3.x : WiFi.globalIPv6() (l'ancien localIPv6() a disparu).
  String addr = WiFi.globalIPv6().toString();
  if (addr.length() == 0 || addr == "::") {
    logPrintln("[IPv6] No global address assigned (DHCPv6/router?).");
    return;
  }

  String lower = addr;
  lower.toLowerCase();
  if (lower.startsWith("fe80")) {
    logPrintf("[IPv6] Link-local address ignored: %s\n", addr.c_str());
    return;
  }

  strlcpy(publicIPv6, addr.c_str(), sizeof(publicIPv6));
  logPrintf("[IPv6] Global address: %s\n", publicIPv6);
}

static bool connectWiFi() {
  logPrintf("[WiFi] Connecting to \"%s\"...\n", cfg.ssid);

  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.setHostname(cfg.hostname);
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.enableIPv6();              // must be called before WiFi.begin()

  for (uint8_t attempt = 1; attempt <= 3 && WiFi.status() != WL_CONNECTED; attempt++) {
    WiFi.begin(cfg.ssid, cfg.pass);
    uint32_t start = millis();
    while (WiFi.status() != WL_CONNECTED && (millis() - start) < WIFI_TIMEOUT_MS) {
      delay(250);
      logPrint(".");
    }
    logPrintln("");
    if (WiFi.status() == WL_CONNECTED) break;
    if (attempt < 3) {
      logPrintf("[WiFi] Attempt %u/3 failed, retrying...\n", (unsigned)attempt);
      WiFi.disconnect(false, false);
      delay(2000);
    }
  }

  if (WiFi.status() != WL_CONNECTED) {
    logPrintln("[WiFi] Connection failed (SSID, password, 2.4 GHz).");
    logPrintln("[WiFi] Automatic retries in loop().");
    logPrintln("[WiFi] Type \"config\" in the serial monitor to change settings.");
    return false;
  }

  // Give the router time to hand out an IPv6 prefix (SLAAC/DHCPv6).
  delay(5000);
  refreshIPv6Address();

  logPrintf("[WiFi] Connected. IP: %s | RSSI: %d dBm | channel: %d\n",
                WiFi.localIP().toString().c_str(), WiFi.RSSI(), WiFi.channel());
  return true;
}

static bool isPlaceholder(const char *value, const char *prefix) {
  return value[0] == '\0' || strncmp(value, prefix, strlen(prefix)) == 0;
}

static bool updateDuckDNS() {
  if (!configIsInternet()) return false;
  if (isPlaceholder(cfg.ddnsDomain, "REPLACE") ||
      isPlaceholder(cfg.ddnsToken, "REPLACE")) {
    logPrintln("[DDNS] Domain/token not configured: update skipped.");
    return false;
  }

  String url = F("http://www.duckdns.org/update?domains=");
  url += cfg.ddnsDomain;
  url += F("&token=");
  url += cfg.ddnsToken;
  url += F("&ip=");

  if (publicIPv6[0] != '\0') {
    url += F("&ipv6=");
    url += publicIPv6;
  } else {
    logPrintln("[DDNS] Warning: no global IPv6, IPv4-only update.");
  }

  WiFiClient net;
  HTTPClient http;
  http.setConnectTimeout(5000);
  http.setTimeout(5000);

  bool ok = false;
  if (!http.begin(net, url)) {
    logPrintln("[DDNS] Invalid URL.");
    return false;
  }

  int code = http.GET();
  if (code == HTTP_CODE_OK) {
    String body = http.getString();
    body.trim();
    ok = (body == "OK");
    logPrintf("[DDNS] %s.duckdns.org -> HTTP %d, response \"%s\"\n",
                  cfg.ddnsDomain, code, body.c_str());
  } else {
    logPrintf("[DDNS] HTTP %d failed\n", code);
  }

  http.end();
  return ok;
}

// ------------------------------------------------------------
//  Resume reseau dans le Moniteur Serie
// ------------------------------------------------------------
static void printInfoLine(const char *label, const char *value) {
  char content[64];
  snprintf(content, sizeof(content), "%s %s", label, value);
  content[56] = '\0';  // tient dans la largeur de l'encadre
  logPrintf("| %-56s |\n", content);
}

static void printNetworkInfo() {
  bool online = (WiFi.status() == WL_CONNECTED);

  char ssid[33];
  strlcpy(ssid, online ? WiFi.SSID().c_str() : cfg.ssid, sizeof(ssid));

  char localUrl[48];
  if (online) {
    if (HTTP_PORT == 80) {
      snprintf(localUrl, sizeof(localUrl), "http://%s/",
               WiFi.localIP().toString().c_str());
    } else {
      snprintf(localUrl, sizeof(localUrl), "http://%s:%u/",
               WiFi.localIP().toString().c_str(), (unsigned)HTTP_PORT);
    }
  } else {
    strlcpy(localUrl, "offline", sizeof(localUrl));
  }

  char publicUrl[96];
  bool ddnsConfigured = configIsInternet() && !isPlaceholder(cfg.ddnsDomain, "REPLACE");
  if (!ddnsConfigured) {
    strlcpy(publicUrl, "n/a (local mode)", sizeof(publicUrl));
  } else if (HTTP_PORT == 80) {
    snprintf(publicUrl, sizeof(publicUrl), "http://%s.duckdns.org/",
             cfg.ddnsDomain);
  } else {
    snprintf(publicUrl, sizeof(publicUrl), "http://%s.duckdns.org:%u/",
             cfg.ddnsDomain, (unsigned)HTTP_PORT);
  }

  char ddns[40];
  strlcpy(ddns, ddnsConfigured ? "configured" : "not configured",
          sizeof(ddns));

  char ram[48];
  snprintf(ram, sizeof(ram), "%u bytes (min %u)",
           (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap());

  char rssi[32];
  if (online) {
    snprintf(rssi, sizeof(rssi), "%d dBm", WiFi.RSSI());
  } else {
    strlcpy(rssi, "n/a", sizeof(rssi));
  }

  logPrintln("");
  logPrintln("+----------------------------------------------------------+");
  logPrintln("|              EspChat - Network information               |");
  logPrintln("+----------------------------------------------------------+");
  printInfoLine("Wi-Fi      :", ssid);
  printInfoLine("Signal     :", rssi);
  printInfoLine("Local IP   :", localUrl);
  printInfoLine("IPv6       :", publicIPv6[0] ? publicIPv6 : "none (DHCPv6/router)");
  printInfoLine("Public link:", publicUrl);
  printInfoLine("DuckDNS    :", ddns);
  printInfoLine("Free RAM   :", ram);
  logPrintln("+----------------------------------------------------------+");
  logPrintf("| %-56s |\n", "Type \"status\" to show this box again.");
  logPrintln("+----------------------------------------------------------+");
  logPrintln("");
}

// ------------------------------------------------------------
//  Commandes serie d'administration
// ------------------------------------------------------------
static bool serialCommandIs(const char *line, const char *cmd) {
  size_t n = strlen(cmd);
  if (strncasecmp(line, cmd, n) != 0) return false;
  return line[n] == '\0' || line[n] == ' ';
}

static const char *serialArg(char *line, size_t cmdLen) {
  char *p = line + cmdLen;
  while (*p == ' ' || *p == '\t') p++;
  size_t n = strlen(p);
  if (n >= 2 && p[0] == '"' && p[n - 1] == '"') {
    p[n - 1] = '\0';
    p++;
  }
  return p;
}

static void serialSetAdmin(const char *pseudo, bool admin) {
  JsonDoc db;
  if (!loadDb(db)) {
    logPrintln("[SERIAL] Cannot read users.json.");
    return;
  }
  JsonObject u = findUser(db["users"].as<JsonArray>(), pseudo);
  if (!u) {
    logPrintf("[SERIAL] Account not found: %s\n", pseudo);
    return;
  }
  u["is_admin"] = admin;
  if (!saveDb(db)) {
    logPrintln("[SERIAL] Cannot write users.json.");
    return;
  }
  // Prise d'effet immediate sur les sessions ouvertes.
  for (size_t i = 0; i < MAX_SESSIONS; i++) {
    if (sessions[i].used && strcasecmp(sessions[i].pseudo, pseudo) == 0) {
      sessions[i].isAdmin = admin;
    }
  }
  logPrintf("[SERIAL] %s: admin=%s\n", pseudo, admin ? "true" : "false");
  broadcastUsersList();
}

static void serialListAccounts() {
  JsonDoc db;
  if (!loadDb(db)) {
    logPrintln("[SERIAL] Cannot read users.json.");
    return;
  }
  JsonArray users = db["users"].as<JsonArray>();
  logPrintf("[SERIAL] %u account(s):\n", (unsigned)users.size());
  for (JsonObject u : users) {
    logPrintf("  - %s | admin=%s | hash=%s\n",
                  (const char *)(u["pseudo"] | "?"),
                  (u["is_admin"] | false) ? "true" : "false",
                  (const char *)(u["hash"] | ""));
  }
}

static void serialDeleteAccount(const char *pseudo) {
  JsonDoc db;
  if (!loadDb(db)) {
    logPrintln("[SERIAL] Cannot read users.json.");
    return;
  }
  JsonArray users = db["users"].as<JsonArray>();
  bool found = false;
  for (size_t i = 0; i < users.size(); i++) {
    const char *name = users[i]["pseudo"] | "";
    if (strcasecmp(name, pseudo) == 0) {
      users.remove(i);
      found = true;
      break;
    }
  }
  if (!found) {
    logPrintf("[SERIAL] Account not found: %s\n", pseudo);
    return;
  }
  if (!saveDb(db)) {
    logPrintln("[SERIAL] Cannot write users.json.");
    return;
  }

  // Invalide toutes les sessions du compte supprime.
  for (size_t i = 0; i < MAX_SESSIONS; i++) {
    if (sessions[i].used && strcasecmp(sessions[i].pseudo, pseudo) == 0) {
      sessions[i].used = false;
    }
  }
  // Ferme ses connexions WebSocket actives.
  bool wasOnline = false;
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    if (wsUsers[i].active && strcasecmp(wsUsers[i].pseudo, pseudo) == 0) {
      wasOnline = true;
      ws.close(wsUsers[i].clientId);
      wsUsers[i].active   = false;
      wsUsers[i].clientId = 0;
    }
  }
  logPrintf("[SERIAL] Account deleted: %s\n", pseudo);
  if (wasOnline) broadcastPresence("user_offline", pseudo);
  broadcastUsersList();
}

static void serialSetHistoryLimit(const char *arg) {
  long value = atol(arg);
  if (value < 50 || value > 200) {
    logPrintln("[SERIAL] Usage: /limitmsg \"number\" (between 50 and 200).");
    return;
  }
  historyLimit = (size_t)value;
  trimHistoryToLimit();
  saveHistory();
  saveSettings();
  logPrintf("[SERIAL] History limit: %u message(s).\n",
                (unsigned)historyLimit);
}

// Commande de secours : efface toute la base des comptes puis redemarre.
static void serialResetDb() {
  LittleFS.remove(USERS_FILE);
  LittleFS.remove(USERS_BAK);
  LittleFS.remove(USERS_TMP);
  logPrintln("Database erased. Rebooting...");
  delay(500);
  ESP.restart();
}

// Commande d'urgence : formate entierement le LittleFS puis redemarre.
static void serialFormatFs() {
  logPrintln("Formatting LittleFS completely...");
  LittleFS.format();
  logPrintln("LittleFS formatted. Rebooting...");
  delay(500);
  ESP.restart();
}

// Execute une ligne de commande (venant de l'USB ou du Bluetooth).
static void processAdminCommand(char *line) {
  if (strcasecmp(line, "status") == 0 ||
      strcasecmp(line, "info") == 0) {
    printNetworkInfo();
  } else if (serialCommandIs(line, "/op")) {
    const char *arg = serialArg(line, 3);
    if (*arg) serialSetAdmin(arg, true);
    else logPrintln("[SERIAL] Usage: /op \"pseudo\"");
  } else if (serialCommandIs(line, "/unop")) {
    const char *arg = serialArg(line, 5);
    if (*arg) serialSetAdmin(arg, false);
    else logPrintln("[SERIAL] Usage: /unop \"pseudo\"");
  } else if (strcasecmp(line, "/acclist") == 0) {
    serialListAccounts();
  } else if (serialCommandIs(line, "/del")) {
    const char *arg = serialArg(line, 4);
    if (*arg) serialDeleteAccount(arg);
    else logPrintln("[SERIAL] Usage: /del \"pseudo\"");
  } else if (serialCommandIs(line, "/limitmsg")) {
    serialSetHistoryLimit(serialArg(line, 9));
  } else if (strcasecmp(line, "/resetdb") == 0) {
    serialResetDb();
  } else if (strcasecmp(line, "/formatfs") == 0) {
    serialFormatFs();
  } else if (strcasecmp(line, "config") == 0 ||
             strcasecmp(line, "setup") == 0) {
    logPrintln("[CFG] Setup wizard requested from serial.");
    configDefaults();
    loadConfig();
    runConfigWizard(120000);
    logPrintln("[CFG] Rebooting with the new configuration...");
    delay(500);
    ESP.restart();
  } else {
    logPrintf("[SERIAL] Unknown command: \"%s\".\n", line);
    logPrintln("[SERIAL] Commands: status, config, /op \"pseudo\", /unop \"pseudo\", /acclist, /del \"pseudo\", /limitmsg \"50-200\", /resetdb, /formatfs.");
  }
}

// Lit les lignes completes d'un flux (USB ou Bluetooth).
static void readCommandStream(Stream &stream, char *line, size_t &len,
                              size_t cap) {
  while (stream.available()) {
    int c = stream.read();
    if (c < 0) break;
    if (c == '\r') continue;
    if (c == '\n') {
      line[len] = '\0';
      len = 0;
      trimInPlace(line);
      if (line[0] != '\0') processAdminCommand(line);
    } else if (len < cap - 1) {
      line[len++] = (char)c;
    }
  }
}

// Commandes serie (status/info et administration), sans bloquer la boucle.
static void handleSerialCommand() {
  static char usbLine[64];
  static size_t usbLen = 0;

  readCommandStream(Serial, usbLine, usbLen, sizeof(usbLine));
}

// Console admin web : rejoue une commande serie et renvoie sa sortie.
static void handleAdminCmd(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  char cmd[96];
  strlcpy(cmd, input["cmd"] | "", sizeof(cmd));
  trimInPlace(cmd);
  if (cmd[0] == '\0') {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Empty command.\"}");
    return;
  }

  String cmdLabel = cmd;

  // Ces commandes redemarrent l'ESP32 : elles restent reservees au moniteur serie.
  if (strcasecmp(cmd, "/resetdb") == 0 || strcasecmp(cmd, "/formatfs") == 0) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Command not available over the web.\"}");
    return;
  }

  String output;
  output.reserve(768);
  logCapture = &output;
  processAdminCommand(cmd);
  logCapture = nullptr;
  if (output.length() == 0) output = "(no output)";

  SmallJsonDoc out;
  out["ok"]     = true;
  out["cmd"]    = cmdLabel;
  out["output"] = output;

  String payload;
  serializeJson(out, payload);
  request->send(200, "application/json; charset=utf-8", payload);
}

// ------------------------------------------------------------
//  Statistiques live (RAM / CPU) et frequence du processeur
// ------------------------------------------------------------
static configRUN_TIME_COUNTER_TYPE statsLastIdle0 = 0;
static configRUN_TIME_COUNTER_TYPE statsLastIdle1 = 0;
static int64_t statsLastUs = 0;
static float   statsCpuLoad = 0.0f;
// Changement de frequence differe : on repond d'abord au client, puis on
// applique (le changement d'horloge coupe brievement la connexion TCP).
static uint32_t pendingCpuMhz = 0;
static uint32_t pendingCpuAt  = 0;

static void updateCpuLoad() {
  configRUN_TIME_COUNTER_TYPE idle0 = ulTaskGetIdleRunTimeCounterForCore(0);
  configRUN_TIME_COUNTER_TYPE idle1 = ulTaskGetIdleRunTimeCounterForCore(1);
  int64_t nowUs = esp_timer_get_time();

  if (statsLastUs > 0 && nowUs > statsLastUs) {
    int64_t dt = nowUs - statsLastUs;
    double idleDelta = (double)(idle0 - statsLastIdle0) +
                       (double)(idle1 - statsLastIdle1);
    double load = 100.0 * (1.0 - idleDelta / ((double)dt * 2.0));
    if (load < 0.0) load = 0.0;
    if (load > 100.0) load = 100.0;
    statsCpuLoad = (float)load;
  }

  statsLastIdle0 = idle0;
  statsLastIdle1 = idle1;
  statsLastUs   = nowUs;
}

static void handleAdminStats(AsyncWebServerRequest *request) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  updateCpuLoad();

  uint32_t freeHeap    = ESP.getFreeHeap();
  uint32_t minFreeHeap = ESP.getMinFreeHeap();
  uint32_t totalHeap   = ESP.getHeapSize();
  uint32_t usedPct = totalHeap ? (uint32_t)(100UL * (totalHeap - freeHeap) / totalHeap) : 0;

  // Compte utilisateurs et messages
  JsonDoc db;
  uint32_t totalUsers = 0, onlineUsers = 0;
  if (loadDb(db)) {
    JsonArray users = db["users"].as<JsonArray>();
    totalUsers = users.size();
    for (JsonObject u : users) {
      if (isUserOnline(u["pseudo"] | "")) onlineUsers++;
    }
  }
  uint32_t totalMessages = historyCount;

  char body[512];
  snprintf(body, sizeof(body),
           "{\"ok\":true,\"ram\":{\"free\":%u,\"min\":%u,\"total\":%u,\"used_pct\":%u},"
           "\"cpu\":{\"freq\":%u,\"load\":%.1f},\"uptime\":%u,"
           "\"fs\":{\"used\":%u,\"total\":%u},"
           "\"total_users\":%u,\"online_users\":%u,\"total_messages\":%u,\"message_limit\":%u}",
           (unsigned)freeHeap, (unsigned)minFreeHeap, (unsigned)totalHeap,
           (unsigned)usedPct,
           (unsigned)getCpuFrequencyMhz(), (double)statsCpuLoad,
           (unsigned)(millis() / 1000UL),
           (unsigned)LittleFS.usedBytes(), (unsigned)LittleFS.totalBytes(),
           (unsigned)totalUsers, (unsigned)onlineUsers, (unsigned)totalMessages,
           (unsigned)historyLimit);
  sendJson(request, 200, body);
}

static void handleAdminCpu(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  long mhz = input["mhz"] | 0;
  if (mhz != 80 && mhz != 160 && mhz != 240) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Valid frequencies: 80, 160 or 240 MHz.\"}");
    return;
  }

  bool ok = (mhz == 80 || mhz == 160 || mhz == 240);
  if (ok) {
    pendingCpuMhz = (uint32_t)mhz;
    pendingCpuAt  = millis() + 600;
    logPrintf("[CPU] Frequency %ld MHz scheduled (deferred).\n", mhz);
  }

  char out[96];
  snprintf(out, sizeof(out), "{\"ok\":%s,\"freq\":%ld,\"pending\":true}",
           ok ? "true" : "false", mhz);
  sendJson(request, ok ? 200 : 500, out);
}

// ------------------------------------------------------------
//  Suppression d'un fichier .txt (nettoyage administrateur)
// ------------------------------------------------------------
static void handleAdminDeleteFile(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  String name;
  if (!validTxtName(String(input["name"] | ""), name)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid file name.\"}");
    return;
  }

  String path = String(FILES_DIR) + "/" + name;
  if (!LittleFS.exists(path)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"File not found.\"}");
    return;
  }
  if (!LittleFS.remove(path)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot delete.\"}");
    return;
  }

  logPrintf("[FILES] %s deleted\n", name.c_str());
  sendJson(request, 200, "{\"ok\":true}");
}

// ------------------------------------------------------------
//  Troll global (tous les membres, cooldown 10 s cote serveur)
// ------------------------------------------------------------
static TrollCooldown *trollCooldownSlot(const char *pseudo) {
  TrollCooldown *freeSlot = nullptr;
  for (size_t i = 0; i < MAX_WS_USERS; i++) {
    TrollCooldown &c = trollCooldowns[i];
    if (c.used && strcasecmp(c.pseudo, pseudo) == 0) return &c;
    if (!c.used && !freeSlot) freeSlot = &c;
  }
  return freeSlot;
}

static void handleTroll(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  const char *target = input["target"] | "";
  const char *effect = input["effect"] | "";
  if (!validPseudo(target)) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Invalid troll target.\"}");
    return;
  }
  if (!*effect) {
    const char *choices[] = {"flip", "shake", "fake_ban", "rain"};
    effect = choices[(millis() / 1000UL) % 4];
  }
  if (!validTrollEffect(effect)) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Invalid troll effect.\"}");
    return;
  }

  uint32_t now = millis();
  TrollCooldown *slot = trollCooldownSlot(session->pseudo);
  if (!slot) {
    sendJson(request, 507, "{\"ok\":false,\"message\":\"Too many simultaneous trolls.\"}");
    return;
  }
  if (slot->used) {
    uint32_t elapsed = (uint32_t)(now - slot->lastAt);
    if (elapsed < TROLL_COOLDOWN_MS) {
      uint32_t retry = (TROLL_COOLDOWN_MS - elapsed + 999UL) / 1000UL;
      char msg[160];
      snprintf(msg, sizeof(msg),
               "{\"ok\":false,\"message\":\"Cooldown active: wait %u s.\",\"retry_after\":%u}",
               (unsigned)retry, (unsigned)retry);
      sendJson(request, 429, msg);
      return;
    }
  }

  bool delivered = sendTrollWs(target, effect);
  bool queued = false;
  if (!delivered) queued = queueTroll(target, effect);

  slot->used   = true;
  slot->lastAt = now;
  strlcpy(slot->pseudo, session->pseudo, sizeof(slot->pseudo));

  logPrintf("[TROLL] %s -> %s (ws=%d, poll=%d, by %s)\n", effect, target,
            (int)delivered, (int)queued, session->pseudo);

  SmallJsonDoc out;
  out["ok"]        = true;
  out["target"]    = target;
  out["effect"]    = effect;
  out["delivered"] = delivered;
  out["queued"]    = queued;
  out["cooldown"]  = 10;
  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

// ------------------------------------------------------------
//  Troll admin : envoi cible (WebSocket) + file d'attente (polling)
// ------------------------------------------------------------
static void handleAdminTroll(AsyncWebServerRequest *request, const char *body) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (!session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  SmallJsonDoc input;
  if (deserializeJson(input, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }

  const char *target = input["target"] | "";
  const char *effect = input["effect"] | "";
  if (!validPseudo(target) || !validTrollEffect(effect)) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Invalid troll target or effect.\"}");
    return;
  }

  bool delivered = sendTrollWs(target, effect);
  bool queued = false;
  if (!delivered) queued = queueTroll(target, effect);

  logPrintf("[TROLL] %s -> %s (ws=%d, poll=%d)\n", effect, target,
            (int)delivered, (int)queued);

  SmallJsonDoc out;
  out["ok"]        = true;
  out["target"]    = target;
  out["effect"]    = effect;
  out["delivered"] = delivered;
  out["queued"]    = queued;
  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

// ------------------------------------------------------------
//  Fichiers .txt partages (/fichiers) + mise a jour des pages
// ------------------------------------------------------------
static constexpr size_t MAX_TXT_BYTES  = 32 * 1024;   // 32 Ko (aligne sur l'editeur)
static constexpr size_t MAX_PAGE_BYTES = 256 * 1024;  // pages HTML

static String baseNameOf(const String &name) {
  int slash = name.lastIndexOf('/');
  int back  = name.lastIndexOf('\\');
  int cut   = slash > back ? slash : back;
  return cut >= 0 ? name.substring(cut + 1) : name;
}

static bool validTxtName(const String &name, String &out) {
  String base = baseNameOf(name);
  if (base.length() < 5 || base.length() > 48) return false;
  if (!base.endsWith(".txt")) return false;
  for (size_t i = 0; i < base.length(); i++) {
    char c = base[i];
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    if (!ok) return false;
  }
  out = base;
  return true;
}

static bool validPageName(const String &name) {
  String base = baseNameOf(name);
  return base == "index.html" || base == "chat.html" || base == "doc.html";
}

// Un seul televersement a la fois (RAM limitee) : contexte global simple.
struct UploadState {
  bool     active;
  bool     ok;
  bool     isPage;
  uint8_t  error;        // 0 aucun, 1 trop lourd / connexion lente, 2 ecriture
  size_t   received;
  uint32_t startedAt;
  uint32_t lastChunkAt;
  String   name;
};
static UploadState uploadState = {false, false, false, 0, 0, 0, 0, ""};

static void uploadBegin(AsyncWebServerRequest *request, const String &filename,
                        bool isPage) {
  uploadState.active      = true;
  uploadState.ok          = false;
  uploadState.isPage      = isPage;
  uploadState.error       = 0;
  uploadState.received    = 0;
  uploadState.startedAt   = millis();
  uploadState.lastChunkAt = uploadState.startedAt;
  uploadState.name        = "";

  Session *session = sessionFromRequest(request);
  if (!session || (isPage && !session->isAdmin)) {
    return;
  }

  if (isPage) {
    logPrintf("[UP] Page upload: filename='%s', valid=%d\n", filename.c_str(), validPageName(filename));
    if (!validPageName(filename)) return;
    uploadState.name = baseNameOf(filename);
  } else {
    String clean;
    if (!validTxtName(filename, clean)) return;
    if (LittleFS.exists(FILES_DIR) && !LittleFS.exists(FILES_TMP)) {
      // emplacement temporaire dans /fichiers
    }
    uploadState.name = clean;
  }

  File f = LittleFS.open(FILES_TMP, "w");
  if (!f) {
    logPrintln("[UP] Cannot open upload.tmp");
    return;
  }
  f.close();
  uploadState.ok = true;
}

static void uploadChunk(const uint8_t *data, size_t len, bool final,
                        size_t maxBytes) {
  if (!uploadState.active || !uploadState.ok) return;
  uploadState.lastChunkAt = millis();

  if (uploadState.received + len > maxBytes) {
    uploadState.ok    = false;
    uploadState.error = 1;
    LittleFS.remove(FILES_TMP);
    return;
  }

  File f = LittleFS.open(FILES_TMP, "a");
  if (!f) {
    uploadState.ok    = false;
    uploadState.error = 2;
    return;
  }
  size_t written = f.write(data, len);
  f.close();
  if (written != len) {
    uploadState.ok    = false;
    uploadState.error = 2;
    LittleFS.remove(FILES_TMP);
    return;
  }
  uploadState.received += len;
  if (final) {
    logPrintf("[UP] %s: %u bytes received\n",
                  uploadState.name.c_str(), (unsigned)uploadState.received);
  }
}

// Nettoie un televersement bloque (client coupe ou connexion trop lente).
static void uploadWatchdog() {
  if (!uploadState.active) return;
  uint32_t now = millis();
  if ((uint32_t)(now - uploadState.lastChunkAt) > 15000) {
    LittleFS.remove(FILES_TMP);
    uploadState.active   = false;
    uploadState.ok       = false;
    uploadState.error    = 1;
    uploadState.received = 0;
    uploadState.name     = "";
    logPrintln("[UP] Upload abandoned (timeout).");
  }
}

static void uploadFinish(AsyncWebServerRequest *request) {
  bool ok       = uploadState.active && uploadState.ok && uploadState.received > 0;
  bool isPage   = uploadState.isPage;
  uint8_t error = uploadState.error;
  String name   = uploadState.name;
  size_t size   = uploadState.received;

  uploadState.active = false;
  uploadState.ok     = false;
  uploadState.error  = 0;
  uploadState.name   = "";
  uploadState.received = 0;

  if (!ok) {
    LittleFS.remove(FILES_TMP);
    if (error == 1) {
      sendJson(request, 413,
               "{\"ok\":false,\"message\":\"File too large or slow connection\"}");
    } else {
      sendJson(request, 400,
               "{\"ok\":false,\"message\":\"Upload refused (invalid session, name or size).\"}");
    }
    return;
  }

  String dest = isPage ? ("/" + name) : (String(FILES_DIR) + "/" + name);
  if (LittleFS.exists(dest)) LittleFS.remove(dest);
  if (!LittleFS.rename(FILES_TMP, dest)) {
    LittleFS.remove(FILES_TMP);
    sendJson(request, 500,
             "{\"ok\":false,\"message\":\"Cannot write (free space?).\"}");
    return;
  }

  JsonDoc out;
  out["ok"]   = true;
  out["name"] = name;
  out["size"] = (unsigned)size;
  String payload;
  serializeJson(out, payload);
  sendJson(request, 200, payload.c_str());
}

static void onPageUpload(AsyncWebServerRequest *request, String filename,
                         size_t index, uint8_t *data, size_t len, bool final) {
  if (index == 0) uploadBegin(request, filename, true);
  uploadChunk(data, len, final, MAX_PAGE_BYTES);
}

static void onPageComplete(AsyncWebServerRequest *request) {
  uploadFinish(request);
}

static void onTxtUpload(AsyncWebServerRequest *request, String filename,
                        size_t index, uint8_t *data, size_t len, bool final) {
  if (index == 0) uploadBegin(request, filename, false);
  uploadChunk(data, len, final, MAX_TXT_BYTES);
}

static void onTxtComplete(AsyncWebServerRequest *request) {
  uploadFinish(request);
}

static void handleFilesList(AsyncWebServerRequest *request, bool adminOnly) {
  Session *session = sessionFromRequest(request);
  if (!session) {
    sendUnauthorized(request);
    return;
  }
  if (adminOnly && !session->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }

  String body;
  body.reserve(1024);
  body = "{\"ok\":true,\"files\":[";
  bool first = true;
  File dir = LittleFS.open(FILES_DIR);
  if (dir && dir.isDirectory()) {
    for (File f = dir.openNextFile(); f; f = dir.openNextFile()) {
      String name = baseNameOf(String(f.name()));
      bool isTxt = name.endsWith(".txt");
      if (!f.isDirectory() && isTxt) {
        if (!first) body += ',';
        first = false;
        body += "{\"name\":\"";
        body += name;
        body += "\",\"size\":";
        body += String((unsigned)f.size());
        body += ",\"url\":\"/api/download_txt?name=";
        body += name;
        body += "\"}";
      }
      f.close();
    }
    dir.close();
  }
  body += "]}";
  sendJson(request, 200, body.c_str());
}

static void handleDownloadTxt(AsyncWebServerRequest *request) {
  const char *token = nullptr;
  if (request->hasHeader("X-Auth-Token")) {
    token = request->header("X-Auth-Token").c_str();
  } else if (request->hasParam("token")) {
    token = request->getParam("token")->value().c_str();
  }
  if (!findSession(token)) {
    sendUnauthorized(request);
    return;
  }

  String name;
  if (!request->hasParam("name") ||
      !validTxtName(request->getParam("name")->value(), name)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid file name.\"}");
    return;
  }

  String path = String(FILES_DIR) + "/" + name;
  if (!LittleFS.exists(path)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"File not found.\"}");
    return;
  }
  if (sendEmptyFile(request, path, "text/plain; charset=utf-8")) return;

  AsyncWebServerResponse *response =
      request->beginResponse(LittleFS, path, "text/plain; charset=utf-8", true);
  if (!response) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot read.\"}");
    return;
  }
  response->addHeader("Cache-Control", "no-store");
  request->send(response);
}

// ------------------------------------------------------------
//  Documents collaboratifs (/doc)
// ------------------------------------------------------------
static String jsonEscapeStr(const String &in) {
  String out;
  out.reserve(in.length() + 8);
  for (size_t i = 0; i < in.length(); i++) {
    char c = in[i];
    switch (c) {
      case '"':  out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n";  break;
      case '\r': out += "\\r";  break;
      case '\t': out += "\\t";  break;
      default:
        if ((unsigned char)c < 0x20) {
          char esc[8];
          snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)(unsigned char)c);
          out += esc;
        } else {
          out += c;
        }
    }
  }
  return out;
}

static bool validDocId(const String &id) {
  if (id.length() < 4 || id.length() > 24) return false;
  for (size_t i = 0; i < id.length(); i++) {
    if (!isalnum((unsigned char)id[i])) return false;
  }
  return true;
}

static String docDirFor(const String &owner) {
  return String(DOCS_DIR) + "/" + owner;
}
static String docFilePath(const String &owner, const String &id) {
  return docDirFor(owner) + "/" + id + ".txt";
}
static String docMetaPath(const String &owner, const String &id) {
  return docDirFor(owner) + "/" + id + ".meta";
}

static String sanitizeDocTitle(const char *raw) {
  String t;
  if (raw) {
    const char *p = raw;
    while (*p && t.length() < 60) {
      char c = *p++;
      if (c == '\n' || c == '\r' || c == '\t') c = ' ';
      if ((unsigned char)c < 0x20) continue;
      t += c;
    }
  }
  t.trim();
  if (!t.length()) t = "Sans titre";
  return t;
}

static String newDocId() {
  char buf[24];
  uint32_t r = esp_random();
  snprintf(buf, sizeof(buf), "d%lx%lx",
           (unsigned long)(millis() & 0xFFFFFFUL),
           (unsigned long)(r & 0xFFFFFFUL));
  return String(buf);
}

// Format du .meta (une ligne par champ) : t:titre, s:pseudo partage, u:date.
static bool readDocMeta(const String &path, String &title, String *shared,
                        size_t &sharedCount, uint32_t &updated) {
  title = "";
  sharedCount = 0;
  updated = 0;
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  while (f.available()) {
    String line = f.readStringUntil('\n');
    line.trim();
    if (!line.length()) continue;
    char tag = line[0];
    String val = line.substring(2);  // saute "x:" (tag + deux-points)
    if (tag == 't') {
      title = val;
    } else if (tag == 's' && sharedCount < 8) {
      if (validPseudo(val.c_str())) shared[sharedCount++] = val;
    } else if (tag == 'u') {
      updated = (uint32_t)val.toInt();
    }
  }
  f.close();
  return true;
}

static bool writeDocMeta(const String &path, const String &title,
                         String *shared, size_t sharedCount,
                         uint32_t updated) {
  String tmp = path + ".tmp";
  File f = LittleFS.open(tmp, "w");
  if (!f) return false;
  f.print("t:"); f.println(title);
  for (size_t i = 0; i < sharedCount; i++) {
    f.print("s:"); f.println(shared[i]);
  }
  f.print("u:"); f.println(updated);
  f.close();
  LittleFS.remove(path);
  return LittleFS.rename(tmp, path);
}

static size_t docUsedBytes(const String &owner) {
  size_t used = 0;
  File dir = LittleFS.open(docDirFor(owner));
  if (!dir || !dir.isDirectory()) {
    if (dir) dir.close();
    return 0;
  }
  for (File f = dir.openNextFile(); f; f = dir.openNextFile()) {
    String n = baseNameOf(String(f.name()));
    if (!f.isDirectory() && n.endsWith(".txt")) used += f.size();
    f.close();
  }
  dir.close();
  return used;
}

static size_t docCount(const String &owner) {
  size_t count = 0;
  File dir = LittleFS.open(docDirFor(owner));
  if (!dir || !dir.isDirectory()) {
    if (dir) dir.close();
    return 0;
  }
  for (File f = dir.openNextFile(); f; f = dir.openNextFile()) {
    String n = baseNameOf(String(f.name()));
    if (!f.isDirectory() && n.endsWith(".txt")) count++;
    f.close();
  }
  dir.close();
  return count;
}

struct DocInfo {
  String   title;
  String   shared[8];
  size_t   sharedCount;
  uint32_t updated;
  bool     owner;
  bool     canEdit;
};

static bool loadDocInfo(const String &id, const String &owner, Session *s,
                        DocInfo &info) {
  info = DocInfo();
  if (!s || !validDocId(id) || !validPseudo(owner.c_str())) return false;
  if (!LittleFS.exists(docMetaPath(owner, id))) return false;
  if (!readDocMeta(docMetaPath(owner, id), info.title, info.shared,
                   info.sharedCount, info.updated)) {
    return false;
  }
  info.owner = strcasecmp(s->pseudo, owner.c_str()) == 0;
  info.canEdit = info.owner || s->isAdmin;
  if (!info.canEdit) {
    for (size_t i = 0; i < info.sharedCount; i++) {
      if (strcasecmp(info.shared[i].c_str(), s->pseudo) == 0) {
        info.canEdit = true;
        break;
      }
    }
  }
  return info.canEdit;
}

static Session *sessionFromRequestOrQuery(AsyncWebServerRequest *request) {
  Session *s = sessionFromRequest(request);
  if (!s && request->hasParam("token")) {
    s = findSession(request->getParam("token")->value().c_str());
  }
  return s;
}

// ------------------------------------------------------------
//  Sessions live en RAM (edition collaborative, sans ecriture flash)
// ------------------------------------------------------------
struct LiveDoc {
  bool     active;
  char     id[25];
  char     owner[21];
  char     editor[21];
  uint32_t version;
  uint32_t updatedAt;
  char    *content;
  size_t   len;
};
static LiveDoc liveDocs[MAX_LIVE_DOCS];

static LiveDoc *liveDocFind(const String &id, const String &owner) {
  for (size_t i = 0; i < MAX_LIVE_DOCS; i++) {
    if (liveDocs[i].active &&
        strcmp(liveDocs[i].id, id.c_str()) == 0 &&
        strcasecmp(liveDocs[i].owner, owner.c_str()) == 0) {
      return &liveDocs[i];
    }
  }
  return nullptr;
}

static LiveDoc *liveDocAlloc(const String &id, const String &owner) {
  LiveDoc *slot = nullptr;
  for (size_t i = 0; i < MAX_LIVE_DOCS; i++) {
    if (!liveDocs[i].active) { slot = &liveDocs[i]; break; }
  }
  if (!slot) {
    uint32_t oldest = 0xFFFFFFFFUL;
    for (size_t i = 0; i < MAX_LIVE_DOCS; i++) {
      if (liveDocs[i].active && liveDocs[i].updatedAt < oldest) {
        oldest = liveDocs[i].updatedAt;
        slot = &liveDocs[i];
      }
    }
  }
  if (!slot) return nullptr;
  if (slot->content) {
    free(slot->content);
    slot->content = nullptr;
  }
  slot->active    = true;
  slot->version   = 0;
  slot->len       = 0;
  slot->updatedAt = millis();
  slot->editor[0] = '\0';
  strlcpy(slot->id, id.c_str(), sizeof(slot->id));
  strlcpy(slot->owner, owner.c_str(), sizeof(slot->owner));
  return slot;
}

static void liveDocRelease(const String &id, const String &owner) {
  LiveDoc *d = liveDocFind(id, owner);
  if (!d) return;
  if (d->content) free(d->content);
  d->content = nullptr;
  d->len     = 0;
  d->active  = false;
}

static void expireLiveDocs() {
  uint32_t now = millis();
  for (size_t i = 0; i < MAX_LIVE_DOCS; i++) {
    if (liveDocs[i].active &&
        (uint32_t)(now - liveDocs[i].updatedAt) > 10UL * 60UL * 1000UL) {
      if (liveDocs[i].content) free(liveDocs[i].content);
      liveDocs[i].content = nullptr;
      liveDocs[i].len     = 0;
      liveDocs[i].active  = false;
    }
  }
}

// Charge le contenu sauvegarde dans le slot live (ou le cree).
static LiveDoc *liveDocEnsure(const String &id, const String &owner) {
  LiveDoc *d = liveDocFind(id, owner);
  if (d) return d;
  d = liveDocAlloc(id, owner);
  if (!d) return nullptr;
  String path = docFilePath(owner, id);
  File f = LittleFS.open(path, "r");
  size_t sz = f ? f.size() : 0;
  if (sz > MAX_DOC_BYTES) sz = MAX_DOC_BYTES;
  char *buf = (char *)malloc(sz + 1);
  if (!buf) {
    if (f) f.close();
    d->active = false;
    return nullptr;
  }
  size_t rd = 0;
  if (f) {
    rd = f.read((uint8_t *)buf, sz);
    f.close();
  }
  buf[rd] = '\0';
  d->content = buf;
  d->len     = rd;
  d->version = 1;
  d->updatedAt = millis();
  return d;
}

// ------------------------------------------------------------
//  Handlers documents
// ------------------------------------------------------------
static void handleDocList(AsyncWebServerRequest *request) {
  Session *s = sessionFromRequestOrQuery(request);
  if (!s) { sendUnauthorized(request); return; }

  String out;
  out.reserve(4096);
  out  = "{\"ok\":true,\"quota\":{\"used\":";
  out += String((unsigned)docUsedBytes(s->pseudo));
  out += ",\"max\":";
  out += String((unsigned)DOC_QUOTA_BYTES);
  out += ",\"max_doc\":";
  out += String((unsigned)MAX_DOC_BYTES);
  out += "},\"docs\":[";

  bool first = true;
  size_t total = 0;
  File root = LittleFS.open(DOCS_DIR);
  if (root && root.isDirectory()) {
    for (File d = root.openNextFile(); d && total < 80; d = root.openNextFile()) {
      String owner = baseNameOf(String(d.name()));
      bool isDir = d.isDirectory();
      d.close();
      if (!isDir || !validPseudo(owner.c_str())) continue;
      File od = LittleFS.open(docDirFor(owner));
      if (!od || !od.isDirectory()) {
        if (od) od.close();
        continue;
      }
      for (File f = od.openNextFile(); f && total < 80; f = od.openNextFile()) {
        String name = baseNameOf(String(f.name()));
        bool dir = f.isDirectory();
        size_t sz = dir ? 0 : f.size();
        f.close();
        if (dir || !name.endsWith(".txt")) continue;
        String id = name.substring(0, name.length() - 4);
        if (!validDocId(id)) continue;

        DocInfo info;
        if (!loadDocInfo(id, owner, s, info)) continue;

        if (!first) out += ',';
        first = false;
        out += "{\"id\":\"";
        out += id;
        out += "\",\"owner\":\"";
        out += owner;
        out += "\",\"title\":\"";
        out += jsonEscapeStr(info.title);
        out += "\",\"size\":";
        out += String((unsigned)sz);
        out += ",\"updated\":";
        out += String((unsigned long)info.updated);
        out += ",\"mine\":";
        out += info.owner ? "true" : "false";
        bool toMe = false;
        for (size_t k = 0; k < info.sharedCount; k++) {
          if (strcasecmp(info.shared[k].c_str(), s->pseudo) == 0) {
            toMe = true;
            break;
          }
        }
        out += ",\"to_me\":";
        out += toMe ? "true" : "false";
        out += ",\"shared\":";
        out += String((unsigned)info.sharedCount);
        out += "}";
        total++;
      }
      od.close();
    }
    root.close();
  }
  out += "]}";
  sendJson(request, 200, out.c_str());
}

static void handleDocMeta(AsyncWebServerRequest *request) {
  Session *s = sessionFromRequestOrQuery(request);
  if (!s) { sendUnauthorized(request); return; }
  String id    = request->hasParam("id") ? request->getParam("id")->value() : "";
  String owner = request->hasParam("owner") ? request->getParam("owner")->value() : "";
  DocInfo info;
  if (!loadDocInfo(id, owner, s, info)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Document not found.\"}");
    return;
  }
  String out;
  out.reserve(1024);
  out  = "{\"ok\":true,\"id\":\"";
  out += id;
  out += "\",\"owner\":\"";
  out += owner;
  out += "\",\"title\":\"";
  out += jsonEscapeStr(info.title);
  out += "\",\"mine\":";
  out += info.owner ? "true" : "false";
  out += ",\"can_edit\":true,\"shared\":[";
  for (size_t i = 0; i < info.sharedCount; i++) {
    if (i) out += ',';
    out += "\"";
    out += info.shared[i];
    out += "\"";
  }
  out += "],\"size\":";
  File f = LittleFS.open(docFilePath(owner, id), "r");
  out += String((unsigned)(f ? f.size() : 0));
  if (f) f.close();
  LiveDoc *d = liveDocFind(id, owner);
  out += ",\"version\":";
  out += String((unsigned long)(d ? d->version : 0));
  out += ",\"max\":";
  out += String((unsigned)MAX_DOC_BYTES);
  out += "}";
  sendJson(request, 200, out.c_str());
}

static void handleDocRaw(AsyncWebServerRequest *request) {
  Session *s = sessionFromRequestOrQuery(request);
  if (!s) { sendUnauthorized(request); return; }
  String id    = request->hasParam("id") ? request->getParam("id")->value() : "";
  String owner = request->hasParam("owner") ? request->getParam("owner")->value() : "";
  DocInfo info;
  if (!loadDocInfo(id, owner, s, info)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Document not found.\"}");
    return;
  }
  String path = docFilePath(owner, id);
  if (!LittleFS.exists(path)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"File not found.\"}");
    return;
  }
  if (sendEmptyFile(request, path, "text/plain; charset=utf-8")) return;
  AsyncWebServerResponse *r =
      request->beginResponse(LittleFS, path, "text/plain; charset=utf-8");
  if (!r) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot read.\"}");
    return;
  }
  r->addHeader("Cache-Control", "no-store");
  r->addHeader("X-Content-Type-Options", "nosniff");
  request->send(r);
}

static void handleDocCreate(AsyncWebServerRequest *request, const char *body) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  SmallJsonDoc in;
  if (deserializeJson(in, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }
  String title = sanitizeDocTitle(in["title"] | "");
  String owner = s->pseudo;
  if (docCount(owner) >= MAX_DOCS_PER_USER) {
    sendJson(request, 507,
             "{\"ok\":false,\"message\":\"32-document limit reached.\"}");
    return;
  }
  if (!LittleFS.exists(docDirFor(owner))) {
    LittleFS.mkdir(docDirFor(owner));
  }
  String id;
  for (int attempt = 0; attempt < 4; attempt++) {
    id = newDocId();
    if (!LittleFS.exists(docFilePath(owner, id))) break;
  }
  File f = LittleFS.open(docFilePath(owner, id), "w");
  if (!f) {
    sendJson(request, 500,
             "{\"ok\":false,\"message\":\"Cannot create (storage).\"}");
    return;
  }
  f.close();
  if (!writeDocMeta(docMetaPath(owner, id), title, nullptr, 0, millis())) {
    LittleFS.remove(docFilePath(owner, id));
    sendJson(request, 500,
             "{\"ok\":false,\"message\":\"Cannot create (metadata).\"}");
    return;
  }
  String out;
  out.reserve(256);
  out  = "{\"ok\":true,\"id\":\"";
  out += id;
  out += "\",\"owner\":\"";
  out += owner;
  out += "\",\"title\":\"";
  out += jsonEscapeStr(title);
  out += "\"}";
  sendJson(request, 201, out.c_str());
}

static void handleDocShare(AsyncWebServerRequest *request, const char *body) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  SmallJsonDoc in;
  if (deserializeJson(in, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }
  String id     = in["id"] | "";
  String owner  = in["owner"] | "";
  String pseudo = in["pseudo"] | "";
  String action = in["action"] | "add";
  DocInfo info;
  if (!loadDocInfo(id, owner, s, info)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Document not found.\"}");
    return;
  }
  if (!info.owner) {
    sendJson(request, 403,
             "{\"ok\":false,\"message\":\"Only the owner can share.\"}");
    return;
  }
  if (!validPseudo(pseudo.c_str()) ||
      strcasecmp(pseudo.c_str(), owner.c_str()) == 0) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid username.\"}");
    return;
  }
  JsonDoc db;
  if (!loadDb(db) ||
      !findUser(db["users"].as<JsonArray>(), pseudo.c_str())) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Account not found.\"}");
    return;
  }

  String next[8];
  size_t n = 0;
  bool found = false;
  for (size_t i = 0; i < info.sharedCount; i++) {
    if (strcasecmp(info.shared[i].c_str(), pseudo.c_str()) == 0) {
      found = true;
      if (action == "remove") continue;
    }
    if (n < 8) next[n++] = info.shared[i];
  }
  if (action != "remove" && !found) {
    if (n >= 8) {
      sendJson(request, 507,
               "{\"ok\":false,\"message\":\"8 shares maximum.\"}");
      return;
    }
    next[n++] = pseudo;
  }
  if (!writeDocMeta(docMetaPath(owner, id), info.title, next, n, millis())) {
    sendJson(request, 500,
             "{\"ok\":false,\"message\":\"Cannot save.\"}");
    return;
  }
  sendJson(request, 200, "{\"ok\":true}");
}

static void handleDocRename(AsyncWebServerRequest *request, const char *body) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  SmallJsonDoc in;
  if (deserializeJson(in, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }
  String id     = in["id"] | "";
  String owner  = in["owner"] | "";
  String title  = sanitizeDocTitle(in["title"] | "");
  DocInfo info;
  if (!loadDocInfo(id, owner, s, info)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Document not found.\"}");
    return;
  }
  if (!info.owner && !s->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Owner only.\"}");
    return;
  }
  if (!writeDocMeta(docMetaPath(owner, id), title, info.shared,
                    info.sharedCount, millis())) {
    sendJson(request, 500,
             "{\"ok\":false,\"message\":\"Cannot save.\"}");
    return;
  }
  sendJson(request, 200, "{\"ok\":true}");
}

static void handleDocDelete(AsyncWebServerRequest *request, const char *body) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  SmallJsonDoc in;
  if (deserializeJson(in, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }
  String id    = in["id"] | "";
  String owner = in["owner"] | "";
  DocInfo info;
  if (!loadDocInfo(id, owner, s, info)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Document not found.\"}");
    return;
  }
  if (!info.owner && !s->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Owner only.\"}");
    return;
  }
  liveDocRelease(id, owner);
  LittleFS.remove(docFilePath(owner, id));
  LittleFS.remove(docMetaPath(owner, id));
  sendJson(request, 200, "{\"ok\":true}");
}

// ------------------------------------------------------------
//  Ecriture streamee (documents + fichiers admin) : pas de JSON geant en RAM
// ------------------------------------------------------------
struct StreamWriteCtx {
  bool     active;
  bool     isFs;
  bool     ready;
  uint16_t error;       // 0 = ok, sinon code HTTP
  size_t   total;
  size_t   written;
  File     file;
  String   tmpPath;
  String   finalPath;
  char     owner[21];
  char     id[25];
};
static StreamWriteCtx streamWrite;

static void streamWriteReset(bool removeTmp) {
  if (streamWrite.file) streamWrite.file.close();
  if (removeTmp && streamWrite.tmpPath.length()) {
    LittleFS.remove(streamWrite.tmpPath);
  }
  streamWrite.active = false;
  streamWrite.isFs   = false;
  streamWrite.ready  = false;
  streamWrite.error  = 0;
  streamWrite.tmpPath = "";
  streamWrite.finalPath = "";
}

static void streamWriteAbort(bool removeTmp) { streamWriteReset(removeTmp); }

// Valide la requete et ouvre le fichier temporaire (1er chunk du corps).
static bool docSaveBegin(AsyncWebServerRequest *request, size_t total) {
  Session *s = sessionFromRequest(request);
  if (!s) { streamWrite.error = 401; return false; }

  String id    = request->hasParam("id") ? request->getParam("id")->value() : "";
  String owner = request->hasParam("owner") ? request->getParam("owner")->value() : "";
  DocInfo info;
  if (!loadDocInfo(id, owner, s, info)) {
    streamWrite.error = 404;
    return false;
  }
  if (total > MAX_DOC_BYTES) { streamWrite.error = 413; return false; }
  size_t used = docUsedBytes(owner);
  size_t old  = 0;
  File cur = LittleFS.open(docFilePath(owner, id), "r");
  if (cur) { old = cur.size(); cur.close(); }
  if (used - old + total > DOC_QUOTA_BYTES) {
    streamWrite.error = 507;
    return false;
  }

  String finalPath = docFilePath(owner, id);
  String tmpPath   = finalPath + ".tmp";
  File f = LittleFS.open(tmpPath, "w");
  if (!f) {
    streamWrite.error = 500;
    return false;
  }
  streamWrite.active    = true;
  streamWrite.isFs      = false;
  streamWrite.ready     = false;
  streamWrite.error     = 0;
  streamWrite.file      = f;
  streamWrite.total     = total;
  streamWrite.written   = 0;
  streamWrite.tmpPath   = tmpPath;
  streamWrite.finalPath = finalPath;
  strlcpy(streamWrite.owner, owner.c_str(), sizeof(streamWrite.owner));
  strlcpy(streamWrite.id, id.c_str(), sizeof(streamWrite.id));
  return true;
}

static void sendStreamError(AsyncWebServerRequest *request) {
  switch (streamWrite.error) {
    case 401:
      sendUnauthorized(request);
      break;
    case 404:
      sendJson(request, 404,
               "{\"ok\":false,\"message\":\"Document not found.\"}");
      break;
    case 413:
      sendJson(request, 413,
               "{\"ok\":false,\"message\":\"Document too large (16 KB max).\"}");
      break;
    case 507:
      sendJson(request, 507,
               "{\"ok\":false,\"message\":\"Account 50 KB quota exceeded.\"}");
      break;
    default:
      sendJson(request, 500,
               "{\"ok\":false,\"message\":\"Cannot write.\"}");
      break;
  }
}

static void docSaveFinalize(AsyncWebServerRequest *request) {
  streamWrite.file.close();
  LittleFS.remove(streamWrite.finalPath);
  bool ok = LittleFS.rename(streamWrite.tmpPath, streamWrite.finalPath);
  String owner = streamWrite.owner;
  String id    = streamWrite.id;
  size_t size  = streamWrite.written;
  if (!ok) {
    streamWriteReset(true);
    sendJson(request, 500,
             "{\"ok\":false,\"message\":\"Cannot save.\"}");
    return;
  }
  streamWriteReset(false);
  String title;
  String shared[8];
  size_t sc = 0;
  uint32_t upd = 0;
  readDocMeta(docMetaPath(owner, id), title, shared, sc, upd);
  writeDocMeta(docMetaPath(owner, id), title, shared, sc, millis());
  char out[96];
  snprintf(out, sizeof(out), "{\"ok\":true,\"size\":%u}", (unsigned)size);
  sendJson(request, 200, out);
}

// Ce handler est appele APRES la reception du corps par ESPAsyncWebServer :
// il finalise l'ecriture (le corps est traite dans onDocSaveBody).
static void onDocSaveStart(AsyncWebServerRequest *request) {
  if (streamWrite.active && !streamWrite.isFs) {
    if (streamWrite.error) {
      streamWriteReset(true);
      sendStreamError(request);
      return;
    }
    if (streamWrite.ready) {
      docSaveFinalize(request);
      return;
    }
    streamWriteReset(true);
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Incomplete body.\"}");
    return;
  }
  if (streamWrite.error) {
    sendStreamError(request);
    streamWriteReset(true);
    return;
  }
  // Corps vide : cree/ecrase le document avec un contenu vide.
  if (!docSaveBegin(request, 0)) {
    sendStreamError(request);
    streamWriteReset(true);
    return;
  }
  streamWrite.ready = true;
  docSaveFinalize(request);
}

static void onDocSaveBody(AsyncWebServerRequest *request, uint8_t *data,
                          size_t len, size_t index, size_t total) {
  if (index == 0) {
    if (streamWrite.active) streamWriteReset(true);
    streamWrite.error = 0;
    if (!docSaveBegin(request, total)) return;  // le handler final repondra
    request->onDisconnect([]() {
      if (streamWrite.active && !streamWrite.isFs) streamWriteReset(true);
    });
  }
  if (!streamWrite.active || streamWrite.isFs || streamWrite.error) return;
  if (index + len > MAX_DOC_BYTES) {
    streamWrite.error = 413;
    return;
  }
  if (streamWrite.file.write(data, len) != len) {
    streamWrite.error = 500;
    return;
  }
  streamWrite.written += len;
  if (index + len >= streamWrite.total) {
    streamWrite.file.close();
    streamWrite.ready = true;
  }
}

// ------------------------------------------------------------
//  Edition live en RAM
// ------------------------------------------------------------
struct LiveUploadCtx {
  bool     active;
  bool     ready;
  uint16_t error;
  char    *buf;
  size_t   total;
  size_t   written;
  char     owner[21];
  char     id[25];
  char     editor[21];
};
static LiveUploadCtx liveUpload;

static void liveUploadAbort() {
  if (liveUpload.buf) free(liveUpload.buf);
  liveUpload.buf    = nullptr;
  liveUpload.active = false;
  liveUpload.ready  = false;
  liveUpload.error  = 0;
}

static void sendLiveError(AsyncWebServerRequest *request) {
  uint16_t e = liveUpload.error;
  liveUpload.error = 0;
  switch (e) {
    case 401:
      sendUnauthorized(request);
      break;
    case 404:
      sendJson(request, 404,
               "{\"ok\":false,\"message\":\"Document not found.\"}");
      break;
    case 413:
      sendJson(request, 413,
               "{\"ok\":false,\"message\":\"Document too large (16 KB max).\"}");
      break;
    case 503:
      sendJson(request, 503,
               "{\"ok\":false,\"message\":\"Too many open documents.\"}");
      break;
    default:
      sendJson(request, 500,
               "{\"ok\":false,\"message\":\"Not enough memory.\"}");
      break;
  }
}

static bool liveUploadBegin(AsyncWebServerRequest *request, size_t total) {
  Session *s = sessionFromRequest(request);
  if (!s) { liveUpload.error = 401; return false; }

  String id    = request->hasParam("id") ? request->getParam("id")->value() : "";
  String owner = request->hasParam("owner") ? request->getParam("owner")->value() : "";
  DocInfo info;
  if (!loadDocInfo(id, owner, s, info)) {
    liveUpload.error = 404;
    return false;
  }
  if (total > MAX_DOC_BYTES) { liveUpload.error = 413; return false; }
  char *buf = (char *)malloc(total + 1);
  if (!buf) { liveUpload.error = 500; return false; }
  buf[0] = '\0';
  liveUpload.active  = true;
  liveUpload.ready   = false;
  liveUpload.error   = 0;
  liveUpload.buf     = buf;
  liveUpload.total   = total;
  liveUpload.written = 0;
  strlcpy(liveUpload.owner, owner.c_str(), sizeof(liveUpload.owner));
  strlcpy(liveUpload.id, id.c_str(), sizeof(liveUpload.id));
  strlcpy(liveUpload.editor, s->pseudo, sizeof(liveUpload.editor));
  return true;
}

static void liveUploadCommit(AsyncWebServerRequest *request) {
  String id     = liveUpload.id;
  String owner  = liveUpload.owner;
  String editor = liveUpload.editor;
  size_t len    = liveUpload.written;
  char  *buf    = liveUpload.buf;
  buf[len] = '\0';
  LiveDoc *d = liveDocEnsure(id, owner);
  if (!d) {
    liveUploadAbort();
    sendJson(request, 503,
             "{\"ok\":false,\"message\":\"Too many open documents.\"}");
    return;
  }
  if (d->content) free(d->content);
  d->content = buf;
  d->len     = len;
  d->version++;
  d->updatedAt = millis();
  strlcpy(d->editor, editor.c_str(), sizeof(d->editor));
  liveUpload.buf    = nullptr;
  liveUpload.active = false;
  liveUpload.ready  = false;
  liveUpload.error  = 0;
  char out[96];
  snprintf(out, sizeof(out), "{\"ok\":true,\"version\":%lu}",
           (unsigned long)d->version);
  sendJson(request, 200, out);
}

// Handler final (apres le corps) : commit ou erreur.
static void onDocLiveStart(AsyncWebServerRequest *request) {
  if (liveUpload.active) {
    if (liveUpload.error) {
      sendLiveError(request);
      liveUploadAbort();
      return;
    }
    if (liveUpload.ready) {
      liveUploadCommit(request);
      return;
    }
    liveUploadAbort();
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Incomplete body.\"}");
    return;
  }
  if (liveUpload.error) {
    sendLiveError(request);
    return;
  }
  if (!liveUploadBegin(request, 0)) {
    sendLiveError(request);
    return;
  }
  liveUpload.ready = true;
  liveUploadCommit(request);
}

static void onDocLiveBody(AsyncWebServerRequest *request, uint8_t *data,
                          size_t len, size_t index, size_t total) {
  if (index == 0) {
    if (liveUpload.active) liveUploadAbort();
    liveUpload.error = 0;
    if (!liveUploadBegin(request, total)) return;
    request->onDisconnect([]() {
      if (liveUpload.active) liveUploadAbort();
    });
  }
  if (!liveUpload.active || liveUpload.error) return;
  if (index + len > MAX_DOC_BYTES) {
    liveUpload.error = 413;
    return;
  }
  memcpy(liveUpload.buf + index, data, len);
  liveUpload.written += len;
  if (index + len >= liveUpload.total) liveUpload.ready = true;
}

static void handleDocLiveGet(AsyncWebServerRequest *request) {
  Session *s = sessionFromRequestOrQuery(request);
  if (!s) { sendUnauthorized(request); return; }
  String id    = request->hasParam("id") ? request->getParam("id")->value() : "";
  String owner = request->hasParam("owner") ? request->getParam("owner")->value() : "";
  DocInfo info;
  if (!loadDocInfo(id, owner, s, info)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Document not found.\"}");
    return;
  }
  uint32_t since = 0;
  if (request->hasParam("since")) {
    since = (uint32_t)request->getParam("since")->value().toInt();
  }
  LiveDoc *d = liveDocEnsure(id, owner);
  if (!d) {
    sendJson(request, 503,
             "{\"ok\":false,\"message\":\"Too many open documents.\"}");
    return;
  }
  if (since == d->version) {
    AsyncWebServerResponse *r = request->beginResponse(204);
    if (!r) return;
    r->addHeader("X-Doc-Version", String((unsigned long)d->version));
    r->addHeader("X-Doc-Editor", String(d->editor));
    r->addHeader("Cache-Control", "no-store");
    request->send(r);
    return;
  }
  AsyncWebServerResponse *r = request->beginResponse(
      200, "text/plain; charset=utf-8", (const uint8_t *)d->content, d->len);
  if (!r) return;
  r->addHeader("X-Doc-Version", String((unsigned long)d->version));
  r->addHeader("X-Doc-Editor", String(d->editor));
  r->addHeader("Cache-Control", "no-store");
  r->addHeader("X-Content-Type-Options", "nosniff");
  request->send(r);
}

// ------------------------------------------------------------
//  Explorateur de fichiers admin
// ------------------------------------------------------------
static bool validFsPath(const String &p, bool allowRoot) {
  if (!p.startsWith("/")) return false;
  if (p.length() > 96) return false;
  if (p == "/") return allowRoot;
  if (p.indexOf("..") >= 0 || p.indexOf('\\') >= 0) return false;
  for (size_t i = 0; i < p.length(); i++) {
    char c = p[i];
    if ((unsigned char)c < 0x20) return false;
    if (c == '"' || c == '\'' || c == '*' || c == '?' || c == '|' ||
        c == ':') {
      return false;
    }
  }
  return true;
}

static bool fsPathProtected(const String &p) {
  return p == "/" || p == COMPTES_DIR || p == HIST_DIR || p == FILES_DIR ||
         p == DOCS_DIR || p == "/index.html" || p == "/chat.html" ||
         p == "/doc.html" || p == USERS_FILE;
}

static bool fsRemoveRecursive(const String &path, int depth) {
  if (depth > 8) return false;
  File f = LittleFS.open(path);
  if (!f) return false;
  if (!f.isDirectory()) {
    f.close();
    return LittleFS.remove(path);
  }
  String names[48];
  size_t n = 0;
  for (File e = f.openNextFile(); e && n < 48; e = f.openNextFile()) {
    names[n++] = baseNameOf(String(e.name()));
    e.close();
  }
  f.close();
  bool ok = true;
  for (size_t i = 0; i < n; i++) {
    if (!names[i].length()) continue;
    if (!fsRemoveRecursive(path + "/" + names[i], depth + 1)) ok = false;
  }
  return LittleFS.rmdir(path) && ok;
}

static void handleFsList(AsyncWebServerRequest *request) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  if (!s->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }
  String path = request->hasParam("path") ? request->getParam("path")->value() : "/";
  if (!validFsPath(path, true)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid path.\"}");
    return;
  }
  File dir = LittleFS.open(path);
  if (!dir || !dir.isDirectory()) {
    if (dir) dir.close();
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Folder not found.\"}");
    return;
  }

  String out;
  out.reserve(4096);
  out  = "{\"ok\":true,\"path\":\"";
  out += jsonEscapeStr(path);
  out += "\",\"entries\":[";
  bool first = true;
  size_t n = 0;
  for (File f = dir.openNextFile(); f && n < 200; f = dir.openNextFile()) {
    String name = baseNameOf(String(f.name()));
    bool isDir  = f.isDirectory();
    size_t size = isDir ? 0 : f.size();
    f.close();
    if (!name.length()) continue;
    if (!first) out += ',';
    first = false;
    out += "{\"name\":\"";
    out += jsonEscapeStr(name);
    out += "\",\"dir\":";
    out += isDir ? "true" : "false";
    out += ",\"size\":";
    out += String((unsigned)size);
    out += "}";
    n++;
  }
  dir.close();
  out += "],\"total\":";
  out += String((unsigned)LittleFS.totalBytes());
  out += ",\"used\":";
  out += String((unsigned)LittleFS.usedBytes());
  out += "}";
  sendJson(request, 200, out.c_str());
}

static void handleFsRead(AsyncWebServerRequest *request) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  if (!s->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }
  String path = request->hasParam("path") ? request->getParam("path")->value() : "";
  if (!validFsPath(path, false)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid path.\"}");
    return;
  }
  File f = LittleFS.open(path, "r");
  if (!f) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"File not found.\"}");
    return;
  }
  size_t size = f.size();
  bool isDir = f.isDirectory();
  f.close();
  if (isDir) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"That is a folder.\"}");
    return;
  }
  if (size > MAX_FS_EDIT_BYTES) {
    sendJson(request, 413,
             "{\"ok\":false,\"message\":\"File too large for the editor (32 KB max).\"}");
    return;
  }
  if (sendEmptyFile(request, path, "text/plain; charset=utf-8")) return;
  AsyncWebServerResponse *r =
      request->beginResponse(LittleFS, path, "text/plain; charset=utf-8");
  if (!r) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot read.\"}");
    return;
  }
  r->addHeader("Cache-Control", "no-store");
  r->addHeader("X-Content-Type-Options", "nosniff");
  request->send(r);
}

static void sendFsWriteError(AsyncWebServerRequest *request) {
  uint16_t e = streamWrite.error;
  streamWrite.error = 0;
  switch (e) {
    case 401:
      sendUnauthorized(request);
      break;
    case 403:
      sendJson(request, 403,
               "{\"ok\":false,\"message\":\"Admin only.\"}");
      break;
    case 400:
      sendJson(request, 400,
               "{\"ok\":false,\"message\":\"Path not allowed.\"}");
      break;
    case 413:
      sendJson(request, 413,
               "{\"ok\":false,\"message\":\"File too large (32 KB max).\"}");
      break;
    default:
      sendJson(request, 500,
               "{\"ok\":false,\"message\":\"Cannot write (folder missing?).\"}");
      break;
  }
}

static bool fsWriteBegin(AsyncWebServerRequest *request, size_t total) {
  Session *s = sessionFromRequest(request);
  if (!s) { streamWrite.error = 401; return false; }
  if (!s->isAdmin) { streamWrite.error = 403; return false; }
  String path = request->hasParam("path") ? request->getParam("path")->value() : "";
  if (!validFsPath(path, false) || fsPathProtected(path) ||
      path == USERS_FILE || path == "/users.json") {
    streamWrite.error = 400;
    return false;
  }
  File probe = LittleFS.open(path, "r");
  if (probe) {
    bool isDir = probe.isDirectory();
    probe.close();
    if (isDir) {
      streamWrite.error = 400;
      return false;
    }
  }
  if (total > MAX_FS_EDIT_BYTES) {
    streamWrite.error = 413;
    return false;
  }
  String tmp = path + ".tmp";
  File f = LittleFS.open(tmp, "w");
  if (!f) {
    streamWrite.error = 500;
    return false;
  }
  streamWrite.active    = true;
  streamWrite.isFs      = true;
  streamWrite.ready     = false;
  streamWrite.error     = 0;
  streamWrite.file      = f;
  streamWrite.total     = total;
  streamWrite.written   = 0;
  streamWrite.tmpPath   = tmp;
  streamWrite.finalPath = path;
  return true;
}

static void fsWriteFinalize(AsyncWebServerRequest *request) {
  streamWrite.file.close();
  LittleFS.remove(streamWrite.finalPath);
  bool ok = LittleFS.rename(streamWrite.tmpPath, streamWrite.finalPath);
  size_t size = streamWrite.written;
  streamWriteReset(false);
  if (!ok) {
    sendJson(request, 500,
             "{\"ok\":false,\"message\":\"Cannot save.\"}");
    return;
  }
  char out[96];
  snprintf(out, sizeof(out), "{\"ok\":true,\"size\":%u}", (unsigned)size);
  sendJson(request, 200, out);
}

// Handler final (apres le corps) : finalise l'ecriture du fichier admin.
static void onFsWriteStart(AsyncWebServerRequest *request) {
  if (streamWrite.active && streamWrite.isFs) {
    if (streamWrite.error) {
      sendFsWriteError(request);
      streamWriteReset(true);
      return;
    }
    if (streamWrite.ready) {
      fsWriteFinalize(request);
      return;
    }
    streamWriteReset(true);
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Incomplete body.\"}");
    return;
  }
  if (streamWrite.error) {
    sendFsWriteError(request);
    streamWriteReset(true);
    return;
  }
  if (!fsWriteBegin(request, 0)) {
    sendFsWriteError(request);
    streamWriteReset(true);
    return;
  }
  streamWrite.ready = true;
  fsWriteFinalize(request);
}

static void onFsWriteBody(AsyncWebServerRequest *request, uint8_t *data,
                          size_t len, size_t index, size_t total) {
  if (index == 0) {
    if (streamWrite.active) streamWriteReset(true);
    streamWrite.error = 0;
    if (!fsWriteBegin(request, total)) return;
    request->onDisconnect([]() {
      if (streamWrite.active && streamWrite.isFs) streamWriteReset(true);
    });
  }
  if (!streamWrite.active || !streamWrite.isFs || streamWrite.error) return;
  if (index + len > MAX_FS_EDIT_BYTES) {
    streamWrite.error = 413;
    return;
  }
  if (streamWrite.file.write(data, len) != len) {
    streamWrite.error = 500;
    return;
  }
  streamWrite.written += len;
  if (index + len >= streamWrite.total) {
    streamWrite.file.close();
    streamWrite.ready = true;
  }
}

static void handleFsMkdir(AsyncWebServerRequest *request, const char *body) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  if (!s->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }
  SmallJsonDoc in;
  if (deserializeJson(in, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }
  String path = in["path"] | "";
  if (!validFsPath(path, false) || LittleFS.exists(path)) {
    sendJson(request, 400,
             "{\"ok\":false,\"message\":\"Invalid path or already exists.\"}");
    return;
  }
  if (!LittleFS.mkdir(path)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Cannot create.\"}");
    return;
  }
  sendJson(request, 200, "{\"ok\":true}");
}

static void handleFsDelete(AsyncWebServerRequest *request, const char *body) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  if (!s->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }
  SmallJsonDoc in;
  if (deserializeJson(in, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }
  String path = in["path"] | "";
  if (!validFsPath(path, false) || fsPathProtected(path)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Path not allowed.\"}");
    return;
  }
  if (!LittleFS.exists(path)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Not found.\"}");
    return;
  }
  if (!fsRemoveRecursive(path, 0)) {
    sendJson(request, 500,
             "{\"ok\":false,\"message\":\"Deletion incomplete.\"}");
    return;
  }
  sendJson(request, 200, "{\"ok\":true}");
}

static void handleFsRename(AsyncWebServerRequest *request, const char *body) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  if (!s->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }
  SmallJsonDoc in;
  if (deserializeJson(in, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }
  String from = in["from"] | "";
  String to   = in["to"] | "";
  if (!validFsPath(from, false) || !validFsPath(to, false) ||
      fsPathProtected(from) || fsPathProtected(to)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Path not allowed.\"}");
    return;
  }
  if (!LittleFS.exists(from)) {
    sendJson(request, 404, "{\"ok\":false,\"message\":\"Source not found.\"}");
    return;
  }
  if (LittleFS.exists(to)) {
    sendJson(request, 409, "{\"ok\":false,\"message\":\"Destination already exists.\"}");
    return;
  }
  if (!LittleFS.rename(from, to)) {
    sendJson(request, 500, "{\"ok\":false,\"message\":\"Rename failed.\"}");
    return;
  }
  sendJson(request, 200, "{\"ok\":true}");
}

// ------------------------------------------------------------
//  Maintenance : effacement des messages et des comptes
// ------------------------------------------------------------
static void handleAdminWipe(AsyncWebServerRequest *request, const char *body) {
  Session *s = sessionFromRequest(request);
  if (!s) { sendUnauthorized(request); return; }
  if (!s->isAdmin) {
    sendJson(request, 403, "{\"ok\":false,\"message\":\"Admin only.\"}");
    return;
  }
  SmallJsonDoc in;
  if (deserializeJson(in, body)) {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Invalid JSON.\"}");
    return;
  }
  String action = in["action"] | "";
  if (action != "messages" && action != "all") {
    sendJson(request, 400, "{\"ok\":false,\"message\":\"Unknown action.\"}");
    return;
  }

  // Messages : vide l'historique en RAM et sur LittleFS.
  for (size_t i = 0; i < MAX_HISTORY; i++) {
    historyBuf[i].from = "";
    historyBuf[i].text = "";
    historyBuf[i].replyName = "";
    historyBuf[i].replyText = "";
    historyBuf[i].ts = 0;
    historyBuf[i].seq = 0;
    historyBuf[i].reactThumbs = 0;
    historyBuf[i].reactHeart = 0;
    historyBuf[i].reactLaugh = 0;
    historyBuf[i].reactSeq = 0;
  }
  historyCount = 0;
  historyNext  = 0;
  saveHistory();

  size_t removed = 0;
  if (action == "all") {
    JsonDoc db;
    if (!loadDb(db)) {
      sendJson(request, 500,
               "{\"ok\":false,\"message\":\"Cannot read accounts.\"}");
      return;
    }
    JsonArray users = db["users"].as<JsonArray>();
    for (size_t i = users.size(); i > 0; i--) {
      JsonObject u = users[i - 1];
      const char *pseudo = u["pseudo"] | "";
      if (!*pseudo || strcasecmp(pseudo, s->pseudo) == 0) continue;
      revokeUserSessions(pseudo);
      // Supprime aussi ses documents.
      fsRemoveRecursive(docDirFor(String(pseudo)), 0);
      users.remove(i - 1);
      removed++;
    }
    db["servers"].to<JsonArray>();
    if (!saveDb(db)) {
      sendJson(request, 500,
               "{\"ok\":false,\"message\":\"Cannot write accounts.\"}");
      return;
    }
    // Toutes les sessions autres que celle de l'admin appelant.
    for (size_t i = 0; i < MAX_SESSIONS; i++) {
      if (sessions[i].used &&
          strcasecmp(sessions[i].pseudo, s->pseudo) != 0) {
        sessions[i].used = false;
      }
    }
    for (size_t i = 0; i < sizeof(activeGames) / sizeof(activeGames[0]); i++) {
      activeGames[i].active = false;
    }
    for (size_t i = 0; i < sizeof(gameQueue) / sizeof(gameQueue[0]); i++) {
      gameQueue[i].active = false;
    }
    for (size_t i = 0; i < MAX_WS_USERS; i++) {
      if (pollUsers[i].active &&
          strcasecmp(pollUsers[i].pseudo, s->pseudo) != 0) {
        pollUsers[i].active = false;
      }
    }
    for (size_t i = 0; i < MAX_LIVE_DOCS; i++) {
      if (liveDocs[i].active &&
          strcasecmp(liveDocs[i].owner, s->pseudo) != 0) {
        if (liveDocs[i].content) free(liveDocs[i].content);
        liveDocs[i].content = nullptr;
        liveDocs[i].len = 0;
        liveDocs[i].active = false;
      }
    }
    broadcastUsersList();
  }

  char out[128];
  snprintf(out, sizeof(out),
           "{\"ok\":true,\"messages_cleared\":true,\"users_removed\":%u}",
           (unsigned)removed);
  sendJson(request, 200, out);
}

// ------------------------------------------------------------
//  Routes HTTP
// ------------------------------------------------------------
static void setupRoutes() {
  server.on("/", HTTP_GET, [](AsyncWebServerRequest *request) {
    sendHtml(request, "/index.html");
  });

  server.on("/chat", HTTP_GET, [](AsyncWebServerRequest *request) {
    sendHtml(request, "/chat.html");
  });

  server.on("/doc", HTTP_GET, [](AsyncWebServerRequest *request) {
    sendHtml(request, "/doc.html");
  });

  // Ne divulgue pas l'IP privee du reseau local (information interne).
  server.on("/api/ping", HTTP_GET, [](AsyncWebServerRequest *request) {
    char body[160];
    snprintf(body, sizeof(body),
             "{\"ok\":true,\"fw\":\"%s\",\"fs\":{\"total\":%u,\"used\":%u}}",
             FW_VERSION,
             (unsigned)LittleFS.totalBytes(),
             (unsigned)LittleFS.usedBytes());
    sendJson(request, 200, body);
  });

  server.on("/api/register", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/login", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/profile/update", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/profile/delete", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/profile", HTTP_GET, handleProfileGet);
  server.on("/api/troll", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/servers", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/servers/invite", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/servers/delete", HTTP_POST, prepareApiRequest, nullptr, onApiBody);

  server.on("/api/servers", HTTP_GET, handleServersList);
  server.on("/api/chat/poll", HTTP_GET, handleChatPoll);
  server.on("/api/chat/history", HTTP_GET, handleChatHistory);
  server.on("/api/chat/send", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/chat/game", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/chat/typing", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/chat/delete", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/chat/reaction", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/admin/restart", HTTP_GET, handleAdminRestart);
  server.on("/api/admin/add", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/admin/delete", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/admin/users", HTTP_GET, handleAdminUsers);
  server.on("/api/admin/cmd", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/admin/troll", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/admin/cpu", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/admin/stats", HTTP_GET, handleAdminStats);
  server.on("/api/admin/delete_file", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/upload_txt", HTTP_POST, onTxtComplete, onTxtUpload);
  server.on("/api/admin/upload_page", HTTP_POST, onPageComplete, onPageUpload);
  server.on("/api/admin/files", HTTP_GET, [](AsyncWebServerRequest *request) {
    handleFilesList(request, true);
  });
  server.on("/api/files", HTTP_GET, [](AsyncWebServerRequest *request) {
    handleFilesList(request, false);
  });
  server.on("/api/download_txt", HTTP_GET, handleDownloadTxt);
  server.on("/api/logout", HTTP_POST, handleLogout);
  server.on("/api/logout_all", HTTP_POST, handleLogoutAll);

  // Bibliotheque chess.js servie depuis LittleFS (fallback hors-ligne du CDN).
  server.on("/chess.js", HTTP_GET, [](AsyncWebServerRequest *request) {
    const char *path = "/chess.js";
    if (!LittleFS.exists(path)) {
      request->send(404, "text/plain; charset=utf-8", "404 - chess.js absent");
      return;
    }
    AsyncWebServerResponse *r =
        request->beginResponse(LittleFS, path, "application/javascript; charset=utf-8");
    if (!r) {
      request->send(500, "text/plain; charset=utf-8", "500 - lecture impossible");
      return;
    }
    r->addHeader("Cache-Control", "public, max-age=86400");
    r->addHeader("X-Content-Type-Options", "nosniff");
    request->send(r);
  });

  // Documents collaboratifs (/doc)
  server.on("/api/doc/list", HTTP_GET, handleDocList);
  server.on("/api/doc/meta", HTTP_GET, handleDocMeta);
  server.on("/api/doc/raw", HTTP_GET, handleDocRaw);
  server.on("/api/doc/live", HTTP_GET, handleDocLiveGet);
  server.on("/api/doc/live", HTTP_POST, onDocLiveStart, nullptr, onDocLiveBody);
  server.on("/api/doc/save", HTTP_POST, onDocSaveStart, nullptr, onDocSaveBody);
  server.on("/api/doc/create", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/doc/share", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/doc/delete", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/doc/rename", HTTP_POST, prepareApiRequest, nullptr, onApiBody);

  // Explorateur de fichiers administrateur
  // Routes specifiques AVANT la route generique /api/admin/fs
  server.on("/api/admin/fs/read", HTTP_GET, handleFsRead);
  server.on("/api/admin/fs/write", HTTP_POST, onFsWriteStart, nullptr, onFsWriteBody);
  server.on("/api/admin/fs/mkdir", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/admin/fs/delete", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/admin/fs/rename", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/admin/fs/maintenance", HTTP_POST, prepareApiRequest, nullptr, onApiBody);
  server.on("/api/admin/fs", HTTP_GET, handleFsList);

  server.on("/favicon.ico", HTTP_GET, [](AsyncWebServerRequest *request) {
    request->send(204);
  });

  server.onNotFound([](AsyncWebServerRequest *request) {
    if (request->url().startsWith("/api/")) {
      sendJson(request, 404, "{\"ok\":false,\"error\":\"not_found\"}");
    } else {
      request->send(404, "text/plain; charset=utf-8", "404 - Page not found");
    }
  });
}

// ------------------------------------------------------------
//  Heure locale (NTP + fuseau Europe/Paris)
// ------------------------------------------------------------
static bool timeIsValid() {
  return (uint32_t)time(nullptr) >= 1700000000UL;
}

static void printCurrentTime() {
  time_t now = time(nullptr);
  if (now < 1700000000) {
    logPrintln("[NTP] Clock not synced (WiFi/NTP unavailable), retrying...");
    return;
  }
  struct tm localTime;
  localtime_r(&now, &localTime);
  char buffer[48];
  strftime(buffer, sizeof(buffer), "%d/%m/%Y %H:%M:%S", &localTime);
  logPrintf("[NTP] Local time (Paris): %s\n", buffer);
  logPrintf("[NTP] Epoch timestamp: %lu\n", (unsigned long)now);
}

static uint32_t lastNtpAttempt = 0;
static bool     ntpTimeReported = false;

// ============================================================
//  Interface locale : ecran OLED SSD1306 128x64 (jaune 0-15, bleu 16-63)
//  + clavier 4x4 style Bruce firmware (menu horizontal carousel)
//  - 2 = haut        - 8 = bas
//  - 4 = gauche      - 6 = droite
//  - 5 = OK / valider   - A = retour / annuler
//  - * = HOME (retour horloge)
//  - 0 = veille forcee
//  - D = infos systeme
// ============================================================
Adafruit_SSD1306 oled(OLED_WIDTH, OLED_HEIGHT, &Wire, -1);

static const char KEYPAD_MAP[4][4] = {
  {'1', '2', '3', 'A'},
  {'4', '5', '6', 'B'},
  {'7', '8', '9', 'C'},
  {'*', '0', '#', 'D'}
};

static bool     oledReady      = false;
static bool     screenPowered  = true;
static bool     manualOff      = false;
static uint32_t lastInputMs    = 0;
static uint32_t lastDrawMs     = 0;
static uint32_t bootAnimStart  = 0;
static uint8_t  bootAnimPhase  = 0;

// --- Menus carousel (style Bruce) ---
enum UiPage : uint8_t {
  PG_CLOCK    = 0,
  PG_MAINMENU = 1,
  PG_USERS    = 2,
  PG_SERVER   = 3,
  PG_SYSTEM   = 4,
  PG_ACTIONS  = 5,
  PG_CONFIRM  = 6
};
static UiPage uiPage = PG_CLOCK;

// Forward declarations
static void uiApplyHistoryLimit(size_t value);
static void askConfirm(const char *msg, void (*yes)(), UiPage ret);

// ----- Menu principal (liste verticale) -----
static const char *const MENU_ITEMS[] = {
  "Users",
  "Server",
  "System",
  "Actions",
  "Screen sleep"
};
static constexpr uint8_t MENU_COUNT = 5;
static int8_t menuSel = 0;

// Users submenu
enum UserAction : uint8_t { UA_NONE, UA_LIST, UA_ADD_ADMIN, UA_DEL_ADMIN, UA_DELETE };
static const char *const USER_ITEMS[] = {
  "List",
  "Promote admin",
  "Demote admin",
  "Delete"
};
static constexpr uint8_t USER_COUNT = 4;
static int8_t userSel = -1;

// Server submenu
static const char *const SRV_ITEMS[] = {
  "IP / WiFi",
  "Online users",
  "RAM / FS",
  "Limite msg",
  "Restart"
};
static constexpr uint8_t SRV_COUNT = 5;
static int8_t srvSel = -1;

// System submenu
static const char *const SYS_ITEMS[] = {
  "Info",
  "CPU freq",
  "Uptime"
};
static constexpr uint8_t SYS_COUNT = 3;
static int8_t sysSel = -1;

// Actions submenu (dangerous)
static const char *const ACT_ITEMS[] = {
  "Reset DB",
  "Format FS"
};
static constexpr uint8_t ACT_COUNT = 2;
static int8_t actSel = -1;

// Confirm dialog
static const char *confirmMsg = "";
static void (*confirmYes)() = nullptr;
static UiPage confirmReturn = PG_CLOCK;

// Temp buffers
static char buf0[28], buf1[28], buf2[28], buf3[28], buf4[28];

// ------------------------------------------------------------
//  Helpers temps / systeme
// ------------------------------------------------------------
static void uiFormatClock(char *out, size_t cap) {
  time_t now = time(nullptr);
  if (now < 1700000000) { strlcpy(out, "--:--", cap); return; }
  struct tm lt; localtime_r(&now, &lt);
  strftime(out, cap, "%H:%M", &lt);
}

static void uiFormatDate(char *out, size_t cap) {
  static const char *days[]   = {"Sun","Mon","Tue","Wed","Thu","Fri","Sat"};
  static const char *months[] = {"Jan","Feb","Mar","Apr","May","Jun",
                                 "Jul","Aug","Sep","Oct","Nov","Dec"};
  time_t now = time(nullptr);
  if (now < 1700000000) { strlcpy(out, "Time not synced", cap); return; }
  struct tm lt; localtime_r(&now, &lt);
  snprintf(out, cap, "%s %02d %s %04d", days[lt.tm_wday%7], lt.tm_mday,
           months[lt.tm_mon%12], lt.tm_year+1900);
}

static void uiFormatUptime(char *out, size_t cap) {
  uint32_t s = millis()/1000UL, d=s/86400UL, h=(s%86400UL)/3600UL, m=(s%3600UL)/60UL;
  if (d) snprintf(out,cap,"%luj %02lu:%02lu",(unsigned long)d,(unsigned long)h,(unsigned long)m);
  else snprintf(out,cap,"%02lu:%02lu:%02lu",(unsigned long)h,(unsigned long)m,(unsigned long)(s%60UL));
}

static uint16_t uiOnlineCount() {
  uint16_t n=0; for(size_t i=0;i<MAX_WS_USERS;i++){ if(wsUsers[i].active)n++; if(pollUsers[i].active)n++; } return n;
}

// ------------------------------------------------------------
//  Clavier 4x4 (scan non bloquant, anti-rebond)
// ------------------------------------------------------------
static char keypadReadRaw() {
  char found=0; const uint8_t colCount = KEYPAD_USE_COL34 ? 4 : 2;
  for(uint8_t r=0;r<4 && !found;r++){
    for(uint8_t i=0;i<4;i++) digitalWrite(KEYPAD_ROW_PINS[i], (i==r)?LOW:HIGH);
    delayMicroseconds(80);
    for(uint8_t c=0;c<colCount;c++) if(digitalRead(KEYPAD_COL_PINS[c])==LOW){ found=KEYPAD_MAP[r][c]; break; }
  }
  for(uint8_t i=0;i<4;i++) digitalWrite(KEYPAD_ROW_PINS[i], HIGH);
  return found;
}

static char keypadPoll() {
  static char lastRaw=0; static uint32_t stableSince=0; static bool armed=true;
  char raw=keypadReadRaw(); uint32_t now=millis();
  if(raw!=lastRaw){ lastRaw=raw; stableSince=now; }
  if((uint32_t)(now-stableSince)<30) return 0;
  if(raw && armed){ armed=false; return raw; }
  if(!raw) armed=true;
  return 0;
}

// ------------------------------------------------------------
//  Veille / reveil
// ------------------------------------------------------------
static bool uiNightMode() {
  if(!timeIsValid()) return false;
  time_t now=time(nullptr); struct tm lt; localtime_r(&now,&lt);
  uint8_t h=(uint8_t)lt.tm_hour;
  if(SCREEN_NIGHT_START_H<=SCREEN_NIGHT_END_H) return h>=SCREEN_NIGHT_START_H && h<SCREEN_NIGHT_END_H;
  return h>=SCREEN_NIGHT_START_H || h<SCREEN_NIGHT_END_H;
}

static void screenSetPower(bool on) {
  if(!oledReady){ screenPowered=on; return; }
  if(on) oled.ssd1306_command(SSD1306_DISPLAYON);
  else   oled.ssd1306_command(SSD1306_DISPLAYOFF);
  screenPowered=on; lastDrawMs=0; if(on) lastInputMs=millis();
}

// ------------------------------------------------------------
//  Dessin zones couleur (jaune lignes 0-15, bleu 16-63)
// ------------------------------------------------------------
static void drawYellowBar(const char *txt, uint8_t textSize=1) {
  oled.fillRect(0, 0, 128, 16, SSD1306_WHITE);
  oled.setTextSize(textSize); oled.setTextColor(SSD1306_BLACK);
  int16_t w = (int16_t)strlen(txt) * 6 * textSize;
  oled.setCursor((128-w)/2, (16-8*textSize)/2); oled.print(txt);
  oled.setTextColor(SSD1306_WHITE);
}

static void drawBlueArea() {
  // rien : on dessine par-dessus dans les fonctions specifiques
}

// Barre titre jaune (lignes 0-15) - pour sous-menus
static void drawTitleBar(const char *txt) {
  drawYellowBar(txt);
}

// Liste verticale generique (titre jaune + items)
static void drawList(const char *title, const char *const *items, uint8_t count, int8_t sel) {
  oled.clearDisplay();
  drawTitleBar(title);
  oled.fillRect(0, 16, 128, 48, SSD1306_BLACK);
  oled.setTextSize(1); oled.setTextColor(SSD1306_WHITE);

  int8_t start = (sel >= 3) ? sel - 3 : 0;
  for (uint8_t row = 0; row < 4; row++) {
    int8_t idx = start + row;
    if (idx >= count) break;
    int16_t y = 20 + row * 10;
    if (idx == sel) {
      oled.fillRect(0, y - 1, 128, 9, SSD1306_WHITE);
      oled.setTextColor(SSD1306_BLACK);
    }
    oled.setCursor(4, y);
    oled.print(items[idx]);
    oled.setTextColor(SSD1306_WHITE);
  }
  if (start > 0) { oled.setCursor(120, 18); oled.print("^"); }
  if (start + 4 < count) { oled.setCursor(120, 50); oled.print("v"); }
  oled.display();
}

// ------------------------------------------------------------
//  Ecrans
// ------------------------------------------------------------
static void drawClock() {
  oled.clearDisplay();
  oled.setTextColor(SSD1306_WHITE);

  char clk[8]; uiFormatClock(clk,sizeof(clk));
  oled.setTextSize(4); int16_t cw=strlen(clk)*24; oled.setCursor((128-cw)/2, 2); oled.print(clk);
  oled.setTextSize(1);
  char date[34]; uiFormatDate(date,sizeof(date)); int16_t dw=strlen(date)*6; oled.setCursor((128-dw)/2, 37); oled.print(date);
  if(WiFi.status()==WL_CONNECTED) snprintf(buf0,sizeof(buf0),"IP %s",WiFi.localIP().toString().c_str());
  else strlcpy(buf0,"WiFi offline",sizeof(buf0));
  oled.setCursor(0,48); oled.print(buf0);
  oled.setCursor(0,56); oled.print("* menu  0 sleep");
  oled.display();
}

static void drawUserList() {
  drawYellowBar("USERS");
  oled.fillRect(0,16,128,48,SSD1306_BLACK);
  JsonDoc db; uint8_t y=20;
  if(loadDb(db)){
    JsonArray users = db["users"].as<JsonArray>();
    for(JsonObject u: users){
      if(y>56) break;
      const char *p = u["pseudo"]|""; bool ad = u["is_admin"]|false; bool on = isUserOnline(p);
      snprintf(buf0,sizeof(buf0),"%s%s%s", ad?"A ":"", p, on?" ●":"");
      oled.setCursor(4,y); oled.print(buf0); y+=10;
    }
  }
  oled.setCursor(0,56); oled.print("A back * home");
  oled.display();
}

static void drawServerInfo() {
  drawYellowBar("SERVER");
  oled.fillRect(0,16,128,48,SSD1306_BLACK);
  if(WiFi.status()==WL_CONNECTED) snprintf(buf0,sizeof(buf0),"IP %s",WiFi.localIP().toString().c_str());
  else strlcpy(buf0,"IP offline",sizeof(buf0));
  snprintf(buf1,sizeof(buf1),"Online: %u",(unsigned)uiOnlineCount());
  snprintf(buf2,sizeof(buf2),"RAM: %u Ko",(unsigned)(ESP.getFreeHeap()/1024));
  snprintf(buf3,sizeof(buf3),"FS: %u/%u Ko",(unsigned)(LittleFS.usedBytes()/1024),(unsigned)(LittleFS.totalBytes()/1024));
  snprintf(buf4,sizeof(buf4),"Limit: %u msg",(unsigned)historyLimit);
  oled.setTextSize(1); oled.setTextColor(SSD1306_WHITE);
  oled.setCursor(4,18); oled.print(buf0);
  oled.setCursor(4,28); oled.print(buf1);
  oled.setCursor(4,38); oled.print(buf2);
  oled.setCursor(4,48); oled.print(buf3);
  oled.setCursor(4,58); oled.print(buf4);
  oled.display();
}

static void drawSystemInfo() {
  drawYellowBar("SYSTEM");
  oled.fillRect(0,16,128,48,SSD1306_BLACK);
  char up[20]; uiFormatUptime(up,sizeof(up));
  snprintf(buf0,sizeof(buf0),"FW %s  CPU %uMHz",FW_VERSION,(unsigned)getCpuFrequencyMhz());
  snprintf(buf1,sizeof(buf1),"Up %s",up);
  snprintf(buf2,sizeof(buf2),"RAM %u/%u Ko",(unsigned)(ESP.getFreeHeap()/1024),(unsigned)(ESP.getHeapSize()/1024));
  snprintf(buf3,sizeof(buf3),"FS %u/%u Ko",(unsigned)(LittleFS.usedBytes()/1024),(unsigned)(LittleFS.totalBytes()/1024));
  snprintf(buf4,sizeof(buf4),"Msg %u  On %u",(unsigned)historyCount,(unsigned)uiOnlineCount());
  oled.setTextSize(1); oled.setTextColor(SSD1306_WHITE);
  oled.setCursor(4,18); oled.print(buf0);
  oled.setCursor(4,28); oled.print(buf1);
  oled.setCursor(4,38); oled.print(buf2);
  oled.setCursor(4,48); oled.print(buf3);
  oled.setCursor(4,58); oled.print(buf4);
  oled.display();
}

static void drawActionItem(const char *title, const char *warn) {
  drawYellowBar(title);
  oled.fillRect(0,16,128,48,SSD1306_BLACK);
  oled.setTextSize(1); oled.setTextColor(SSD1306_WHITE);
  oled.setCursor(4,24); oled.print("WARNING:");
  oled.setCursor(4,34); oled.print(warn);
  oled.setCursor(4,52); oled.print("5=YES  A=NO");
  oled.display();
}

static void drawConfirm() {
  drawYellowBar("CONFIRM");
  oled.fillRect(0,16,128,48,SSD1306_BLACK);
  oled.setTextSize(1); oled.setTextColor(SSD1306_WHITE);
  oled.setCursor(4,24); oled.print(confirmMsg);
  oled.setCursor(4,44); oled.print("5 = YES");
  oled.setCursor(4,54); oled.print("A = NO");
  oled.display();
}

// ------------------------------------------------------------
//  Actions admin (depuis l'ecran)
// ------------------------------------------------------------
static void uiDoListUsers() { uiPage=PG_USERS; userSel=-1; }
static void uiDoServerInfo() { uiPage=PG_SERVER; srvSel=-1; }
static void uiDoSysInfo() { uiPage=PG_SYSTEM; sysSel=-1; }

static void uiDoAddAdmin() {
  // On ne peut pas saisir de pseudo sur clavier 4x4 -> on prend le premier non-admin en ligne
  for(size_t i=0;i<MAX_WS_USERS;i++){
    if(wsUsers[i].active && !isAdminPseudo(wsUsers[i].pseudo)){
      serialSetAdmin(wsUsers[i].pseudo, true); break;
    }
  }
  for(size_t i=0;i<MAX_WS_USERS;i++){
    if(pollUsers[i].active && !isAdminPseudo(pollUsers[i].pseudo)){
      serialSetAdmin(pollUsers[i].pseudo, true); break;
    }
  }
}
static void uiDoDelAdmin() {
  for(int i=MAX_WS_USERS-1;i>=0;i--){
    if(wsUsers[i].active && isAdminPseudo(wsUsers[i].pseudo)){
      serialSetAdmin(wsUsers[i].pseudo, false); break;
    }
  }
  for(int i=MAX_WS_USERS-1;i>=0;i--){
    if(pollUsers[i].active && isAdminPseudo(pollUsers[i].pseudo)){
      serialSetAdmin(pollUsers[i].pseudo, false); break;
    }
  }
}
static void uiDoDeleteUser() {
  // Supprime le premier non-admin en ligne (demo)
  for(size_t i=0;i<MAX_WS_USERS;i++){
    if(wsUsers[i].active && !isAdminPseudo(wsUsers[i].pseudo)){
      serialDeleteAccount(wsUsers[i].pseudo); break;
    }
  }
  for(size_t i=0;i<MAX_WS_USERS;i++){
    if(pollUsers[i].active && !isAdminPseudo(pollUsers[i].pseudo)){
      serialDeleteAccount(pollUsers[i].pseudo); break;
    }
  }
}
static void uiDoReboot() { logPrintln("[UI] Reboot from keypad."); if(oledReady){oled.clearDisplay();oled.display();} delay(200); ESP.restart(); }
static void uiDoResetDB() { serialResetDb(); }
static void uiDoFormatFS() { serialFormatFs(); }
static void uiDoSetCpu80()  { pendingCpuMhz=80;  pendingCpuAt=millis()+500; logPrintln("[UI] CPU -> 80 MHz"); }
static void uiDoSetCpu160() { pendingCpuMhz=160; pendingCpuAt=millis()+500; logPrintln("[UI] CPU -> 160 MHz"); }
static void uiDoSetCpu240() { pendingCpuMhz=240; pendingCpuAt=millis()+500; logPrintln("[UI] CPU -> 240 MHz"); }
static void uiDoSleep() { manualOff=true; screenSetPower(false); uiPage=PG_CLOCK; }

// Helpers admin
static bool isAdminPseudo(const char *p) {
  JsonDoc db; if(!loadDb(db)) return false;
  JsonArray users=db["users"].as<JsonArray>();
  for(JsonObject u:users) if(strcasecmp(u["pseudo"]|"",p)==0) return u["is_admin"]|false;
  return false;
}

// ------------------------------------------------------------
//  Confirm dialog helpers
// ------------------------------------------------------------
static void askConfirm(const char *msg, void (*yes)(), UiPage ret) {
  confirmMsg = msg; confirmYes = yes; confirmReturn = ret; uiPage = PG_CONFIRM;
}

static void uiApplyHistoryLimit(size_t value) {
  if (value < 50) value = 50;
  if (value > 200) value = 200;
  if (value == historyLimit) return;
  historyLimit = value;
  trimHistoryToLimit();
  saveHistory();
  saveSettings();
  logPrintf("[UI] History limit: %u message(s).\n", (unsigned)historyLimit);
}

// ------------------------------------------------------------
//  Gestion touches
// ------------------------------------------------------------
static void uiHandleKey(char k) {
  // Fallback clavier sans C3/C4 : remap 5=A, A=B, 0=*
  if(!KEYPAD_USE_COL34){
    if(k=='5') k='A';       // 5 -> OK (A)
    else if(k=='A') k='B';  // A -> Back (B)
    else if(k=='0') k='*';  // 0 -> Home (*)
  }

  // Mapping direct pour touches physiques qui marchent (*, 0, 1, 2, 4, 5, 7, 8)
  // * = Home/Menu/Retour
  // 0 = Veille
  // 8 = Haut
  // 2 = Haut (alt)
  // 5 = OK (via fallback -> A)
  // 4 = OK (aussi, via fallback -> A si on veut)
  // 7 = Bas
  // 1 = Infos systeme

  switch(uiPage){
    case PG_CLOCK:
      if(k=='*' || k=='A'){ uiPage=PG_MAINMENU; menuSel=0; }
      else if(k=='1'){ uiPage=PG_SYSTEM; sysSel=0; }
      else if(k=='0'){ manualOff=true; screenSetPower(false); }
      break;

    case PG_MAINMENU:
      // Menu vertical : 2/8 = haut/bas, 5/A = OK, * = retour, 0 = veille
      if(k=='2'){ if(menuSel>0) menuSel--; }
      else if(k=='8'){ if(menuSel+1<MENU_COUNT) menuSel++; }
      else if(k=='5' || k=='A'){
        switch(menuSel){
          case 0: uiPage=PG_USERS; userSel=0; break;
          case 1: uiPage=PG_SERVER; srvSel=0; break;
          case 2: uiPage=PG_SYSTEM; sysSel=0; break;
          case 3: uiPage=PG_ACTIONS; actSel=0; break;
          case 4: manualOff=true; screenSetPower(false); uiPage=PG_CLOCK; break;
        }
      }
      else if(k=='*'){ uiPage=PG_CLOCK; }
      else if(k=='0'){ manualOff=true; screenSetPower(false); uiPage=PG_CLOCK; }
      break;

    case PG_USERS:
      if(k=='2' || k=='8'){ if(userSel>0) userSel--; }
      else if(k=='7'){ if(userSel+1<USER_COUNT) userSel++; }
      else if(k=='A' || k=='5'){ // OK
        switch(userSel){
          case 0: uiDoListUsers(); break;
          case 1: uiDoAddAdmin();  break;
          case 2: uiDoDelAdmin();  break;
          case 3: askConfirm("Delete user?", uiDoDeleteUser, PG_USERS); break;
        }
      }
      else if(k=='*' || k=='B'){ uiPage=PG_MAINMENU; userSel=-1; }
      else if(k=='0'){ manualOff=true; screenSetPower(false); uiPage=PG_CLOCK; }
      break;

    case PG_SERVER:
      if(k=='2' || k=='8'){ if(srvSel>0) srvSel--; }
      else if(k=='7'){ if(srvSel+1<SRV_COUNT) srvSel++; }
      else if(k=='4'){ if(srvSel==3){ uiApplyHistoryLimit(historyLimit>60?historyLimit-10:50); } }
      else if(k=='6'){ if(srvSel==3){ uiApplyHistoryLimit(historyLimit<190?historyLimit+10:200); } }
      else if(k=='A' || k=='5'){
        switch(srvSel){
          case 4: askConfirm("Restart ESP?", uiDoReboot, PG_SERVER); break;
        }
      }
      else if(k=='*' || k=='B'){ uiPage=PG_MAINMENU; srvSel=-1; }
      else if(k=='0'){ manualOff=true; screenSetPower(false); uiPage=PG_CLOCK; }
      break;

    case PG_SYSTEM:
      if(k=='2' || k=='8'){ if(sysSel>0) sysSel--; }
      else if(k=='7'){ if(sysSel+1<SYS_COUNT) sysSel++; }
      else if(k=='A' || k=='5'){
        switch(sysSel){
          case 0: break; // infos
          case 1: askConfirm("CPU 80 MHz?", uiDoSetCpu80, PG_SYSTEM); break;
          case 2: break; // uptime
        }
      }
      else if(k=='6'){ // 6 ne marche pas mais on garde pour si C3/C4 activés
        if(sysSel==1){ askConfirm("CPU 160 MHz?", uiDoSetCpu160, PG_SYSTEM); }
      }
      else if(k=='3'){ // 3 ne marche pas
        if(sysSel==1){ askConfirm("CPU 240 MHz?", uiDoSetCpu240, PG_SYSTEM); }
      }
      else if(k=='*' || k=='B'){ uiPage=PG_MAINMENU; sysSel=-1; }
      else if(k=='0'){ manualOff=true; screenSetPower(false); uiPage=PG_CLOCK; }
      break;

    case PG_ACTIONS:
      if(k=='2' || k=='8'){ if(actSel>0) actSel--; }
      else if(k=='7'){ if(actSel+1<ACT_COUNT) actSel++; }
      else if(k=='A' || k=='5'){
        switch(actSel){
          case 0: askConfirm("RESET DB (erase all)?", uiDoResetDB, PG_ACTIONS); break;
          case 1: askConfirm("FORMAT FS (erase all)?", uiDoFormatFS, PG_ACTIONS); break;
        }
      }
      else if(k=='*' || k=='B'){ uiPage=PG_MAINMENU; actSel=-1; }
      else if(k=='0'){ manualOff=true; screenSetPower(false); uiPage=PG_CLOCK; }
      break;

    case PG_CONFIRM:
      if(k=='A' || k=='5'){
        if(confirmYes) confirmYes();
        uiPage = confirmReturn;
      }
      else if(k=='B' || k=='*' || k=='0' || k=='7'){ uiPage = confirmReturn; }
      break;
  }
  lastDrawMs = 0;
}
// ------------------------------------------------------------
//  Animation demarrage stylée
// ------------------------------------------------------------
static void bootAnimation() {
  uint32_t t = millis() - bootAnimStart;
  oled.clearDisplay();
  if(t < 400){
    // Logo qui apparait
    oled.setTextSize(2); oled.setTextColor(SSD1306_WHITE);
    oled.setCursor(20, 20); oled.print("EspChat");
    oled.setTextSize(1); oled.setCursor(40, 44); oled.print("v"); oled.print(FW_VERSION);
  }else if(t < 800){
    // Barre de progression
    oled.fillRect(10, 30, 108, 8, SSD1306_WHITE);
    uint8_t w = (uint8_t)((t-400)*108/400);
    oled.fillRect(10, 30, w, 8, SSD1306_BLACK);
    oled.setTextSize(1); oled.setTextColor(SSD1306_WHITE);
    oled.setCursor(30, 44); oled.print("Starting...");
  }else if(t < 1200){
    // Succes
    oled.setTextSize(2); oled.setTextColor(SSD1306_WHITE);
    oled.setCursor(28, 20); oled.print("Ready!");
    oled.setTextSize(1); oled.setCursor(20, 44); oled.print("Screen + keypad OK");
  }else{
    bootAnimPhase = 99; return;
  }
  oled.display();
}

// ------------------------------------------------------------
//  Init OLED
// ------------------------------------------------------------
static void oledInit() {
  Wire.begin(OLED_SDA_PIN, OLED_SCL_PIN); Wire.setClock(400000);
  for(uint8_t i=0;i<4;i++){
    pinMode(KEYPAD_ROW_PINS[i], OUTPUT); digitalWrite(KEYPAD_ROW_PINS[i], HIGH);
    pinMode(KEYPAD_COL_PINS[i], INPUT_PULLUP);
  }
  if(!oled.begin(SSD1306_SWITCHCAPVCC, OLED_I2C_ADDR)){
    oledReady=false; logPrintln("[OLED] SSD1306 not found (0x3C, SDA=21, SCL=22)."); return;
  }
  oledReady=true;
  bootAnimStart = millis(); bootAnimPhase = 0;
  // Animation bloquante au boot (1.2s)
  while(bootAnimPhase < 99){ bootAnimation(); delay(20); }
  screenPowered=true; lastInputMs=millis(); lastDrawMs=millis();
  logPrintln("[OLED] SSD1306 128x64 init (yellow 0-15, blue 16-63).");
  logPrintln("[KEYPAD] 4x4 ready (rows 14/27/26/25, cols 33/32/35/34).");
  if(!KEYPAD_USE_COL34) logPrintln("[KEYPAD] C3/C4 disabled. 5=OK, A=Back, *=Home, 0=Sleep.");
  delay(20); char bk=keypadReadRaw(); if(bk) logPrintf("[KEYPAD] Boot glitch: '%c'\n",bk);
}

// Display the setup portal instructions on the OLED.
static void portalOledMessage(const String &ip) {
  if (!oledReady) return;
  oled.clearDisplay();
  oled.setTextSize(1); oled.setTextColor(SSD1306_WHITE);
  oled.setCursor(0, 0);  oled.print("EspChat setup");
  oled.setCursor(0, 16); oled.print("WiFi: EspChat-Setup");
  oled.setCursor(0, 28); oled.print("Pass: espchat123");
  oled.setCursor(0, 40); oled.print("Open in browser:");
  oled.setCursor(0, 52); oled.print(ip);
  oled.display();
}

// ------------------------------------------------------------
//  Loop OLED
// ------------------------------------------------------------
static void oledLoop() {
  if(!oledReady) return;
  uint32_t now=millis(); bool night=uiNightMode();

  if(!night){
    if(!screenPowered && !manualOff) screenSetPower(true);
    lastInputMs=now;
  }

  char key=keypadPoll();
  if(key){
    lastInputMs=now;
    if(!screenPowered){
      manualOff=false; screenSetPower(true); uiPage=PG_CLOCK; return;
    }
    logPrintf("[KEYPAD] key '%c'\n",key);
    uiHandleKey(key);
  }

  if(night && screenPowered && (uint32_t)(now-lastInputMs)>=SCREEN_TIMEOUT_MS){
    manualOff=false; screenSetPower(false); uiPage=PG_CLOCK; return;
  }
  if(!screenPowered) return;

  // Carousel scroll animation
  uint32_t interval = (uiPage==PG_CLOCK)?500UL:200UL;
  if(lastDrawMs==0 || (uint32_t)(now-lastDrawMs)>=interval){
    lastDrawMs=now;
    switch(uiPage){
      case PG_CLOCK:    drawClock(); break;
      case PG_MAINMENU: drawList("MENU", MENU_ITEMS, MENU_COUNT, menuSel); break;
      case PG_USERS:    drawUserList(); break;
      case PG_SERVER:     drawServerInfo(); break;
      case PG_SYSTEM:     drawSystemInfo(); break;
      case PG_ACTIONS:    drawActionItem(ACT_ITEMS[actSel], actSel==0?"Erase all":"Erase FS"); break;
      case PG_CONFIRM:    drawConfirm(); break;
    }
  }
}

// ------------------------------------------------------------
//  Setup
// ------------------------------------------------------------
void setup() {
  Serial.begin(115200);
  delay(300);

  logPrintln("");
  logPrintln("==============================================");
  logPrintf("  EspChat v%s - ESP32 WROOM-32\n", FW_VERSION);
  logPrintln("==============================================");

  oledInit();

  initLittleFS();
  logFsUsage();
  initStorageLayout();
  ensureUsersFile();
  migrateUsersSchema();
  loadSettings();
  loadHistory();

  // ----------------------------------------------------------
  //  Configuration: LittleFS first, serial wizard if missing
  // ----------------------------------------------------------
  configDefaults();
  bool configured = loadConfig();
  if (!configured) {
    runConfigWizard(90000);
    configured = loadConfig();
  }
  if (!configured) {
    startConfigPortal();
    return;                       // portal mode: configuration only
  }
  logPrintf("[CFG] Hostname: %s | Access mode: %s\n", cfg.hostname,
            configIsInternet() ? "Internet" : "Local");

  if (connectWiFi()) {
    printNetworkInfo();
  }

  // Exact time even without a user: NTP + Europe/Paris timezone.
  // The POSIX string handles summer/winter time automatically.
  configTzTime("CET-1CEST,M3.5.0,M10.5.0/3", "pool.ntp.org", "time.nist.gov");
  lastNtpAttempt = millis();
  {
    uint32_t ntpStart = millis();
    while (!timeIsValid() && (millis() - ntpStart) < 10000UL) {
      delay(100);
    }
  }
  printCurrentTime();
  ntpTimeReported = timeIsValid();

  if (WiFi.status() == WL_CONNECTED) {
    if (configIsInternet()) updateDuckDNS();
    nextDdnsAttempt = millis() + DDNS_INTERVAL_MS;
  }

  ws.onEvent(onWsEvent);
  server.addHandler(&ws);
  setupRoutes();
  server.begin();

  // Public tunnel (SuperDMZ) only in Internet mode, and only if a token is set.
  if (configIsInternet() && cfg.dmzToken[0] != '\0') {
    tunnel.begin(cfg.dmzToken, 80);
    tunnelStarted = true;
    logPrintln("[TUNNEL] SuperDMZ started.");
  } else {
    logPrintln("[TUNNEL] Disabled (local-only mode).");
  }

  logPrintf("[HTTP] Server started on port %u.\n", HTTP_PORT);
  if (WiFi.status() == WL_CONNECTED) {
    logPrintf("[HTTP] Local   : http://%s:%u/\n", WiFi.localIP().toString().c_str(), HTTP_PORT);
    if (configIsInternet() && cfg.ddnsDomain[0] != '\0') {
      logPrintf("[HTTP] DuckDNS : http://%s.duckdns.org:%u/\n", cfg.ddnsDomain, HTTP_PORT);
    }
  }
}

// ------------------------------------------------------------
//  Loop
// ------------------------------------------------------------
void loop() {
  // Setup portal mode: only serve the configuration page.
  if (portalMode) {
    if (portalRestartAt != 0 && (int32_t)(millis() - portalRestartAt) >= 0) {
      logPrintln("[CFG] Rebooting with the new configuration...");
      delay(200);
      ESP.restart();
    }
    delay(10);
    return;
  }

  ws.cleanupClients();
  if (tunnelStarted) tunnel.loop();
  expirePollUsers();
  checkGamePresence();
  expireLiveDocs();
  uploadWatchdog();
  handleSerialCommand();

  // Watchdog: restart if no WebSocket client for 15 minutes.
  if (ws.count() > 0) {
    lastWsActivity = millis();
  } else if ((uint32_t)(millis() - lastWsActivity) >= 15UL * 60UL * 1000UL) {
    logPrintln("[WD] No client for 15 min, restarting...");
    ESP.restart();
  }

  if (WiFi.status() == WL_CONNECTED) {
    if (!wasConnected) {
      wasConnected = true;
      logPrintf("[WiFi] Online. IP: %s\n", WiFi.localIP().toString().c_str());
      nextDdnsAttempt = millis();
      delay(5000);
      refreshIPv6Address();
      printNetworkInfo();
    }
  } else {
    wasConnected = false;
    if (millis() - lastWifiRetry >= 15000UL) {
      lastWifiRetry = millis();
      logPrintln("[WiFi] Offline, new attempt...");
      WiFi.reconnect();
    }
  }

  // Keep retrying NTP while the clock is not synced (WiFi came back late,
  // slow hotspot, etc.).
  if (WiFi.status() == WL_CONNECTED) {
    if (!timeIsValid() &&
        (uint32_t)(millis() - lastNtpAttempt) >= 15000UL) {
      configTzTime("CET-1CEST,M3.5.0,M10.5.0/3", "pool.ntp.org", "time.nist.gov");
      lastNtpAttempt = millis();
    }
    if (timeIsValid() && !ntpTimeReported) {
      ntpTimeReported = true;
      printCurrentTime();
    }
  }

  if (configIsInternet() && WiFi.status() == WL_CONNECTED &&
      (int32_t)(millis() - nextDdnsAttempt) >= 0) {
    bool ok = updateDuckDNS();
    nextDdnsAttempt = millis() + (ok ? DDNS_INTERVAL_MS : DDNS_RETRY_MS);
  }

  // Deferred history write: at most once every 30 s.
  if (historyDirty &&
      (uint32_t)(millis() - lastHistorySave) >= HISTORY_SAVE_INTERVAL_MS) {
    saveHistory();
  }

  // Deferred CPU frequency change (HTTP response already sent).
  if (pendingCpuMhz != 0 && (int32_t)(millis() - pendingCpuAt) >= 0) {
    uint32_t mhz = pendingCpuMhz;
    pendingCpuMhz = 0;
    bool ok = setCpuFrequencyMhz(mhz);
    logPrintf("[CPU] Frequency applied: %u MHz (ok=%d)\n",
              (unsigned)getCpuFrequencyMhz(), (int)ok);
  }

  oledLoop();

  delay(2);
}
