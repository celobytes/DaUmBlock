#pragma once

#include <Arduino.h>
#include <LittleFS.h>
#include <Preferences.h>
#include <esp_system.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <utility>
#include <type_traits>
#include "profile.h"
#include "core_util.h"

// ============================================================================
// Multi-Board ESP32 Hardware Definitions — DaUmBlock
// Compatible with ESP32, ESP32-C3, ESP32-S2, ESP32-S3, ESP32-C6 (>= 4MB Flash)
// Override any pin via build flags (-DPIN_STATUS_LED=...) if needed.
// ============================================================================
#if defined(CONFIG_IDF_TARGET_ESP32C3)
  #ifndef PIN_STATUS_LED
    #define PIN_STATUS_LED   8   // ESP32-C3 Super Mini built-in blue LED (Active LOW)
  #endif
  #ifndef LED_ACTIVE_LOW
    #define LED_ACTIVE_LOW   1
  #endif
  #ifndef PIN_BOOT_BUTTON
    #define PIN_BOOT_BUTTON  9   // Built-in BOOT button (Active LOW, hold 5s = Factory Reset)
  #endif
#elif defined(CONFIG_IDF_TARGET_ESP32C6)
  #ifndef PIN_STATUS_LED
    #ifdef LED_BUILTIN
      #define PIN_STATUS_LED LED_BUILTIN
    #else
      #define PIN_STATUS_LED 8
    #endif
  #endif
  #ifndef LED_ACTIVE_LOW
    #define LED_ACTIVE_LOW   0
  #endif
  #ifndef PIN_BOOT_BUTTON
    #define PIN_BOOT_BUTTON  9   // Built-in BOOT button on ESP32-C6
  #endif
#elif defined(CONFIG_IDF_TARGET_ESP32S3)
  #ifndef PIN_STATUS_LED
    #ifdef LED_BUILTIN
      #define PIN_STATUS_LED LED_BUILTIN
    #else
      #define PIN_STATUS_LED -1
    #endif
  #endif
  #ifndef LED_ACTIVE_LOW
    #define LED_ACTIVE_LOW   0
  #endif
  #ifndef PIN_BOOT_BUTTON
    #define PIN_BOOT_BUTTON  0   // Built-in BOOT button on ESP32-S3
  #endif
#elif defined(CONFIG_IDF_TARGET_ESP32S2)
  #ifndef PIN_STATUS_LED
    #ifdef LED_BUILTIN
      #define PIN_STATUS_LED LED_BUILTIN
    #else
      #define PIN_STATUS_LED 15  // Common built-in LED on ESP32-S2 Mini / DevKit
    #endif
  #endif
  #ifndef LED_ACTIVE_LOW
    #define LED_ACTIVE_LOW   0
  #endif
  #ifndef PIN_BOOT_BUTTON
    #define PIN_BOOT_BUTTON  0   // Built-in BOOT button on ESP32-S2
  #endif
#else
  // Classic ESP32 (WROOM-32 / DevKit v1 / NodeMCU-32S) and other ESP32 targets
  #ifndef PIN_STATUS_LED
    #ifdef LED_BUILTIN
      #define PIN_STATUS_LED LED_BUILTIN
    #else
      #define PIN_STATUS_LED 2   // Standard built-in blue LED on ESP32 DevKit (Active HIGH)
    #endif
  #endif
  #ifndef LED_ACTIVE_LOW
    #define LED_ACTIVE_LOW   0
  #endif
  #ifndef PIN_BOOT_BUTTON
    #define PIN_BOOT_BUTTON  0   // Built-in BOOT button on ESP32
  #endif
#endif

#define MAX_BLOCKLISTS       16
#define MAX_CUSTOM_DOMAINS   160
#define MAX_SESSIONS         4
#define SESSION_TTL_SEC      86400UL // 24 hours

#define MAX_NATIVE_TRACKERS  7
#define MAX_CATEGORIES       4
#define MAX_APPS_GAMES       20

struct BlocklistSource {
  char name[40];
  char url[192];
  bool enabled;
  uint32_t domainCount;
  uint32_t lastUpdated;
};

// Layout persisted by firmware <= 3.2 (config v4..v7). NEVER change this struct:
// new settings go into AppConfig below, so old files still load by prefix.
struct AppConfigV7 {
  // Onboarding & Auth
  bool accountCreated;
  char adminUser[32];
  char passSalt[17];
  char passHash[65];

  // Wi-Fi Station & Network
  bool wifiConfigured;
  char wifiSsid[33];
  char wifiPass[65];
  bool useStaticIp;
  char staticIp[16];
  char gateway[16];
  char subnet[16];
  char hostname[32];

  // ESP32 Access Point (AP) Security
  char apSsid[33];
  char apPass[65];
  bool apHidden;
  bool recoveryApEnabled;

  // DNS Settings (Port 53 Server + DoH Encrypted Upstream or UDP)
  bool protectionEnabled;
  uint32_t pauseUntilEpoch; // Persisted pause duration flag (0 = active)
  uint8_t upstreamMode;     // 0 = DoH (Private HTTPS), 1 = UDP Classic
  char dohUrl1[160];
  char dohUrl2[160];
  char upstream1[16];
  char upstream2[16];
  uint8_t blockMode;        // 0 = Null IP (0.0.0.0 / ::), 1 = NXDOMAIN
  bool cacheEnabled;
  bool blockIPv6Ads;
  int8_t tzOffsetHours;

  // Data Retention (1, 7, 14, 30, 60, 90 days)
  uint16_t retentionDays;

  // Blocklist Sync Settings
  uint8_t autoUpdateMode;   // 0 = Manual, 1 = Daily, 2 = Weekly
  uint32_t lastSyncEpoch;

  // Built-in Filters Bitmasks
  uint16_t nativeTrackersMask;
  uint16_t categoriesMask;
  uint32_t blockedAppsMask;

  // Parental Controls
  uint8_t youtubeRestrictMode; // 0 = Off, 1 = Moderate, 2 = Strict
  bool safeSearchEnabled;
  bool bedtimeEnabled;
  uint8_t bedtimeStartHour;
  uint8_t bedtimeEndHour;

  // Blocklist URLs (up to 16 lists)
  uint8_t listCount;
  BlocklistSource lists[MAX_BLOCKLISTS];
};

#define PASS_ALGO_LEGACY_SHA256  0   // single salted SHA-256 (firmware <= 3.2)
#define PASS_ALGO_PBKDF2_SHA256  1   // PBKDF2-HMAC-SHA256, PBKDF2_ITERATIONS rounds
#define PBKDF2_ITERATIONS        6000UL

struct AppConfig : AppConfigV7 {
  // --- config v8 (appended; AppConfigV7 is the unchanged prefix) ---
  uint8_t passAlgo;        // PASS_ALGO_*
  bool otaEnabled;         // Wi-Fi OTA updates (off by default)
  char otaPassHash[65];    // SHA-256 hex of the OTA password (never the password itself)
  bool tlsVerify;          // validate upstream TLS certificates (DoH + blocklists)
  bool strictDoh;          // never fall back to plaintext DNS when DoH is selected
  uint8_t reservedV8[24];  // room for future settings without another migration
};

static_assert(std::is_trivially_copyable<AppConfig>::value, "AppConfig is stored as raw bytes");
static_assert(sizeof(AppConfig) > sizeof(AppConfigV7) && sizeof(AppConfig) < 65535, "config payload size");

// Legacy v3 struct (had MAX_BLOCKLISTS = 14) for zero-data-loss migration!
struct LegacyAppConfigV3 {
  bool accountCreated;
  char adminUser[32];
  char passSalt[17];
  char passHash[65];
  bool wifiConfigured;
  char wifiSsid[33];
  char wifiPass[65];
  bool useStaticIp;
  char staticIp[16];
  char gateway[16];
  char subnet[16];
  char hostname[32];
  char apSsid[33];
  char apPass[65];
  bool apHidden;
  bool recoveryApEnabled;
  bool protectionEnabled;
  uint32_t pauseUntilEpoch;
  uint8_t upstreamMode;
  char dohUrl1[160];
  char dohUrl2[160];
  char upstream1[16];
  char upstream2[16];
  uint8_t blockMode;
  bool cacheEnabled;
  bool blockIPv6Ads;
  int8_t tzOffsetHours;
  uint16_t retentionDays;
  uint8_t autoUpdateMode;
  uint32_t lastSyncEpoch;
  uint16_t nativeTrackersMask;
  uint16_t categoriesMask;
  uint32_t blockedAppsMask;
  uint8_t youtubeRestrictMode;
  bool safeSearchEnabled;
  bool bedtimeEnabled;
  uint8_t bedtimeStartHour;
  uint8_t bedtimeEndHour;
  uint8_t listCount;
  BlocklistSource lists[14];
};

struct AuthSession {
  char token[33];
  uint32_t expiresMs;
  bool active;
};

extern AppConfig gConfig;
extern AuthSession gSessions[MAX_SESSIONS];
extern SemaphoreHandle_t gFsMutex;
extern SemaphoreHandle_t gStateMutex;
extern bool gWifiErasePending;
extern int16_t gListLastStatus[MAX_BLOCKLISTS];

// ============================================================================
// Shared-state lock. DNS, the web panel and the maintenance loop all touch the
// same tables (config, stats, cache, rules). When DNS runs in its own task
// (DAUMBLOCK_DNS_TASK) every one of them takes this recursive mutex first.
// Lock order is always: gStateMutex -> gFsMutex. Never the other way round.
// ============================================================================
inline bool stateLockTake(uint32_t timeoutMs) {
  if (!gStateMutex) return true;
  return xSemaphoreTakeRecursive(gStateMutex, pdMS_TO_TICKS(timeoutMs)) == pdTRUE;
}

inline void stateLockGive() {
  if (gStateMutex) xSemaphoreGiveRecursive(gStateMutex);
}

struct StateLock {
  StateLock() { if (gStateMutex) xSemaphoreTakeRecursive(gStateMutex, portMAX_DELAY); }
  ~StateLock() { stateLockGive(); }
  StateLock(const StateLock &) = delete;
  StateLock &operator=(const StateLock &) = delete;
};

// ============================================================================
// TLS trust: validate upstream certificates with the CA bundle that ships in
// the ESP32 Arduino core (>= 3.x). Detected at compile time, so older cores
// still build; they fall back to unverified TLS and report it in the panel.
// ============================================================================
template <typename T>
inline auto duAttachCaBundle(T &c, int) -> decltype(c.useBuiltinCACertBundle(), bool()) {
  c.useBuiltinCACertBundle();
  return true;
}
template <typename T>
inline bool duAttachCaBundle(T &, long) { return false; }

template <typename T>
constexpr auto duHasCaBundle(int) -> decltype(std::declval<T &>().useBuiltinCACertBundle(), bool()) { return true; }
template <typename T>
constexpr bool duHasCaBundle(long) { return false; }

inline bool tlsVerifySupported() { return duHasCaBundle<WiFiClientSecure>(0); }

// Returns true when the connection will be certificate-validated.
inline bool applyTlsTrust(WiFiClientSecure &c) {
  if (gConfig.tlsVerify && duAttachCaBundle(c, 0)) return true;
  c.setInsecure();
  return false;
}

// ============================================================================
// Utility & Security Validators
// ============================================================================
inline void appendJsonEscaped(String &out, const char *s) {
  if (!s) return;
  while (*s) {
    char c = *s++;
    switch (c) {
      case '"':  out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if ((uint8_t)c >= 0x20) out += c;
        break;
    }
  }
}

// ============================================================================
// Crypto: salted password hashing (PBKDF2) + constant-time auth + sessions
// SHA-256 / PBKDF2 live in core_util.h (host-tested against known answers).
// ============================================================================
inline void generateRandomHex(char *out, size_t numHexChars) {
  static const char hex[] = "0123456789abcdef";
  size_t i = 0;
  while (i < numHexChars) {
    uint32_t r = esp_random();
    for (int b = 0; b < 8 && i < numHexChars; b++, i++) {
      out[i] = hex[(r >> (b * 4)) & 0x0F];
    }
  }
  out[numHexChars] = '\0';
}

// The recovery AP leads to the panel, so it is never left open. When the owner
// has not chosen a WPA2 password, this per-device one is used. It is created on
// first use (the radio is on by then, which esp_random() needs), kept in NVS,
// shown in the panel to the logged-in owner and printed on the serial console.
#define RECOVERY_PASS_LEN 12
inline const char *getRecoveryApPassword() {
  static char pass[RECOVERY_PASS_LEN + 1] = "";
  StateLock lock;
  if (pass[0] != '\0') return pass;
  Preferences prefs;
  bool opened = prefs.begin("daumblock", false);
  String saved = opened ? prefs.getString("recpass", "") : String();
  if (saved.length() == RECOVERY_PASS_LEN) {
    safeStrCopy(pass, saved.c_str(), sizeof(pass));
  } else {
    // No 0/o, 1/i/l: it is typed by hand on a phone.
    static const char alphabet[] = "abcdefghjkmnpqrstuvwxyz23456789";
    for (int i = 0; i < RECOVERY_PASS_LEN; i++) pass[i] = alphabet[esp_random() % (sizeof(alphabet) - 1)];
    pass[RECOVERY_PASS_LEN] = '\0';
    if (opened) prefs.putString("recpass", pass);
  }
  if (opened) prefs.end();
  return pass;
}

inline void computePasswordHash(uint8_t algo, const char *salt, const char *password, char *outHex65) {
  uint8_t hash[32];
  if (algo == PASS_ALGO_PBKDF2_SHA256) {
    pbkdf2HmacSha256((const uint8_t *)password, strlen(password),
                     (const uint8_t *)salt, strlen(salt), PBKDF2_ITERATIONS, hash);
  } else {
    // Legacy format "salt:password", kept only to verify accounts created by older firmware.
    Sha256Ctx c;
    sha256Init(c);
    sha256Update(c, (const uint8_t *)salt, strlen(salt));
    sha256Update(c, (const uint8_t *)":", 1);
    sha256Update(c, (const uint8_t *)password, strlen(password));
    sha256Final(c, hash);
  }
  bytesToHex(hash, 32, outHex65);
}

inline void sha256Hex(const char *text, char *outHex65) {
  uint8_t hash[32];
  sha256Compute((const uint8_t *)text, strlen(text), hash);
  bytesToHex(hash, 32, outHex65);
}

inline bool verifyPassword(const char *user, const char *pass) {
  if (!gConfig.accountCreated) return false;
  bool userOk = constantTimeEquals(user, gConfig.adminUser);
  char calc[65];
  computePasswordHash(gConfig.passAlgo, gConfig.passSalt, pass, calc);
  uint8_t diff = 0;
  for (int i = 0; i < 64; i++) diff |= (uint8_t)(calc[i] ^ gConfig.passHash[i]);
  return userOk && diff == 0;
}

inline void setAdminCredentials(const char *user, const char *pass) {
  if (user != gConfig.adminUser) safeStrCopy(gConfig.adminUser, user, sizeof(gConfig.adminUser));
  generateRandomHex(gConfig.passSalt, 16);
  gConfig.passAlgo = PASS_ALGO_PBKDF2_SHA256;
  computePasswordHash(gConfig.passAlgo, gConfig.passSalt, pass, gConfig.passHash);
  gConfig.accountCreated = true;
}

inline String createSessionToken() {
  uint32_t now = millis();
  int slot = 0;
  uint32_t oldest = UINT32_MAX;
  for (int i = 0; i < MAX_SESSIONS; i++) {
    if (!gSessions[i].active || (int32_t)(now - gSessions[i].expiresMs) >= 0) { slot = i; break; }
    if (gSessions[i].expiresMs < oldest) { oldest = gSessions[i].expiresMs; slot = i; }
  }
  generateRandomHex(gSessions[slot].token, 32);
  gSessions[slot].expiresMs = now + (SESSION_TTL_SEC * 1000UL);
  gSessions[slot].active = true;
  return String(gSessions[slot].token);
}

inline bool isSessionValid(const String &token) {
  if (token.length() != 32) return false;
  uint32_t now = millis();
  bool valid = false;
  for (int i = 0; i < MAX_SESSIONS; i++) {
    if (!gSessions[i].active) continue;
    if ((int32_t)(now - gSessions[i].expiresMs) >= 0) {
      // Expired: retire it now, so it cannot come back when millis() wraps.
      gSessions[i].active = false;
      gSessions[i].token[0] = '\0';
      continue;
    }
    if (constantTimeEquals(token.c_str(), gSessions[i].token)) {
      gSessions[i].expiresMs = now + (SESSION_TTL_SEC * 1000UL);
      valid = true;
    }
  }
  return valid;
}

inline void invalidateSession(const String &token) {
  if (token.length() != 32) return;
  for (int i = 0; i < MAX_SESSIONS; i++) {
    if (gSessions[i].active && constantTimeEquals(token.c_str(), gSessions[i].token)) {
      gSessions[i].active = false;
      gSessions[i].token[0] = '\0';
    }
  }
}

inline void invalidateAllSessions() {
  for (int i = 0; i < MAX_SESSIONS; i++) {
    gSessions[i].active = false;
    gSessions[i].token[0] = '\0';
  }
}

// ============================================================================
// Default Curated Blocklists (100% Official AdGuard Home HostlistsRegistry)
//
// The store holds 70,400 domains (32 buckets x 2,200). The defaults are chosen
// to FIT: about 19,400 unique domains, so nothing is cut and there is room for
// the lists the owner adds. They are compact lists of ad-network parent
// domains, which block more per stored entry than long subdomain lists.
// Measured with the firmware's own parser against 60 well-known ad / tracker
// hosts (2026-12-31): these three block 51; the previous default (AdGuard DNS
// Filter, 212k domains, 33% stored) blocked 31; OISD Small (71k, no longer
// fits) blocked 36. Bigger lists stay one click away in the panel catalog.
// ============================================================================
inline void loadDefaultBlocklists() {
  gConfig.listCount = 3;

  safeStrCopy(gConfig.lists[0].name, "URLHaus Malware", sizeof(gConfig.lists[0].name));
  safeStrCopy(gConfig.lists[0].url, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt", sizeof(gConfig.lists[0].url));
  gConfig.lists[0].enabled = true;

  safeStrCopy(gConfig.lists[1].name, "Peter Lowe's Blocklist", sizeof(gConfig.lists[1].name));
  safeStrCopy(gConfig.lists[1].url, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_3.txt", sizeof(gConfig.lists[1].url));
  gConfig.lists[1].enabled = true;

  safeStrCopy(gConfig.lists[2].name, "Dan Pollock's List", sizeof(gConfig.lists[2].name));
  safeStrCopy(gConfig.lists[2].url, "https://adguardteam.github.io/HostlistsRegistry/assets/filter_4.txt", sizeof(gConfig.lists[2].url));
  gConfig.lists[2].enabled = true;

  for (uint8_t i = 0; i < gConfig.listCount; i++) {
    gConfig.lists[i].domainCount = 0;
    gConfig.lists[i].lastUpdated = 0;
    gListLastStatus[i] = 0;
  }
}

inline void resetConfigDefaults() {
  memset(&gConfig, 0, sizeof(gConfig));
  memset(gListLastStatus, 0, sizeof(gListLastStatus));
  gConfig.accountCreated = false;
  gConfig.wifiConfigured = false;
  gConfig.useStaticIp = false;
  safeStrCopy(gConfig.staticIp, "192.168.1.53", sizeof(gConfig.staticIp));
  safeStrCopy(gConfig.gateway, "192.168.1.1", sizeof(gConfig.gateway));
  safeStrCopy(gConfig.subnet, "255.255.255.0", sizeof(gConfig.subnet));
  safeStrCopy(gConfig.hostname, "daumblock", sizeof(gConfig.hostname));

  safeStrCopy(gConfig.apSsid, "DáUmBlock-Setup", sizeof(gConfig.apSsid));
  gConfig.apPass[0] = '\0';
  gConfig.apHidden = false;
  gConfig.recoveryApEnabled = true;

  gConfig.protectionEnabled = true;
  gConfig.pauseUntilEpoch = 0;
  gConfig.upstreamMode = 0; // DoH Private HTTPS
  safeStrCopy(gConfig.dohUrl1, "https://dns.adguard-dns.com/dns-query", sizeof(gConfig.dohUrl1));
  safeStrCopy(gConfig.dohUrl2, "https://dns.quad9.net/dns-query", sizeof(gConfig.dohUrl2));
  safeStrCopy(gConfig.upstream1, "1.1.1.1", sizeof(gConfig.upstream1));
  safeStrCopy(gConfig.upstream2, "9.9.9.9", sizeof(gConfig.upstream2));
  gConfig.blockMode = 0;
  gConfig.cacheEnabled = true;
  gConfig.blockIPv6Ads = true;
  gConfig.tzOffsetHours = -3;

  gConfig.retentionDays = 30;
  gConfig.autoUpdateMode = 1;
  gConfig.lastSyncEpoch = 0;
  gConfig.nativeTrackersMask = 0;
  gConfig.categoriesMask = 0;
  gConfig.blockedAppsMask = 0;

  gConfig.youtubeRestrictMode = 0;
  gConfig.safeSearchEnabled = false;
  gConfig.bedtimeEnabled = false;
  gConfig.bedtimeStartHour = 22;
  gConfig.bedtimeEndHour = 7;

  gConfig.passAlgo = PASS_ALGO_PBKDF2_SHA256;
  gConfig.otaEnabled = false;
  gConfig.otaPassHash[0] = '\0';
  gConfig.tlsVerify = true;
  gConfig.strictDoh = false;

  loadDefaultBlocklists();
}

// ============================================================================
// Persistence: Config saved in LittleFS (/config.bin) with v3 / v4-v7 -> v8 migration
// ============================================================================
static const uint32_t CONFIG_MAGIC = 0x4D534802;
static const uint16_t CONFIG_VERSION = 8;

struct ConfigFileHeader {
  uint32_t magic;
  uint16_t version;
  uint16_t payloadSize;
};

// Replaces `finalPath` with `tmpPath`. LittleFS renames over an existing file
// atomically, so a power cut leaves either the old or the new file, never none.
// (The old remove-then-rename left a window with no file at all.)
inline bool atomicReplaceFile(const char *tmpPath, const char *finalPath) {
  if (LittleFS.rename(tmpPath, finalPath)) return true;
  LittleFS.remove(finalPath);
  return LittleFS.rename(tmpPath, finalPath);
}

// A corrupted or hand-edited config file must never yield unterminated strings.
inline void terminateConfigStrings() {
#define DU_TERM(field) gConfig.field[sizeof(gConfig.field) - 1] = '\0'
  DU_TERM(adminUser); DU_TERM(passSalt); DU_TERM(passHash);
  DU_TERM(wifiSsid); DU_TERM(wifiPass); DU_TERM(staticIp); DU_TERM(gateway); DU_TERM(subnet); DU_TERM(hostname);
  DU_TERM(apSsid); DU_TERM(apPass); DU_TERM(dohUrl1); DU_TERM(dohUrl2); DU_TERM(upstream1); DU_TERM(upstream2);
  DU_TERM(otaPassHash);
  for (uint8_t i = 0; i < MAX_BLOCKLISTS; i++) { DU_TERM(lists[i].name); DU_TERM(lists[i].url); }
#undef DU_TERM
}

inline bool saveConfig() {
  if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
  File f = LittleFS.open("/config.tmp", "w");
  if (!f) {
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    return false;
  }
  ConfigFileHeader hdr = { CONFIG_MAGIC, CONFIG_VERSION, (uint16_t)sizeof(AppConfig) };
  size_t w1 = f.write((const uint8_t *)&hdr, sizeof(hdr));
  size_t w2 = f.write((const uint8_t *)&gConfig, sizeof(AppConfig));
  f.close();
  // A short write (flash full) must never replace the good file.
  bool ok = (w1 == sizeof(hdr) && w2 == sizeof(AppConfig));
  if (ok) ok = atomicReplaceFile("/config.tmp", "/config.bin");
  else LittleFS.remove("/config.tmp");
  if (gFsMutex) xSemaphoreGive(gFsMutex);
  return ok;
}

inline bool loadConfig() {
  resetConfigDefaults();
  if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
  // A complete /config.tmp with no /config.bin means the previous save was cut
  // right before the final rename: finish it instead of booting as a new device.
  if (!LittleFS.exists("/config.bin") && LittleFS.exists("/config.tmp")) {
    File t = LittleFS.open("/config.tmp", "r");
    size_t tsz = t ? t.size() : 0;
    if (t) t.close();
    // Accept a file written by this firmware (v8) or by 3.2 (v7 layout).
    if (tsz == sizeof(ConfigFileHeader) + sizeof(AppConfig) ||
        tsz == sizeof(ConfigFileHeader) + sizeof(AppConfigV7)) {
      LittleFS.rename("/config.tmp", "/config.bin");
    }
  }
  if (!LittleFS.exists("/config.bin")) {
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    return false;
  }
  File f = LittleFS.open("/config.bin", "r");
  if (!f) {
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    return false;
  }
  ConfigFileHeader hdr;
  if (f.read((uint8_t *)&hdr, sizeof(hdr)) != sizeof(hdr) || hdr.magic != CONFIG_MAGIC) {
    f.close();
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    return false;
  }

  bool needsSave = false;
  if (hdr.version == 3 && hdr.payloadSize == sizeof(LegacyAppConfigV3)) {
    // Seamless upgrade preserving account, Wi-Fi, Static IP & rules!
    LegacyAppConfigV3 *old = new LegacyAppConfigV3();
    if (old && f.read((uint8_t *)old, sizeof(LegacyAppConfigV3)) == sizeof(LegacyAppConfigV3)) {
      gConfig.accountCreated = old->accountCreated;
      safeStrCopy(gConfig.adminUser, old->adminUser, sizeof(gConfig.adminUser));
      safeStrCopy(gConfig.passSalt, old->passSalt, sizeof(gConfig.passSalt));
      safeStrCopy(gConfig.passHash, old->passHash, sizeof(gConfig.passHash));
      gConfig.wifiConfigured = old->wifiConfigured;
      safeStrCopy(gConfig.wifiSsid, old->wifiSsid, sizeof(gConfig.wifiSsid));
      safeStrCopy(gConfig.wifiPass, old->wifiPass, sizeof(gConfig.wifiPass));
      gConfig.useStaticIp = old->useStaticIp;
      safeStrCopy(gConfig.staticIp, old->staticIp, sizeof(gConfig.staticIp));
      safeStrCopy(gConfig.gateway, old->gateway, sizeof(gConfig.gateway));
      safeStrCopy(gConfig.subnet, old->subnet, sizeof(gConfig.subnet));
      safeStrCopy(gConfig.hostname, old->hostname, sizeof(gConfig.hostname));
      safeStrCopy(gConfig.apSsid, old->apSsid, sizeof(gConfig.apSsid));
      safeStrCopy(gConfig.apPass, old->apPass, sizeof(gConfig.apPass));
      gConfig.apHidden = old->apHidden;
      gConfig.recoveryApEnabled = old->recoveryApEnabled;
      gConfig.protectionEnabled = old->protectionEnabled;
      gConfig.pauseUntilEpoch = 0; // Always start unpaused on boot
      gConfig.upstreamMode = old->upstreamMode;
      safeStrCopy(gConfig.dohUrl1, old->dohUrl1, sizeof(gConfig.dohUrl1));
      safeStrCopy(gConfig.dohUrl2, old->dohUrl2, sizeof(gConfig.dohUrl2));
      safeStrCopy(gConfig.upstream1, old->upstream1, sizeof(gConfig.upstream1));
      safeStrCopy(gConfig.upstream2, old->upstream2, sizeof(gConfig.upstream2));
      gConfig.blockMode = old->blockMode;
      gConfig.cacheEnabled = old->cacheEnabled;
      gConfig.blockIPv6Ads = old->blockIPv6Ads;
      gConfig.tzOffsetHours = old->tzOffsetHours;
      gConfig.retentionDays = old->retentionDays;
      gConfig.autoUpdateMode = old->autoUpdateMode;
      gConfig.lastSyncEpoch = old->lastSyncEpoch;
      gConfig.nativeTrackersMask = old->nativeTrackersMask;
      gConfig.categoriesMask = old->categoriesMask;
      gConfig.blockedAppsMask = old->blockedAppsMask;
      gConfig.youtubeRestrictMode = old->youtubeRestrictMode;
      gConfig.safeSearchEnabled = old->safeSearchEnabled;
      gConfig.bedtimeEnabled = old->bedtimeEnabled;
      gConfig.bedtimeStartHour = old->bedtimeStartHour;
      gConfig.bedtimeEndHour = old->bedtimeEndHour;
      gConfig.listCount = (old->listCount <= 14) ? old->listCount : 14;
      for (uint8_t i = 0; i < gConfig.listCount; i++) gConfig.lists[i] = old->lists[i];
      // The owner's lists are kept as they are (no list is added behind their back:
      // the AdGuard DNS Filter this used to append does not fit the store).
      gConfig.passAlgo = PASS_ALGO_LEGACY_SHA256;
      needsSave = true;
    }
    delete old;
    f.close();
    if (gFsMutex) xSemaphoreGive(gFsMutex);
  } else if ((hdr.version >= 4 && hdr.version <= 7) && hdr.payloadSize == sizeof(AppConfigV7)) {
    // Firmware <= 3.2: the old struct is the exact prefix of AppConfig. The v8
    // fields keep the defaults set by resetConfigDefaults() above.
    size_t rd = f.read((uint8_t *)static_cast<AppConfigV7 *>(&gConfig), sizeof(AppConfigV7));
    f.close();
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    if (rd != sizeof(AppConfigV7)) {
      resetConfigDefaults();
      return false;
    }
    gConfig.passAlgo = PASS_ALGO_LEGACY_SHA256; // rehashed with PBKDF2 at the next successful login
    if (hdr.version < 7) {
      // Upgrade v4/v5/v6 -> v7: URLHaus Malware first + AdGuard DNS Filter + incremental auto-sync
      loadDefaultBlocklists();
      if (gConfig.autoUpdateMode == 0) gConfig.autoUpdateMode = 1;
      gConfig.lastSyncEpoch = 0;
    }
    needsSave = true;
  } else if (hdr.version == CONFIG_VERSION && hdr.payloadSize == sizeof(AppConfig)) {
    size_t rd = f.read((uint8_t *)&gConfig, sizeof(AppConfig));
    f.close();
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    if (rd != sizeof(AppConfig)) {
      resetConfigDefaults();
      return false;
    }
  } else {
    f.close();
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    return false;
  }

  // Smooth rebrand of default hostnames/AP SSID if user kept the old defaults
  if (strcmp(gConfig.hostname, "microshield") == 0 || gConfig.hostname[0] == '\0') {
    safeStrCopy(gConfig.hostname, "daumblock", sizeof(gConfig.hostname));
    needsSave = true;
  }
  if (strcmp(gConfig.apSsid, "MicroShield-Setup") == 0 || gConfig.apSsid[0] == '\0') {
    safeStrCopy(gConfig.apSsid, "DáUmBlock-Setup", sizeof(gConfig.apSsid));
    needsSave = true;
  }
  if (gConfig.listCount > MAX_BLOCKLISTS) gConfig.listCount = MAX_BLOCKLISTS;
  terminateConfigStrings();
  if (gConfig.passAlgo > PASS_ALGO_PBKDF2_SHA256) gConfig.passAlgo = PASS_ALGO_LEGACY_SHA256;
  if (strlen(gConfig.otaPassHash) != 64) { gConfig.otaPassHash[0] = '\0'; gConfig.otaEnabled = false; }
  if (gConfig.upstream1[0] == '\0') safeStrCopy(gConfig.upstream1, "1.1.1.1", sizeof(gConfig.upstream1));
  if (gConfig.upstream2[0] == '\0') safeStrCopy(gConfig.upstream2, "9.9.9.9", sizeof(gConfig.upstream2));
  if (gConfig.dohUrl1[0] == '\0') safeStrCopy(gConfig.dohUrl1, "https://dns.adguard-dns.com/dns-query", sizeof(gConfig.dohUrl1));
  if (gConfig.retentionDays == 0) gConfig.retentionDays = 30;
  if (gConfig.bedtimeStartHour > 23) gConfig.bedtimeStartHour = 22;
  if (gConfig.bedtimeEndHour > 23) gConfig.bedtimeEndHour = 7;
  gConfig.pauseUntilEpoch = 0;

  if (needsSave) saveConfig();
  return true;
}

inline void factoryResetSystem() {
  if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
  LittleFS.format();
  if (gFsMutex) xSemaphoreGive(gFsMutex);
  // The Wi-Fi driver keeps its own copy of the network name and password in NVS.
  // It is erased right before the reboot (see loop()), so the panel still gets its answer.
  gWifiErasePending = true;
  {
    // The /metrics token and the recovery AP password live in NVS, outside LittleFS.
    Preferences prefs;
    if (prefs.begin("daumblock", false)) {
      prefs.remove("mtoken");
      prefs.remove("recpass");
      prefs.end();
    }
  }
  resetConfigDefaults();
  saveConfig();
  invalidateAllSessions();
}
