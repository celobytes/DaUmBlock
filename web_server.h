#pragma once

#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <LittleFS.h>
#include <algorithm>
#include <utility>
#include "config.h"
#include "stats.h"
#include "hash_engine.h"
#include "local_dns.h"
#include "dns_server.h"
#include "logo_assets.h"
#include "web_ui.h"

extern WebServer gWebServer;
extern bool gApSetupMode;
extern bool gPendingFinishSetup;
extern uint32_t gPendingFinishMs;
extern bool gPendingReboot;
extern uint32_t gPendingRebootMs;
extern void enforceSafeOutboundDns();
extern volatile bool gOtaReconfigPending;
extern bool isSetupUnlocked();
extern TaskHandle_t gLoopTaskHandle;
extern TaskHandle_t gWebTaskHandle;

#define MIN_ADMIN_PASS_LEN 8

// Cybersecurity: login brute-force limiter, per client address.
// 5 wrong passwords lock THAT device out for 60 s, so a misbehaving gadget on
// the LAN can no longer keep the owner out of the panel. A device that keeps
// changing its address is caught by the global cap (25 failures a minute).
#define LOGIN_GUARD_SLOTS      6
#define LOGIN_MAX_FAILURES     5
#define LOGIN_LOCK_MS          60000UL
#define LOGIN_GLOBAL_MAX       25

struct LoginGuard {
  uint32_t ip;
  uint8_t failures;
  uint32_t lockUntilMs; // 0 = not locked
  uint32_t lastMs;
};
static LoginGuard gLoginGuards[LOGIN_GUARD_SLOTS];
static uint16_t gLoginGlobalFailures = 0;
static uint32_t gLoginGlobalWindowMs = 0;
static uint32_t gLoginGlobalLockUntilMs = 0;

inline uint32_t currentClientIpRaw() {
  return (uint32_t)gWebServer.client().remoteIP();
}

// Remaining ms of a lock; clears it once expired so it cannot return when millis() wraps.
inline uint32_t lockRemainingMs(uint32_t &lockUntilMs) {
  if (lockUntilMs == 0) return 0;
  uint32_t now = millis();
  if ((int32_t)(lockUntilMs - now) <= 0) {
    lockUntilMs = 0;
    return 0;
  }
  return lockUntilMs - now;
}

inline LoginGuard *findLoginGuard(uint32_t ip, bool create) {
  LoginGuard *freeSlot = nullptr;
  LoginGuard *oldest = &gLoginGuards[0];
  for (int i = 0; i < LOGIN_GUARD_SLOTS; i++) {
    if (gLoginGuards[i].ip == 0) {
      if (!freeSlot) freeSlot = &gLoginGuards[i];
      continue;
    }
    if (gLoginGuards[i].ip == ip) return &gLoginGuards[i];
    if ((int32_t)(gLoginGuards[i].lastMs - oldest->lastMs) < 0) oldest = &gLoginGuards[i];
  }
  if (!create) return nullptr;
  LoginGuard *slot = freeSlot ? freeSlot : oldest; // table full: the least recent device gives way
  slot->ip = ip;
  slot->failures = 0;
  slot->lockUntilMs = 0;
  slot->lastMs = millis();
  return slot;
}

// Seconds the calling device must still wait before another password attempt.
inline uint32_t loginLockRemainingSec() {
  uint32_t rem = lockRemainingMs(gLoginGlobalLockUntilMs);
  LoginGuard *g = findLoginGuard(currentClientIpRaw(), false);
  if (g) {
    uint32_t own = lockRemainingMs(g->lockUntilMs);
    if (own > rem) rem = own;
  }
  return (rem + 999) / 1000;
}

// Returns true when this failure locked the calling device out.
inline bool registerLoginFailure() {
  uint32_t now = millis();
  if (now - gLoginGlobalWindowMs > 60000UL) {
    gLoginGlobalWindowMs = now;
    gLoginGlobalFailures = 0;
  }
  if (++gLoginGlobalFailures >= LOGIN_GLOBAL_MAX) {
    uint32_t until = now + LOGIN_LOCK_MS;
    gLoginGlobalLockUntilMs = until ? until : 1;
    gLoginGlobalFailures = 0;
  }
  LoginGuard *g = findLoginGuard(currentClientIpRaw(), true);
  g->lastMs = now;
  if (++g->failures >= LOGIN_MAX_FAILURES) {
    uint32_t until = now + LOGIN_LOCK_MS;
    g->lockUntilMs = until ? until : 1;
    g->failures = 0;
    return true;
  }
  return false;
}

inline void clearLoginFailures() {
  LoginGuard *g = findLoginGuard(currentClientIpRaw(), false);
  if (g) {
    g->failures = 0;
    g->lockUntilMs = 0;
  }
}

// Called from loop(): retires expired login locks and expired sessions even
// when nobody visits the panel for weeks.
inline void maintainAuthTimers() {
  static uint32_t lastMs = 0;
  uint32_t now = millis();
  if (now - lastMs < 60000UL) return;
  lastMs = now;
  (void)lockRemainingMs(gLoginGlobalLockUntilMs);
  for (int i = 0; i < LOGIN_GUARD_SLOTS; i++) {
    (void)lockRemainingMs(gLoginGuards[i].lockUntilMs);
    // Forget devices that have been quiet for an hour.
    if (gLoginGuards[i].ip != 0 && gLoginGuards[i].lockUntilMs == 0 && (now - gLoginGuards[i].lastMs) > 3600000UL) {
      gLoginGuards[i].ip = 0;
      gLoginGuards[i].failures = 0;
    }
  }
  for (int i = 0; i < MAX_SESSIONS; i++) {
    if (gSessions[i].active && (int32_t)(now - gSessions[i].expiresMs) >= 0) {
      gSessions[i].active = false;
      gSessions[i].token[0] = '\0';
    }
  }
}

// ----------------------------------------------------------------------------
// API handlers run under the shared-state lock (see setupWebServerRoutes), but
// writing the answer to a slow or vanished browser can take seconds. So a
// handler only *stages* its answer with apiSend(); the route wrapper sends it
// after the lock is released, and DNS is never held up by a web client.
// ----------------------------------------------------------------------------
static bool gApiRespPending = false;
static int gApiRespCode = 200;
static const char *gApiRespType = "application/json";
static String gApiRespBody;

inline void apiSend(int code, const char *type, String &body) {
  gApiRespCode = code;
  gApiRespType = type;
  gApiRespBody = std::move(body); // no second copy of a large JSON
  gApiRespPending = true;
}
inline void apiSend(int code, const char *type, String &&body) {
  apiSend(code, type, body);
}
inline void apiSend(int code, const char *type, const char *body) {
  gApiRespCode = code;
  gApiRespType = type;
  gApiRespBody = body;
  gApiRespPending = true;
}

inline void addSecurityHeaders() {
  gWebServer.sendHeader("X-Frame-Options", "DENY");
  gWebServer.sendHeader("X-Content-Type-Options", "nosniff");
  gWebServer.sendHeader("Referrer-Policy", "no-referrer");
  // API answers carry settings and browsing history: never cache them.
  if (gWebServer.uri().startsWith("/api/")) gWebServer.sendHeader("Cache-Control", "no-store");
}

// Second line of defense behind the panel's HTML escaping: even if markup from
// the network slipped through, the browser may only talk to this device (plus
// the public AdGuard list catalog) and may not be framed.
static const char PANEL_CSP[] PROGMEM =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
  "img-src 'self' data:; font-src 'self' data:; connect-src 'self' https://adguardteam.github.io; "
  "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

// Cybersecurity: CSRF protection via custom header required on all POST API calls
inline bool requireCsrfHeader() {
  if (!gWebServer.hasHeader("X-Requested-With") ||
      gWebServer.header("X-Requested-With") != "DaUmBlock") {
    addSecurityHeaders();
    apiSend(403, "application/json", "{\"ok\":false,\"error\":\"Requisicao bloqueada (protecao CSRF)\"}");
    return false;
  }
  return true;
}

inline String extractSessionCookie() {
  if (!gWebServer.hasHeader("Cookie")) return "";
  String cookie = gWebServer.header("Cookie");
  int idx = cookie.indexOf("sid=");
  if (idx < 0) return "";
  int start = idx + 4;
  int end = cookie.indexOf(';', start);
  String tok = (end < 0) ? cookie.substring(start) : cookie.substring(start, end);
  tok.trim();
  return tok;
}

inline bool isAuthenticatedRequest() {
  return isSessionValid(extractSessionCookie());
}

inline bool requireAuth(bool checkCsrf = false) {
  if (checkCsrf && !requireCsrfHeader()) return false;
  if (!isAuthenticatedRequest()) {
    addSecurityHeaders();
    apiSend(401, "application/json", "{\"ok\":false,\"error\":\"Nao autorizado\"}");
    return false;
  }
  return true;
}

inline void sendJsonOk(const String &extraFields = "") {
  addSecurityHeaders();
  String out = "{\"ok\":true";
  if (extraFields.length() > 0) { out += ","; out += extraFields; }
  out += "}";
  apiSend(200, "application/json", out);
}

inline void sendJsonErr(int code, const char *msg) {
  addSecurityHeaders();
  String out = "{\"ok\":false,\"error\":\"";
  appendJsonEscaped(out, msg);
  out += "\"}";
  apiSend(code, "application/json", out);
}

// LittleFS.usedBytes() walks the entire filesystem (several ms). The dashboard
// polls every few seconds, so keep the figure for a minute; a sync refreshes it.
inline size_t fsUsedBytesCached() {
  static size_t cached = 0;
  static uint32_t atMs = 0;
  static bool wasSyncing = false;
  bool syncing = gHashEngine.sync.running;
  uint32_t now = millis();
  if (atMs == 0 || (now - atMs) > 60000UL || (wasSyncing && !syncing)) {
    cached = LittleFS.usedBytes();
    atMs = now ? now : 1;
  }
  wasSyncing = syncing;
  return cached;
}

inline String ipToStr(uint32_t raw) {
  IPAddress ip(raw);
  return ip.toString();
}

// ============================================================================
// Static & Logo Handlers
// ============================================================================
inline void handleRoot() {
  addSecurityHeaders();
  gWebServer.sendHeader("Content-Security-Policy", FPSTR(PANEL_CSP));
  gWebServer.sendHeader("Cache-Control", "no-cache");
  gWebServer.sendHeader("ETag", WEB_UI_ETAG);
  if (gWebServer.hasHeader("If-None-Match") && gWebServer.header("If-None-Match") == WEB_UI_ETAG) {
    gWebServer.send(304, "text/html; charset=utf-8", "");
    return;
  }
  // The panel is stored gzip-compressed (about 4x smaller in flash and on the wire).
  gWebServer.sendHeader("Content-Encoding", "gzip");
  gWebServer.send_P(200, "text/html; charset=utf-8", (const char *)WEB_UI_GZ, WEB_UI_GZ_LEN);
}

inline void handleLogoFull() {
  addSecurityHeaders();
  gWebServer.sendHeader("Cache-Control", "public, max-age=86400");
  gWebServer.send_P(200, "image/svg+xml", LOGO_FULL_SVG);
}

inline void handleLogoIcon() {
  addSecurityHeaders();
  gWebServer.sendHeader("Cache-Control", "public, max-age=86400");
  gWebServer.send_P(200, "image/svg+xml", LOGO_ICON_SVG);
}

// ============================================================================
// Auth & Setup Handlers
// ============================================================================
inline void handleApiStatus() {
  addSecurityHeaders();
  String ipStr = (WiFi.status() == WL_CONNECTED) ? WiFi.localIP().toString() : WiFi.softAPIP().toString();
  String out = "{";
  out += "\"accountCreated\":" + String(gConfig.accountCreated ? "true" : "false") + ",";
  out += "\"wifiConfigured\":" + String(gConfig.wifiConfigured ? "true" : "false") + ",";
  out += "\"apMode\":" + String(gApSetupMode ? "true" : "false") + ",";
  out += "\"authenticated\":" + String(isAuthenticatedRequest() ? "true" : "false") + ",";
  out += "\"ip\":\"" + ipStr + "\",";
  out += "\"resetReason\":" + String((int)esp_reset_reason()) + ",";
  out += "\"uptimeSec\":" + String((uint32_t)uptimeSeconds()) + ",";
  out += "\"syncRunning\":" + String(gHashEngine.sync.running ? "true" : "false") + ",";
  out += "\"totalHashes\":" + String(gHashEngine.totalHashes) + ",";
  out += "\"version\":\"" DAUMBLOCK_VERSION "\",";
  out += "\"setupLocked\":" + String((!gConfig.accountCreated && !isSetupUnlocked()) ? "true" : "false") + ",";
  out += "\"hostname\":\""; appendJsonEscaped(out, gConfig.hostname); out += "\"}";
  apiSend(200, "application/json", out);
}

inline void handleSetupAccount() {
  if (!requireCsrfHeader()) return;
  if (gConfig.accountCreated) { sendJsonErr(403, "Conta ja foi criada"); return; }
  if (!isSetupUnlocked()) {
    sendJsonErr(403, "Por seguranca, a conta so pode ser criada ate 10 minutos depois de ligar a placa. "
                     "Aperte uma vez o botao BOOT da placa (ou religue-a na energia) e tente de novo.");
    return;
  }
  String u = gWebServer.arg("user");
  String p = gWebServer.arg("pass");
  u.trim();
  if (u.length() < 3 || u.length() > 30) { sendJsonErr(400, "Usuario deve ter entre 3 e 30 caracteres"); return; }
  if (p.length() < MIN_ADMIN_PASS_LEN || p.length() > 64) { sendJsonErr(400, "Senha deve ter entre 8 e 64 caracteres"); return; }

  setAdminCredentials(u.c_str(), p.c_str());
  saveConfig();

  String tok = createSessionToken();
  gWebServer.sendHeader("Set-Cookie", "sid=" + tok + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400");
  sendJsonOk();
}

inline void handleLogin() {
  if (!requireCsrfHeader()) return;
  uint32_t rem = loginLockRemainingSec();
  if (rem > 0) {
    char msg[80];
    snprintf(msg, sizeof(msg), "Muitas tentativas. Aguarde %lus para tentar novamente.", (unsigned long)rem);
    sendJsonErr(429, msg);
    return;
  }

  String u = gWebServer.arg("user");
  String p = gWebServer.arg("pass");
  u.trim();
  if (u.length() > 64 || p.length() > 128 || !verifyPassword(u.c_str(), p.c_str())) {
    if (registerLoginFailure()) {
      sendJsonErr(429, "5 tentativas incorretas. Login bloqueado por 60 segundos.");
      return;
    }
    sendJsonErr(200, "Usuario ou senha invalidos");
    return;
  }

  clearLoginFailures();
  if (gConfig.passAlgo != PASS_ALGO_PBKDF2_SHA256) {
    // Account created by older firmware: re-hash with PBKDF2 now that we hold the password.
    setAdminCredentials(gConfig.adminUser, p.c_str());
    saveConfig();
  }
  String tok = createSessionToken();
  gWebServer.sendHeader("Set-Cookie", "sid=" + tok + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400");
  sendJsonOk();
}

// Changes that could hand over the device (new admin login, OTA password, turning
// certificate validation off) need the current password again: a session cookie
// sniffed from this plain-HTTP panel is not enough.
inline bool requireCurrentPassword() {
  if (loginLockRemainingSec() > 0) {
    sendJsonErr(429, "Muitas tentativas. Aguarde um minuto e tente de novo.");
    return false;
  }
  String cur = gWebServer.arg("cur");
  if (cur.length() == 0 || cur.length() > 128 || !verifyPassword(gConfig.adminUser, cur.c_str())) {
    registerLoginFailure();
    sendJsonErr(403, "Senha atual incorreta");
    return false;
  }
  return true;
}

inline void handleLogout() {
  if (!requireCsrfHeader()) return;
  invalidateSession(extractSessionCookie());
  gWebServer.sendHeader("Set-Cookie", "sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
  sendJsonOk();
}

inline void handleWifiScan() {
  if (!requireAuth()) return;
  // The scan runs in the background (a blocking scan froze DNS for 2-4 s). The
  // panel polls this endpoint until "scanning" turns false.
  int n = WiFi.scanComplete();
  if (n == WIFI_SCAN_FAILED) {
    WiFi.scanNetworks(true, false);
    sendJsonOk("\"scanning\":true,\"networks\":[]");
    return;
  }
  if (n == WIFI_SCAN_RUNNING) {
    sendJsonOk("\"scanning\":true,\"networks\":[]");
    return;
  }

  struct NetInfo { String ssid; int32_t rssi; bool open; };
  NetInfo nets[24];
  int count = 0;

  for (int i = 0; i < n && count < 24; i++) {
    String ss = WiFi.SSID(i);
    if (ss.length() == 0) continue;
    int32_t rssi = WiFi.RSSI(i);
    bool open = (WiFi.encryptionType(i) == WIFI_AUTH_OPEN);
    int dup = -1;
    for (int j = 0; j < count; j++) { if (nets[j].ssid == ss) { dup = j; break; } }
    if (dup >= 0) { if (rssi > nets[dup].rssi) nets[dup].rssi = rssi; }
    else { nets[count++] = { ss, rssi, open }; }
  }
  WiFi.scanDelete();

  std::sort(nets, nets + count, [](const NetInfo &a, const NetInfo &b) { return a.rssi > b.rssi; });

  addSecurityHeaders();
  String out = "{\"ok\":true,\"scanning\":false,\"networks\":[";
  for (int i = 0; i < count; i++) {
    if (i > 0) out += ",";
    out += "{\"ssid\":\""; appendJsonEscaped(out, nets[i].ssid.c_str());
    out += "\",\"rssi\":" + String(nets[i].rssi) + ",\"open\":" + String(nets[i].open ? "true" : "false") + "}";
  }
  out += "]}";
  apiSend(200, "application/json", out);
}

// Fixed-IP fields of a Wi-Fi form, checked as a set before anything is changed.
struct StaticIpRequest {
  bool useStatic;
  uint32_t ip, gw, mask;
};

// Returns false after answering 400 when the three addresses cannot work together.
inline bool readStaticIpRequest(StaticIpRequest &r) {
  r.useStatic = (gWebServer.arg("useStatic") == "1");
  r.ip = r.gw = r.mask = 0;
  if (!r.useStatic) return true;
  String ipS = gWebServer.arg("ip"), gwS = gWebServer.arg("gw"), snS = gWebServer.arg("sn");
  ipS.trim(); gwS.trim(); snS.trim();
  const char *msg = nullptr;
  switch (validateStaticNetwork(ipS.c_str(), gwS.c_str(), snS.c_str(), r.ip, r.gw, r.mask)) {
    case STATIC_NET_OK:       return true;
    case STATIC_NET_FORMAT:   msg = "Informe IP, gateway e mascara no formato 192.168.1.10"; break;
    case STATIC_NET_MASK:     msg = "Mascara invalida. Use uma mascara continua, como 255.255.255.0"; break;
    case STATIC_NET_RESERVED: msg = "IP ou gateway reservado (endereco de rede, broadcast ou uso especial)"; break;
    case STATIC_NET_SAME:     msg = "O IP do DaUmBlock precisa ser diferente do IP do roteador"; break;
    default:                  msg = "O IP e o gateway precisam estar na mesma sub-rede"; break;
  }
  sendJsonErr(400, msg);
  return false;
}

inline IPAddress ipFromHostOrder(uint32_t v) {
  return IPAddress((uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v);
}

inline void storeStaticIpRequest(const StaticIpRequest &r) {
  gConfig.useStaticIp = r.useStatic;
  if (!r.useStatic) return;
  formatIpv4(r.ip, gConfig.staticIp, sizeof(gConfig.staticIp));
  formatIpv4(r.gw, gConfig.gateway, sizeof(gConfig.gateway));
  formatIpv4(r.mask, gConfig.subnet, sizeof(gConfig.subnet));
}

inline void handleSetupWifi() {
  if (!requireAuth(true)) return;
  String ssid = gWebServer.arg("ssid");
  String pass = gWebServer.arg("pass");

  ssid.trim();
  if (ssid.length() == 0 || ssid.length() > 32) { sendJsonErr(400, "SSID invalido"); return; }

  // Validate before dropping the current connection.
  StaticIpRequest net;
  if (!readStaticIpRequest(net)) return;

  WiFi.mode(WIFI_AP_STA);
  WiFi.setSleep(false);
  WiFi.disconnect(false);
  delay(100);

  if (net.useStatic) {
    WiFi.config(ipFromHostOrder(net.ip), ipFromHostOrder(net.gw), ipFromHostOrder(net.mask), IPAddress(1, 1, 1, 1));
  } else {
    WiFi.config(INADDR_NONE, INADDR_NONE, INADDR_NONE);
  }

  WiFi.setHostname(gConfig.hostname);
  WiFi.begin(ssid.c_str(), pass.c_str());

  uint32_t start = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - start) < 14000UL) {
    delay(150);
    yield();
  }

  if (WiFi.status() != WL_CONNECTED) {
    WiFi.disconnect(false);
    sendJsonErr(200, "Nao foi possivel conectar ao Wi-Fi. Verifique a senha e se a rede e 2.4 GHz.");
    return;
  }

  safeStrCopy(gConfig.wifiSsid, ssid.c_str(), sizeof(gConfig.wifiSsid));
  safeStrCopy(gConfig.wifiPass, pass.c_str(), sizeof(gConfig.wifiPass));
  storeStaticIpRequest(net);
  gConfig.wifiConfigured = true;
  saveConfig();

  String ipStr = WiFi.localIP().toString();
  String extra = "\"ip\":\"" + ipStr + "\",\"hostname\":\"";
  appendJsonEscaped(extra, gConfig.hostname);
  extra += "\"";
  sendJsonOk(extra);
}

inline void handleSetupFinish() {
  if (!requireAuth(true)) return;
  gPendingFinishSetup = true;
  gPendingFinishMs = millis() + 1200UL;
  sendJsonOk();
}

// ============================================================================
// Dashboard, Protection & Clients
// ============================================================================
inline void handleDashboard() {
  if (!requireAuth()) return;
  gStats.rotateHourlyIfNeeded();
  addSecurityHeaders();

  String out;
  out.reserve(4000);
  out = "{";
  out += "\"ip\":\"" + WiFi.localIP().toString() + "\",";
  out += "\"hostname\":\""; appendJsonEscaped(out, gConfig.hostname); out += "\",";
  out += "\"ssid\":\""; appendJsonEscaped(out, gConfig.wifiSsid); out += "\",";
  out += "\"rssi\":" + String(WiFi.RSSI()) + ",";
  out += "\"upstreamMode\":" + String(gConfig.upstreamMode) + ",";
  out += "\"retentionDays\":" + String(gConfig.retentionDays) + ",";
  out += "\"dohServed\":" + String(gStats.metrics.dohOk) + ",";
  out += "\"dohFailing\":" + String((gConfig.upstreamMode == 0 && gDnsServer.dohFailing) ? "true" : "false") + ",";
  out += "\"strictDoh\":" + String(gConfig.strictDoh ? "true" : "false") + ",";
  out += "\"profile\":\"" DAUMBLOCK_PROFILE_NAME "\",";
  out += "\"youtubeRestrict\":" + String(gConfig.youtubeRestrictMode) + ",";
  out += "\"safeSearch\":" + String(gConfig.safeSearchEnabled ? "true" : "false") + ",";
  out += "\"bedtimeActive\":" + String(gHashEngine.isBedtimeNow() ? "true" : "false") + ",";
  out += "\"localDnsCount\":" + String(gLocalDns.enabledCount()) + ",";

  bool protActive = gDnsServer.isProtectionActiveNow();
  uint32_t pauseRem = gDnsServer.getPauseRemainingSec();
  const char *pmode = "on";
  if (!gConfig.protectionEnabled) pmode = "off";
  else if (pauseRem > 300) pmode = "pause30";
  else if (pauseRem > 0) pmode = "pause5";

  out += "\"protectionActive\":" + String(protActive ? "true" : "false") + ",";
  out += "\"protectionMode\":\"" + String(pmode) + "\",";
  out += "\"pauseRemainingSec\":" + String(pauseRem) + ",";

  out += "\"totalQueries\":" + String(gStats.data.totalQueries) + ",";
  out += "\"queryIdleSec\":" + String(gStats.queryIdleSeconds()) + ",";
  out += "\"blockedQueries\":" + String(gStats.data.blockedQueries) + ",";
  out += "\"blockedPct\":" + String(gStats.getBlockedPercent(), 2) + ",";
  out += "\"avgLatencyMs\":" + String(gStats.getAvgLatencyMs(), 2) + ",";
  out += "\"cacheHitPct\":" + String(gStats.getCacheHitPercent(), 2) + ",";

  out += "\"totalHashes\":" + String(gHashEngine.totalHashes) + ",";
  out += "\"estRawBytes\":" + String(gHashEngine.estRawBytes) + ",";
  out += "\"syncRunning\":" + String(gHashEngine.sync.running ? "true" : "false") + ",";

  out += "\"uptimeSec\":" + String((uint32_t)uptimeSeconds()) + ",";
  out += "\"chipModel\":\""; appendJsonEscaped(out, ESP.getChipModel()); out += "\",";
  out += "\"freeHeap\":" + String(ESP.getFreeHeap()) + ",";
  out += "\"totalHeap\":" + String(ESP.getHeapSize()) + ",";
  out += "\"fsUsed\":" + String(fsUsedBytesCached()) + ",";
  out += "\"fsTotal\":" + String(LittleFS.totalBytes()) + ",";
  out += "\"cacheUsed\":" + String(gDnsServer.getCacheUsedCount()) + ",";
  out += "\"cacheMax\":" + String(DNS_CACHE_SLOTS) + ",";

  out += "\"hourlyAllowed\":[";
  for (int i = 0; i < 24; i++) { if (i > 0) out += ","; out += String(gStats.data.hourlyAllowed[i]); }
  out += "],\"hourlyBlocked\":[";
  for (int i = 0; i < 24; i++) { if (i > 0) out += ","; out += String(gStats.data.hourlyBlocked[i]); }
  out += "],";

  DailyStatEntry sortedD[MAX_HISTORY_DAYS];
  int dCount = 0;
  for (int i = 0; i < MAX_HISTORY_DAYS; i++) {
    if (gStats.data.dailyHistory[i].dayIndex > 0) sortedD[dCount++] = gStats.data.dailyHistory[i];
  }
  std::sort(sortedD, sortedD + dCount, [](const DailyStatEntry &a, const DailyStatEntry &b) { return a.dayIndex < b.dayIndex; });
  int startD = (dCount > 30) ? (dCount - 30) : 0;
  out += "\"dailyHistory\":[";
  for (int i = startD; i < dCount; i++) {
    if (i > startD) out += ",";
    out += "{\"d\":" + String(sortedD[i].dayIndex) + ",\"a\":" + String(sortedD[i].allowed) + ",\"b\":" + String(sortedD[i].blocked) + "}";
  }
  out += "],";

  TopDomainEntry sortedB[TOP_TABLE_SIZE];
  memcpy(sortedB, gStats.topBlocked, sizeof(sortedB));
  std::sort(sortedB, sortedB + TOP_TABLE_SIZE, [](const TopDomainEntry &a, const TopDomainEntry &b) { return a.count > b.count; });
  out += "\"topBlocked\":[";
  bool first = true;
  for (int i = 0; i < TOP_REPORT_COUNT && sortedB[i].count > 0; i++) {
    if (!first) out += ",";
    out += "{\"name\":\""; appendJsonEscaped(out, sortedB[i].domain);
    out += "\",\"count\":" + String(sortedB[i].count) + "}";
    first = false;
  }
  out += "],";

  TopDomainEntry sortedQ[TOP_TABLE_SIZE];
  memcpy(sortedQ, gStats.topQueried, sizeof(sortedQ));
  std::sort(sortedQ, sortedQ + TOP_TABLE_SIZE, [](const TopDomainEntry &a, const TopDomainEntry &b) { return a.count > b.count; });
  out += "\"topQueried\":[";
  first = true;
  for (int i = 0; i < TOP_REPORT_COUNT && sortedQ[i].count > 0; i++) {
    if (!first) out += ",";
    out += "{\"name\":\""; appendJsonEscaped(out, sortedQ[i].domain);
    out += "\",\"count\":" + String(sortedQ[i].count) + "}";
    first = false;
  }
  out += "],";

  TopClientEntry sortedC[TOP_TABLE_SIZE];
  memcpy(sortedC, gStats.topClients, sizeof(sortedC));
  std::sort(sortedC, sortedC + TOP_TABLE_SIZE, [](const TopClientEntry &a, const TopClientEntry &b) { return a.count > b.count; });
  out += "\"topClients\":[";
  first = true;
  for (int i = 0; i < TOP_REPORT_COUNT && sortedC[i].count > 0; i++) {
    if (!first) out += ",";
    const char *cname = gStats.getClientName(sortedC[i].ip);
    uint8_t cicon = gStats.getClientIcon(sortedC[i].ip);
    out += "{\"ip\":\"" + ipToStr(sortedC[i].ip) + "\",\"name\":\"";
    appendJsonEscaped(out, cname);
    out += "\",\"icon\":" + String(cicon) + ",\"count\":" + String(sortedC[i].count) + ",\"blocked\":" + String(sortedC[i].blocked) + "}";
    first = false;
  }
  out += "]}";

  apiSend(200, "application/json", out);
}

inline void handleRenameClient() {
  if (!requireAuth(true)) return;
  String ipS = gWebServer.arg("ip");
  String nm  = gWebServer.arg("name");
  int icon   = gWebServer.hasArg("icon") ? gWebServer.arg("icon").toInt() : 255;
  IPAddress ip;
  if (!ip.fromString(ipS)) { sendJsonErr(400, "IP invalido"); return; }
  nm.trim();
  gStats.setCustomClientName((uint32_t)ip, nm.c_str(), (uint8_t)icon);
  sendJsonOk();
}

inline void handleProtection() {
  if (!requireAuth(true)) return;
  String m = gWebServer.arg("mode");
  if (m == "on") {
    gConfig.protectionEnabled = true;
    gDnsServer.setPauseSeconds(0);
    saveConfig();
  } else if (m == "pause5") {
    gConfig.protectionEnabled = true;
    gDnsServer.setPauseSeconds(300); // Monotonic 5 min pause — DNS keeps resolving!
  } else if (m == "pause30") {
    gConfig.protectionEnabled = true;
    gDnsServer.setPauseSeconds(1800); // Monotonic 30 min pause — DNS keeps resolving!
  } else if (m == "off") {
    gConfig.protectionEnabled = false;
    gDnsServer.setPauseSeconds(0);
    saveConfig();
  }
  sendJsonOk();
}

// ============================================================================
// Query Log, Lists, Rules, Parental & Settings
// ============================================================================
inline void appendLogRingJson(String &out, const QueryLogEntry *ring, int ringSize, int head) {
  out += "[";
  bool first = true;
  for (int i = 0; i < ringSize; i++) {
    int idx = (head - 1 - i + ringSize) % ringSize;
    const QueryLogEntry &e = ring[idx];
    if (!e.valid) continue;
    if (!first) out += ",";
    const char *cname = gStats.getClientName(e.clientIp);
    out += "{\"ts\":" + String(e.timestamp) + ",\"domain\":\"";
    appendJsonEscaped(out, e.domain);
    out += "\",\"client\":\"" + ipToStr(e.clientIp) + "\",\"clientName\":\"";
    appendJsonEscaped(out, cname);
    out += "\",\"qtype\":" + String(e.qtype) +
           ",\"status\":" + String(e.status) + ",\"lat\":" + String(e.latencyMs) + "}";
    first = false;
  }
  out += "]";
}

inline void handleQueryLog() {
  if (!requireAuth()) return;
  addSecurityHeaders();
  String view = gWebServer.arg("view");
  uint16_t blkCnt = 0;
  for (int i = 0; i < BLOCKED_LOG_SIZE; i++) {
    if (gStats.blockedRing[i].valid) blkCnt++;
  }

  String out;
  const size_t perEntry = 150;
  if (view == "blocked") {
    out.reserve(64 + (size_t)BLOCKED_LOG_SIZE * perEntry);
    out = "{\"blockedCount\":" + String(blkCnt) + ",\"blockedEntries\":";
    appendLogRingJson(out, gStats.blockedRing, BLOCKED_LOG_SIZE, gStats.blockedHead);
    out += "}";
  } else if (view == "all") {
    out.reserve(64 + (size_t)QUERY_LOG_SIZE * perEntry);
    out = "{\"blockedCount\":" + String(blkCnt) + ",\"entries\":";
    appendLogRingJson(out, gStats.logRing, QUERY_LOG_SIZE, gStats.logHead);
    out += "}";
  } else {
    out.reserve(96 + (size_t)(QUERY_LOG_SIZE + BLOCKED_LOG_SIZE) * perEntry);
    out = "{\"blockedCount\":" + String(blkCnt) + ",\"entries\":";
    appendLogRingJson(out, gStats.logRing, QUERY_LOG_SIZE, gStats.logHead);
    out += ",\"blockedEntries\":";
    appendLogRingJson(out, gStats.blockedRing, BLOCKED_LOG_SIZE, gStats.blockedHead);
    out += "}";
  }
  apiSend(200, "application/json", out);
}

inline void handleGetLists() {
  if (!requireAuth()) return;
  addSecurityHeaders();
  size_t total = LittleFS.totalBytes();
  size_t used  = fsUsedBytesCached();
  size_t freeB = (total > used) ? (total - used) : 0;

  String out;
  out.reserve(3200);
  out = "{\"totalHashes\":" + String(gHashEngine.totalHashes) +
        ",\"estRawBytes\":" + String(gHashEngine.estRawBytes) +
        ",\"fsTotal\":" + String(total) +
        ",\"fsFree\":" + String(freeB) +
        ",\"autoUpdateMode\":" + String(gConfig.autoUpdateMode) +
        ",\"capacity\":" + String((uint32_t)(HASH_BUCKETS * MAX_HASHES_PER_BUCKET)) +
        ",\"overCapacity\":" + String(gStats.metrics.domainsOverCapacity) +
        ",\"syncing\":" + String(gHashEngine.sync.running ? "true" : "false") +
        ",\"lists\":[";
  for (uint8_t i = 0; i < gConfig.listCount; i++) {
    if (i > 0) out += ",";
    out += "{\"name\":\""; appendJsonEscaped(out, gConfig.lists[i].name);
    out += "\",\"url\":\""; appendJsonEscaped(out, gConfig.lists[i].url);
    out += "\",\"enabled\":" + String(gConfig.lists[i].enabled ? "true" : "false") +
           ",\"count\":" + String(gConfig.lists[i].domainCount) +
           ",\"httpCode\":" + String(gListLastStatus[i]) + "}";
  }
  out += "]}";
  apiSend(200, "application/json", out);
}

// Row positions shift when another tab adds or removes a list, so the panel also
// sends the URL it was looking at. Returns -1 after answering with the error.
inline int requestedListIndex() {
  String raw = gWebServer.arg("idx");
  int idx = raw.toInt();
  if (raw.length() == 0 || raw != String(idx) || idx < 0 || idx >= gConfig.listCount) {
    sendJsonErr(400, "Indice invalido");
    return -1;
  }
  if (gWebServer.hasArg("url") && gWebServer.arg("url") != gConfig.lists[idx].url) {
    sendJsonErr(409, "As listas mudaram em outra aba. Confira e tente de novo.");
    return -1;
  }
  return idx;
}

inline void handleListToggle() {
  if (!requireAuth(true)) return;
  int idx = requestedListIndex();
  if (idx < 0) return;
  bool en = (gWebServer.arg("enabled") == "1");
  gConfig.lists[idx].enabled = en;
  if (!en) {
    gConfig.lists[idx].domainCount = 0;
    gConfig.lists[idx].lastUpdated = 0;
    gListLastStatus[idx] = 0;
  }
  saveConfig();
  gHashEngine.requestBackgroundSync(!en); // Incremental when enabling, full rebuild when disabling
  sendJsonOk();
}

inline void handleListAdd() {
  if (!requireAuth(true)) return;
  if (gConfig.listCount >= MAX_BLOCKLISTS) { sendJsonErr(400, "Limite maximo de 16 listas atingido"); return; }
  String name = gWebServer.arg("name");
  String url  = gWebServer.arg("url");
  name.trim(); url.trim();
  if (name.length() == 0 || name.length() > 39) { sendJsonErr(400, "Nome da lista deve ter entre 1 e 39 caracteres"); return; }
  if (url.length() > 190 || !isSafePublicUrl(url.c_str(), true)) {
    sendJsonErr(400, "URL invalida ou bloqueada por seguranca (use URL publica https://)");
    return;
  }
  // Prevent duplicates
  for (uint8_t i = 0; i < gConfig.listCount; i++) {
    if (url.equalsIgnoreCase(gConfig.lists[i].url)) {
      gConfig.lists[i].enabled = true;
      saveConfig();
      gHashEngine.requestBackgroundSync(false); // Incremental only
      sendJsonOk();
      return;
    }
  }
  BlocklistSource &dst = gConfig.lists[gConfig.listCount++];
  safeStrCopy(dst.name, name.c_str(), sizeof(dst.name));
  safeStrCopy(dst.url, url.c_str(), sizeof(dst.url));
  dst.enabled = true;
  dst.domainCount = 0;
  dst.lastUpdated = 0;
  gListLastStatus[gConfig.listCount - 1] = 0;
  saveConfig();
  gHashEngine.requestBackgroundSync(false); // Incremental: downloads ONLY this new list!
  sendJsonOk();
}

inline void handleListDelete() {
  if (!requireAuth(true)) return;
  int idx = requestedListIndex();
  if (idx < 0) return;
  for (int i = idx; i < gConfig.listCount - 1; i++) {
    gConfig.lists[i] = gConfig.lists[i + 1];
    gListLastStatus[i] = gListLastStatus[i + 1];
  }
  gConfig.listCount--;
  saveConfig();
  gHashEngine.requestBackgroundSync(true); // Full rebuild to remove deleted list hashes
  sendJsonOk();
}

inline void handleListSchedule() {
  if (!requireAuth(true)) return;
  int m = gWebServer.arg("mode").toInt();
  if (m < 0 || m > 2) m = 0;
  gConfig.autoUpdateMode = (uint8_t)m;
  saveConfig();
  sendJsonOk();
}

inline void handleSyncStart() {
  if (!requireAuth(true)) return;
  if (gHashEngine.startSyncAsync()) {
    gDnsServer.clearCache();
    sendJsonOk();
  } else {
    sendJsonErr(200, gHashEngine.sync.message);
  }
}

inline void handleSyncStatus() {
  if (!requireAuth()) return;
  addSecurityHeaders();
  const SyncProgress &s = gHashEngine.sync;
  String out = "{";
  out += "\"running\":" + String(s.running ? "true" : "false") + ",";
  out += "\"done\":" + String(s.done ? "true" : "false") + ",";
  out += "\"hadError\":" + String(s.hadError ? "true" : "false") + ",";
  out += "\"flashLimit\":" + String(s.flashLimitReached ? "true" : "false") + ",";
  out += "\"phase\":" + String(s.phase) + ",";
  out += "\"currentListIdx\":" + String(s.currentListIdx) + ",";
  out += "\"totalEnabledLists\":" + String(s.totalEnabledLists) + ",";
  out += "\"linesParsed\":" + String(s.linesParsed) + ",";
  out += "\"hashesCollected\":" + String(s.hashesCollected) + ",";
  out += "\"uniqueHashes\":" + String(s.uniqueHashes) + ",";
  out += "\"compactBucket\":" + String(s.compactBucket) + ",";
  out += "\"message\":\""; appendJsonEscaped(out, s.message); out += "\"}";
  apiSend(200, "application/json", out);
}

inline void handleGetRules() {
  if (!requireAuth()) return;
  addSecurityHeaders();
  String out = "{\"nativeMask\":" + String(gConfig.nativeTrackersMask) +
               ",\"categoriesMask\":" + String(gConfig.categoriesMask) +
               ",\"appsMask\":" + String(gConfig.blockedAppsMask) +
               ",\"youtubeRestrict\":" + String(gConfig.youtubeRestrictMode) +
               ",\"safeSearch\":" + String(gConfig.safeSearchEnabled ? "true" : "false") +
               ",\"bedtimeEnabled\":" + String(gConfig.bedtimeEnabled ? "true" : "false") +
               ",\"bedtimeStart\":" + String(gConfig.bedtimeStartHour) +
               ",\"bedtimeEnd\":" + String(gConfig.bedtimeEndHour) +
               ",\"bedtimeActive\":" + String(gHashEngine.isBedtimeNow() ? "true" : "false") +
               ",\"deny\":" + gHashEngine.readCustomDomainListJson(false) +
               ",\"allow\":" + gHashEngine.readCustomDomainListJson(true) + "}";
  apiSend(200, "application/json", out);
}

inline void handleSaveParental() {
  if (!requireAuth(true)) return;
  if (gWebServer.hasArg("ytMode")) {
    int m = gWebServer.arg("ytMode").toInt();
    if (m < 0 || m > 2) m = 0;
    gConfig.youtubeRestrictMode = (uint8_t)m;
  }
  if (gWebServer.hasArg("safeSearch")) gConfig.safeSearchEnabled = (gWebServer.arg("safeSearch") == "1");
  if (gWebServer.hasArg("bedEnabled")) gConfig.bedtimeEnabled = (gWebServer.arg("bedEnabled") == "1");
  if (gWebServer.hasArg("bedStart")) { int h = gWebServer.arg("bedStart").toInt(); if (h >= 0 && h <= 23) gConfig.bedtimeStartHour = (uint8_t)h; }
  if (gWebServer.hasArg("bedEnd"))   { int h = gWebServer.arg("bedEnd").toInt();   if (h >= 0 && h <= 23) gConfig.bedtimeEndHour = (uint8_t)h; }
  gDnsServer.clearCache();
  saveConfig();
  sendJsonOk();
}

inline void handleFilterToggle() {
  if (!requireAuth(true)) return;
  String grp = gWebServer.arg("group");
  int bit = gWebServer.arg("bit").toInt();
  bool en = (gWebServer.arg("enabled") == "1");

  if (grp == "native" && bit >= 0 && bit < MAX_NATIVE_TRACKERS) {
    if (en) gConfig.nativeTrackersMask |= (uint16_t)(1U << bit);
    else    gConfig.nativeTrackersMask &= (uint16_t)~(1U << bit);
  } else if (grp == "category" && bit >= 0 && bit < MAX_CATEGORIES) {
    if (en) gConfig.categoriesMask |= (uint16_t)(1U << bit);
    else    gConfig.categoriesMask &= (uint16_t)~(1U << bit);
  } else if (grp == "app" && bit >= 0 && bit < MAX_APPS_GAMES) {
    if (en) gConfig.blockedAppsMask |= (1UL << bit);
    else    gConfig.blockedAppsMask &= ~(1UL << bit);
  } else {
    sendJsonErr(400, "Filtro invalido");
    return;
  }

  gHashEngine.rebuildBuiltinHashes();
  gDnsServer.clearCache();
  saveConfig();
  if (grp == "native" || (grp == "category" && bit < 3)) {
    gHashEngine.requestBackgroundSync(!en); // Incremental when enabling, full rebuild when disabling
  }
  sendJsonOk();
}

inline void handleRuleAdd() {
  if (!requireAuth(true)) return;
  String type = gWebServer.arg("type");
  String dom  = gWebServer.arg("domain");
  bool isAllow = (type == "allow");
  if (gHashEngine.addCustomDomain(isAllow, dom.c_str())) {
    gDnsServer.clearCache();
    sendJsonOk();
  } else {
    sendJsonErr(200, "Dominio invalido ou limite de regras atingido");
  }
}

inline void handleRuleRemove() {
  if (!requireAuth(true)) return;
  String type = gWebServer.arg("type");
  String dom  = gWebServer.arg("domain");
  bool isAllow = (type == "allow");
  gHashEngine.removeCustomDomain(isAllow, dom.c_str());
  gDnsServer.clearCache();
  sendJsonOk();
}

// ============================================================================
// Local DNS Records Handlers
// ============================================================================
inline void handleGetLocalDns() {
  if (!requireAuth()) return;
  addSecurityHeaders();
  apiSend(200, "application/json", gLocalDns.toJson());
}

inline void handleLocalDnsAdd() {
  if (!requireAuth(true)) return;
  String dom = gWebServer.arg("domain");
  String ip  = gWebServer.arg("ip");
  const char *err = nullptr;
  if (gLocalDns.addRecord(dom.c_str(), ip.c_str(), &err)) {
    gDnsServer.clearCache();
    sendJsonOk();
  } else {
    sendJsonErr(400, err ? err : "Erro ao adicionar registro local");
  }
}

inline void handleLocalDnsUpdate() {
  if (!requireAuth(true)) return;
  if (!gWebServer.hasArg("idx")) { sendJsonErr(400, "Indice ausente"); return; }
  int idx = gWebServer.arg("idx").toInt();
  String dom = gWebServer.arg("domain");
  String ip  = gWebServer.arg("ip");
  const char *err = nullptr;
  if (gLocalDns.updateRecord(idx, dom.c_str(), ip.c_str(), &err)) {
    gDnsServer.clearCache();
    sendJsonOk();
  } else {
    sendJsonErr(400, err ? err : "Erro ao atualizar registro local");
  }
}

inline void handleLocalDnsToggle() {
  if (!requireAuth(true)) return;
  if (!gWebServer.hasArg("idx")) { sendJsonErr(400, "Indice ausente"); return; }
  int idx = gWebServer.arg("idx").toInt();
  bool en = (gWebServer.arg("enabled") == "1");
  if (gLocalDns.toggleRecord(idx, en)) {
    gDnsServer.clearCache();
    sendJsonOk();
  } else {
    sendJsonErr(400, "Registro nao encontrado");
  }
}

inline void handleLocalDnsDelete() {
  if (!requireAuth(true)) return;
  if (!gWebServer.hasArg("idx")) { sendJsonErr(400, "Indice ausente"); return; }
  int idx = gWebServer.arg("idx").toInt();
  if (gLocalDns.deleteRecord(idx)) {
    gDnsServer.clearCache();
    sendJsonOk();
  } else {
    sendJsonErr(400, "Registro nao encontrado");
  }
}

inline void handleGetSettings() {
  if (!requireAuth()) return;
  addSecurityHeaders();
  String out = "{";
  out += "\"upstreamMode\":" + String(gConfig.upstreamMode) + ",";
  out += "\"dohUrl1\":\""; appendJsonEscaped(out, gConfig.dohUrl1); out += "\",";
  out += "\"dohUrl2\":\""; appendJsonEscaped(out, gConfig.dohUrl2); out += "\",";
  out += "\"upstream1\":\""; appendJsonEscaped(out, gConfig.upstream1); out += "\",";
  out += "\"upstream2\":\""; appendJsonEscaped(out, gConfig.upstream2); out += "\",";
  out += "\"blockMode\":" + String(gConfig.blockMode) + ",";
  out += "\"cacheEnabled\":" + String(gConfig.cacheEnabled ? "true" : "false") + ",";
  out += "\"blockIPv6Ads\":" + String(gConfig.blockIPv6Ads ? "true" : "false") + ",";
  out += "\"retentionDays\":" + String(gConfig.retentionDays) + ",";
  out += "\"tzOffset\":" + String((int)gConfig.tzOffsetHours) + ",";
  out += "\"apSsid\":\""; appendJsonEscaped(out, gConfig.apSsid); out += "\",";
  out += "\"apHidden\":" + String(gConfig.apHidden ? "true" : "false") + ",";
  out += "\"recoveryApEnabled\":" + String(gConfig.recoveryApEnabled ? "true" : "false") + ",";
  // With no WPA2 password chosen, the recovery AP uses the one generated for this device.
  bool apPassSet = strlen(gConfig.apPass) >= 8;
  out += "\"apPassSet\":" + String(apPassSet ? "true" : "false") + ",";
  out += "\"recoveryPass\":\""; if (!apPassSet) out += getRecoveryApPassword(); out += "\",";
  out += "\"wifiSsid\":\""; appendJsonEscaped(out, gConfig.wifiSsid); out += "\",";
  out += "\"hostname\":\""; appendJsonEscaped(out, gConfig.hostname); out += "\",";
  out += "\"useStaticIp\":" + String(gConfig.useStaticIp ? "true" : "false") + ",";
  out += "\"staticIp\":\""; appendJsonEscaped(out, gConfig.staticIp); out += "\",";
  out += "\"gateway\":\""; appendJsonEscaped(out, gConfig.gateway); out += "\",";
  out += "\"subnet\":\""; appendJsonEscaped(out, gConfig.subnet); out += "\",";
  out += "\"otaEnabled\":" + String(gConfig.otaEnabled ? "true" : "false") + ",";
  out += "\"otaPassSet\":" + String(strlen(gConfig.otaPassHash) == 64 ? "true" : "false") + ",";
  out += "\"tlsVerify\":" + String(gConfig.tlsVerify ? "true" : "false") + ",";
  out += "\"tlsVerifySupported\":" + String(tlsVerifySupported() ? "true" : "false") + ",";
  out += "\"strictDoh\":" + String(gConfig.strictDoh ? "true" : "false") + ",";
  out += "\"adminUser\":\""; appendJsonEscaped(out, gConfig.adminUser); out += "\"}";
  apiSend(200, "application/json", out);
}

// OTA password, certificate validation and strict DoH.
inline void handleSaveSecuritySettings() {
  if (!requireAuth(true)) return;
  if (!requireCurrentPassword()) return;
  bool wantOta = (gWebServer.arg("ota") == "1");
  String otaPass = gWebServer.arg("otaPass");

  if (otaPass.length() > 0 && (otaPass.length() < 8 || otaPass.length() > 64)) {
    sendJsonErr(400, "Senha de atualizacao deve ter entre 8 e 64 caracteres");
    return;
  }
  if (wantOta && otaPass.length() == 0 && strlen(gConfig.otaPassHash) != 64) {
    sendJsonErr(400, "Defina uma senha para ligar a atualizacao via Wi-Fi");
    return;
  }
  if (otaPass.length() > 0) sha256Hex(otaPass.c_str(), gConfig.otaPassHash);
  gConfig.otaEnabled = wantOta;
  if (gWebServer.hasArg("tlsVerify")) gConfig.tlsVerify = (gWebServer.arg("tlsVerify") == "1");
  if (gWebServer.hasArg("strictDoh")) gConfig.strictDoh = (gWebServer.arg("strictDoh") == "1");

  saveConfig();
  gOtaReconfigPending = true;               // applied by loop(), which owns ArduinoOTA
  gDnsServer.notifyUpstreamConfigChanged(); // reconnect DoH with the new trust setting
  sendJsonOk();
}

inline void handleSaveDnsSettings() {
  if (!requireAuth(true)) return;
  uint8_t mode = (uint8_t)(gWebServer.arg("upmode").toInt() == 1 ? 1 : 0);
  String doh1 = gWebServer.arg("doh1");
  String doh2 = gWebServer.arg("doh2");
  String up1  = gWebServer.arg("up1");
  String up2  = gWebServer.arg("up2");
  doh1.trim(); doh2.trim();

  if (mode == 0) {
    ParsedDohUrl check;
    if (!parseDohUrl(doh1.c_str(), check)) {
      sendJsonErr(400, "URL DoH Primaria invalida (use URL publica https://.../dns-query)");
      return;
    }
    if (doh2.length() > 0 && !parseDohUrl(doh2.c_str(), check)) {
      sendJsonErr(400, "URL DoH Secundaria invalida (use URL publica https://...)");
      return;
    }
  }

  gConfig.upstreamMode = mode;
  safeStrCopy(gConfig.dohUrl1, doh1.c_str(), sizeof(gConfig.dohUrl1));
  safeStrCopy(gConfig.dohUrl2, doh2.c_str(), sizeof(gConfig.dohUrl2));

  IPAddress testIp;
  if (testIp.fromString(up1)) safeStrCopy(gConfig.upstream1, up1.c_str(), sizeof(gConfig.upstream1));
  if (testIp.fromString(up2)) safeStrCopy(gConfig.upstream2, up2.c_str(), sizeof(gConfig.upstream2));
  gConfig.blockMode = (uint8_t)(gWebServer.arg("bmode").toInt() == 1 ? 1 : 0);
  gConfig.cacheEnabled = (gWebServer.arg("cache") == "1");
  gConfig.blockIPv6Ads = (gWebServer.arg("ipv6") == "1");

  gDnsServer.notifyUpstreamConfigChanged();
  saveConfig();
  enforceSafeOutboundDns();
  sendJsonOk();
}

inline void handleSaveRetention() {
  if (!requireAuth(true)) return;
  int d = gWebServer.arg("days").toInt();
  if (d < 1) d = 1;
  if (d > MAX_HISTORY_DAYS) d = MAX_HISTORY_DAYS;
  gConfig.retentionDays = (uint16_t)d;
  if (gWebServer.hasArg("tz")) {
    // Bedtime and the hourly / daily charts follow this offset from UTC.
    int tz = gWebServer.arg("tz").toInt();
    if (tz >= -12 && tz <= 14) gConfig.tzOffsetHours = (int8_t)tz;
  }
  gStats.applyRetentionPruning();
  saveConfig();
  gStats.saveToFlash();
  sendJsonOk();
}

inline void handleSaveApSecurity() {
  if (!requireAuth(true)) return;
  String ssid = gWebServer.arg("apSsid");
  String pass = gWebServer.arg("apPass");
  bool hidden = (gWebServer.arg("apHidden") == "1");
  bool recAp  = (gWebServer.arg("recAp") == "1");

  ssid.trim();
  if (ssid.length() < 1 || ssid.length() > 32) { sendJsonErr(400, "Nome do AP deve ter entre 1 e 32 caracteres"); return; }
  if (pass.length() > 0 && (pass.length() < 8 || pass.length() > 63)) { sendJsonErr(400, "Senha WPA2 deve ter entre 8 e 63 caracteres"); return; }

  safeStrCopy(gConfig.apSsid, ssid.c_str(), sizeof(gConfig.apSsid));
  if (pass.length() >= 8) safeStrCopy(gConfig.apPass, pass.c_str(), sizeof(gConfig.apPass));
  gConfig.apHidden = hidden;
  gConfig.recoveryApEnabled = recAp;
  saveConfig();
  sendJsonOk();
}

inline void handleClearCache() {
  if (!requireAuth(true)) return;
  gDnsServer.clearCache();
  sendJsonOk();
}

inline void handleSaveNetworkSettings() {
  if (!requireAuth(true)) return;
  String ssid = gWebServer.arg("ssid");
  String pass = gWebServer.arg("pass");
  String host = gWebServer.arg("host");

  ssid.trim(); host.trim();

  if (host.length() > 0) {
    if (host.length() > 30) {
      sendJsonErr(400, "Hostname invalido (maximo 30 caracteres)");
      return;
    }
    for (size_t i = 0; i < host.length(); i++) {
      char c = host[i];
      if (!isalnum((unsigned char)c) && c != '-') {
        sendJsonErr(400, "Hostname invalido (use apenas letras, numeros e hifen)");
        return;
      }
    }
  }

  StaticIpRequest net;
  if (!readStaticIpRequest(net)) return;

  if (ssid.length() > 0) safeStrCopy(gConfig.wifiSsid, ssid.c_str(), sizeof(gConfig.wifiSsid));
  if (pass.length() > 0) safeStrCopy(gConfig.wifiPass, pass.c_str(), sizeof(gConfig.wifiPass));
  if (host.length() > 0) safeStrCopy(gConfig.hostname, host.c_str(), sizeof(gConfig.hostname));
  storeStaticIpRequest(net);
  gConfig.wifiConfigured = true;
  saveConfig();
  gStats.saveToFlash();
  gPendingReboot = true;
  gPendingRebootMs = millis() + 1200UL;
  sendJsonOk();
}

inline void handleSaveAccountSettings() {
  if (!requireAuth(true)) return;
  String u = gWebServer.arg("user");
  String p = gWebServer.arg("pass");
  u.trim();
  if (u.length() < 3 || u.length() > 30) { sendJsonErr(400, "Usuario deve ter entre 3 e 30 caracteres"); return; }
  if (p.length() < MIN_ADMIN_PASS_LEN || p.length() > 64) { sendJsonErr(400, "Senha deve ter entre 8 e 64 caracteres"); return; }
  if (!requireCurrentPassword()) return;
  setAdminCredentials(u.c_str(), p.c_str());
  saveConfig();
  invalidateAllSessions();
  String tok = createSessionToken();
  gWebServer.sendHeader("Set-Cookie", "sid=" + tok + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400");
  sendJsonOk();
}

inline void handleResetStats() {
  if (!requireAuth(true)) return;
  gStats.resetAll();
  sendJsonOk();
}

inline void handleReboot() {
  if (!requireAuth(true)) return;
  gStats.saveToFlash();
  gPendingReboot = true;
  gPendingRebootMs = millis() + 1000UL;
  sendJsonOk();
}

inline void handleFactoryReset() {
  if (!requireAuth(true)) return;
  if (!requireCurrentPassword()) return; // wiping the device opens the setup AP to anyone nearby
  factoryResetSystem();
  gPendingReboot = true;
  gPendingRebootMs = millis() + 1200UL;
  sendJsonOk();
}

// ============================================================================
// Diagnostics: runtime metrics (JSON for the panel, Prometheus text on FULL)
// ============================================================================
inline void appendU32Array(String &out, const uint32_t *arr, int n) {
  out += "[";
  for (int i = 0; i < n; i++) { if (i > 0) out += ","; out += String(arr[i]); }
  out += "]";
}

inline void handleMetrics() {
  if (!requireAuth()) return;
  addSecurityHeaders();
  const RuntimeMetrics &m = gStats.metrics;
  static const char *const pathNames[LP_COUNT] = { "local", "cache", "doh", "udp" };

  String out;
  out.reserve(2600);
  out = "{\"version\":\"" DAUMBLOCK_VERSION "\",\"profile\":\"" DAUMBLOCK_PROFILE_NAME "\",";
  out += "\"uptimeSec\":" + String((uint32_t)uptimeSeconds()) + ",";
  out += "\"boots\":" + String(m.bootCount) + ",\"crashes\":" + String(m.crashCount) + ",";
  out += "\"resetReason\":" + String((int)esp_reset_reason()) + ",";

  out += "\"heap\":{\"free\":" + String(ESP.getFreeHeap()) + ",\"min\":" + String(ESP.getMinFreeHeap()) +
         ",\"largest\":" + String(ESP.getMaxAllocHeap()) + ",\"total\":" + String(ESP.getHeapSize()) + "},";
  out += "\"stack\":{\"loop\":" + String(gLoopTaskHandle ? (unsigned)uxTaskGetStackHighWaterMark(gLoopTaskHandle) : 0U) +
         ",\"web\":" + String(gWebTaskHandle ? (unsigned)uxTaskGetStackHighWaterMark(gWebTaskHandle) : 0U) +
         ",\"doh\":" + String(gDnsServer.dohTaskHandle ? (unsigned)uxTaskGetStackHighWaterMark(gDnsServer.dohTaskHandle) : 0U) +
         ",\"dns\":" + String(gDnsServer.dnsTaskHandle ? (unsigned)uxTaskGetStackHighWaterMark(gDnsServer.dnsTaskHandle) : 0U) + "},";
  out += "\"wifi\":{\"rssi\":" + String(WiFi.RSSI()) + ",\"reconnects\":" + String(m.wifiReconnects) + "},";
  out += "\"loopMaxGapMs\":" + String(m.loopMaxGapMs) + ",";
  out += "\"dnsTask\":" + String(DAUMBLOCK_DNS_TASK ? "true" : "false") + ",";
  out += "\"webTask\":" + String(gWebTaskHandle ? "true" : "false") + ",";

  out += "\"upstream\":{\"mode\":" + String(gConfig.upstreamMode) +
         ",\"dohOk\":" + String(m.dohOk) + ",\"dohFail\":" + String(m.dohFail) +
         ",\"dohOversize\":" + String(m.dohOversize) + ",\"dohQueueFull\":" + String(m.dohQueueFull) +
         ",\"dohBreakerTrips\":" + String(m.dohBreakerTrips) +
         ",\"dohHandshakes\":" + String(m.dohHandshakes) + ",\"dohLastHandshakeMs\":" + String(m.dohLastHandshakeMs) +
         ",\"dohMaxHandshakeMs\":" + String(m.dohMaxHandshakeMs) +
         ",\"dohConnected\":" + String(gDnsServer.dohConnected ? "true" : "false") +
         ",\"tlsVerified\":" + String((gConfig.tlsVerify && tlsVerifySupported()) ? "true" : "false") +
         ",\"plaintextFallback\":" + String(m.plaintextFallback) + ",\"strictDropped\":" + String(m.strictDropped) +
         ",\"udpSent\":" + String(m.udpSent) + ",\"udpRetry\":" + String(m.udpRetry) +
         ",\"udpTimeout\":" + String(m.udpTimeout) + ",\"udpEvicted\":" + String(m.udpEvicted) +
         ",\"rejected\":" + String(m.upstreamRejected) +
         ",\"pending\":" + String(gDnsServer.getPendingActiveCount()) + ",\"pendingMax\":" + String(DNS_PENDING_SLOTS) + "},";

  out += "\"cache\":{\"hit\":" + String(m.cacheHit) + ",\"miss\":" + String(m.cacheMiss) +
         ",\"store\":" + String(m.cacheStore) + ",\"evict\":" + String(m.cacheEvict) +
         ",\"used\":" + String(gDnsServer.getCacheUsedCount()) + ",\"max\":" + String(DNS_CACHE_SLOTS) + "},";

  out += "\"filter\":{\"hashes\":" + String(gHashEngine.totalHashes) +
         ",\"capacity\":" + String((uint32_t)(HASH_BUCKETS * MAX_HASHES_PER_BUCKET)) +
         ",\"bloomBytes\":" + String((uint32_t)BLOOM_BYTES) +
         ",\"bloomTests\":" + String(m.bloomTests) + ",\"bloomPass\":" + String(m.bloomPass) +
         ",\"flashLookups\":" + String(m.flashLookups) + ",\"flashHits\":" + String(m.flashHits) +
         ",\"flashReads\":" + String(m.flashReads) + ",\"flashBusy\":" + String(m.flashBusy) +
         ",\"negCacheHits\":" + String(m.negCacheHits) + ",\"bloomK\":" + String((int)BLOOM_K) +
         ",\"overCapacity\":" + String(m.domainsOverCapacity) +
         ",\"ready\":" + String(gHashEngine.hashStoreReady ? "true" : "false") + "},";

  out += "\"sync\":{\"runs\":" + String(m.syncRuns) + ",\"failures\":" + String(m.syncFailures) +
         ",\"lastDurationSec\":" + String(m.lastSyncDurationSec) + ",\"lastEpoch\":" + String(gConfig.lastSyncEpoch) + "},";

  out += "\"ingress\":{\"nonLan\":" + String(m.dropNonLan) + ",\"malformed\":" + String(m.dropMalformed) +
         ",\"truncated\":" + String(m.truncatedReplies) +
         ",\"sendFail\":" + String(gDnsServer.clientUdp.sendFailures) + "},";

  out += "\"qtypes\":"; appendU32Array(out, m.qtypeCount, QT_COUNT);
  out += ",\"statuses\":"; appendU32Array(out, m.statusCount, QS_STATUS_COUNT);

  out += ",\"local\":{\"count\":" + String(m.localCount) +
         ",\"avgUs\":" + String(m.localCount ? (uint32_t)(m.localTotalUs / m.localCount) : 0U) +
         ",\"maxUs\":" + String(m.localMaxUs) + "},";

  out += "\"latBoundsMs\":[1,5,20,50,100,250,500,1000],\"latency\":{";
  for (int p = 0; p < LP_COUNT; p++) {
    if (p > 0) out += ",";
    out += "\""; out += pathNames[p]; out += "\":{\"hist\":";
    appendU32Array(out, m.latHist[p], LAT_BUCKETS);
    out += ",\"p50\":" + String(latencyPercentileMs(m.latHist[p], 50, DNS_TIMEOUT_MS)) +
           ",\"p95\":" + String(latencyPercentileMs(m.latHist[p], 95, DNS_TIMEOUT_MS)) +
           ",\"p99\":" + String(latencyPercentileMs(m.latHist[p], 99, DNS_TIMEOUT_MS)) +
           ",\"max\":" + String(m.latMaxMs[p]) + "}";
  }
  out += "}}";
  apiSend(200, "application/json", out);
}

inline void handleResetMetrics() {
  if (!requireAuth(true)) return;
  gStats.resetMetrics();
  sendJsonOk();
}

#if DAUMBLOCK_PROMETHEUS
// Prometheus scrapers cannot log in with a cookie, so /metrics also accepts
// "Authorization: Bearer <token>". The token is random, kept in NVS and shown
// once in the panel when the owner generates it.
inline String loadMetricsToken() {
  Preferences prefs;
  String tok;
  if (prefs.begin("daumblock", true)) {
    tok = prefs.getString("mtoken", "");
    prefs.end();
  }
  return tok;
}

inline void handleMetricsTokenCreate() {
  if (!requireAuth(true)) return;
  char tok[41];
  generateRandomHex(tok, 40);
  Preferences prefs;
  if (!prefs.begin("daumblock", false)) { sendJsonErr(500, "Falha ao gravar o token"); return; }
  prefs.putString("mtoken", tok);
  prefs.end();
  sendJsonOk(String("\"token\":\"") + tok + "\"");
}

inline void promLine(String &out, const char *name, const char *type, uint32_t value) {
  out += "# TYPE daumblock_"; out += name; out += ' '; out += type; out += '\n';
  out += "daumblock_"; out += name; out += ' '; out += String(value); out += '\n';
}

inline void handlePrometheus() {
  bool allowed = isAuthenticatedRequest();
  if (!allowed && gWebServer.hasHeader("Authorization")) {
    String hdr = gWebServer.header("Authorization");
    String tok = loadMetricsToken();
    if (tok.length() == 40 && hdr.startsWith("Bearer ")) {
      String given = hdr.substring(7);
      given.trim();
      allowed = constantTimeEquals(given.c_str(), tok.c_str());
    }
  }
  if (!allowed) {
    addSecurityHeaders();
    apiSend(401, "text/plain", "unauthorized\n");
    return;
  }

  const RuntimeMetrics &m = gStats.metrics;
  static const char *const pathNames[LP_COUNT] = { "local", "cache", "doh", "udp" };
  String out;
  out.reserve(3600);
  promLine(out, "uptime_seconds", "gauge", (uint32_t)uptimeSeconds());
  promLine(out, "queries_total", "counter", gStats.data.totalQueries);
  promLine(out, "blocked_total", "counter", gStats.data.blockedQueries);
  promLine(out, "cache_hits_total", "counter", m.cacheHit);
  promLine(out, "cache_misses_total", "counter", m.cacheMiss);
  promLine(out, "cache_entries", "gauge", gDnsServer.getCacheUsedCount());
  promLine(out, "doh_ok_total", "counter", m.dohOk);
  promLine(out, "doh_fail_total", "counter", m.dohFail);
  promLine(out, "doh_handshakes_total", "counter", m.dohHandshakes);
  promLine(out, "plaintext_fallback_total", "counter", m.plaintextFallback);
  promLine(out, "udp_sent_total", "counter", m.udpSent);
  promLine(out, "udp_timeout_total", "counter", m.udpTimeout);
  promLine(out, "upstream_rejected_total", "counter", m.upstreamRejected);
  promLine(out, "flash_lookups_total", "counter", m.flashLookups);
  promLine(out, "flash_reads_total", "counter", m.flashReads);
  promLine(out, "bloom_tests_total", "counter", m.bloomTests);
  promLine(out, "bloom_pass_total", "counter", m.bloomPass);
  promLine(out, "blocklist_hashes", "gauge", gHashEngine.totalHashes);
  promLine(out, "heap_free_bytes", "gauge", ESP.getFreeHeap());
  promLine(out, "heap_min_free_bytes", "gauge", ESP.getMinFreeHeap());
  promLine(out, "heap_largest_block_bytes", "gauge", ESP.getMaxAllocHeap());
  promLine(out, "wifi_reconnects_total", "counter", m.wifiReconnects);
  promLine(out, "loop_max_gap_ms", "gauge", m.loopMaxGapMs);
  promLine(out, "boots_total", "counter", m.bootCount);
  promLine(out, "crashes_total", "counter", m.crashCount);
  out += "# TYPE daumblock_wifi_rssi_dbm gauge\ndaumblock_wifi_rssi_dbm " + String(WiFi.RSSI()) + "\n";

  out += "# TYPE daumblock_latency_ms histogram\n";
  for (int p = 0; p < LP_COUNT; p++) {
    uint32_t acc = 0;
    for (int b = 0; b < LAT_BUCKETS; b++) {
      acc += m.latHist[p][b];
      out += "daumblock_latency_ms_bucket{path=\""; out += pathNames[p]; out += "\",le=\"";
      if (b < LAT_BUCKETS - 1) out += String(LAT_BUCKET_BOUNDS_MS[b]); else out += "+Inf";
      out += "\"} " + String(acc) + "\n";
    }
    out += "daumblock_latency_ms_count{path=\""; out += pathNames[p]; out += "\"} " + String(acc) + "\n";
  }
  addSecurityHeaders();
  gWebServer.sendHeader("Cache-Control", "no-store");
  apiSend(200, "text/plain; version=0.0.4; charset=utf-8", out);
}
#endif

inline void handleNotFound() {
  if (gApSetupMode) {
    gWebServer.sendHeader("Location", "http://192.168.4.1/", true);
    gWebServer.send(302, "text/plain", "");
  } else {
    addSecurityHeaders();
    gWebServer.send(404, "text/plain", "404 Not Found");
  }
}

inline void setupWebServerRoutes() {
  static const char *headerKeys[] = { "Cookie", "X-Requested-With", "If-None-Match", "Authorization" };
  gWebServer.collectHeaders(headerKeys, 4);

  // API handlers read and change state shared with the DNS service, so each one
  // runs under the state lock and stages its answer; the answer goes out after
  // the lock is released. Static assets (panel, logos) touch nothing shared.
  auto api = [](void (*handler)()) {
    return [handler]() {
      {
        StateLock lock;
        gApiRespPending = false;
        handler();
      }
      if (gApiRespPending) {
        gApiRespPending = false;
        gWebServer.send(gApiRespCode, gApiRespType, gApiRespBody);
        gApiRespBody = String();
      }
    };
  };

  gWebServer.on("/", HTTP_GET, handleRoot);
  gWebServer.on("/logo-full.svg", HTTP_ANY, handleLogoFull);
  gWebServer.on("/logo-icon.svg", HTTP_ANY, handleLogoIcon);
  gWebServer.on("/logo-full.png", HTTP_ANY, handleLogoFull);
  gWebServer.on("/logo-icon.png", HTTP_ANY, handleLogoIcon);
  gWebServer.on("/favicon.ico", HTTP_ANY, handleLogoIcon);
  gWebServer.on("/generate_204", HTTP_GET, handleNotFound);
  gWebServer.on("/hotspot-detect.html", HTTP_GET, handleNotFound);
  gWebServer.on("/ncsi.txt", HTTP_GET, handleNotFound);
  gWebServer.on("/connecttest.txt", HTTP_GET, handleNotFound);

  gWebServer.on("/api/status", HTTP_GET, api(handleApiStatus));
  gWebServer.on("/api/setup/account", HTTP_POST, api(handleSetupAccount));
  gWebServer.on("/api/setup/wifi", HTTP_POST, api(handleSetupWifi));
  gWebServer.on("/api/setup/finish", HTTP_POST, api(handleSetupFinish));
  gWebServer.on("/api/login", HTTP_POST, api(handleLogin));
  gWebServer.on("/api/logout", HTTP_POST, api(handleLogout));

  gWebServer.on("/api/wifi/scan", HTTP_GET, api(handleWifiScan));
  gWebServer.on("/api/dashboard", HTTP_GET, api(handleDashboard));
  gWebServer.on("/api/clients/rename", HTTP_POST, api(handleRenameClient));
  gWebServer.on("/api/protection", HTTP_POST, api(handleProtection));
  gWebServer.on("/api/querylog", HTTP_GET, api(handleQueryLog));

  gWebServer.on("/api/lists", HTTP_GET, api(handleGetLists));
  gWebServer.on("/api/lists/toggle", HTTP_POST, api(handleListToggle));
  gWebServer.on("/api/lists/add", HTTP_POST, api(handleListAdd));
  gWebServer.on("/api/lists/delete", HTTP_POST, api(handleListDelete));
  gWebServer.on("/api/lists/schedule", HTTP_POST, api(handleListSchedule));
  gWebServer.on("/api/sync/start", HTTP_POST, api(handleSyncStart));
  gWebServer.on("/api/sync/status", HTTP_GET, api(handleSyncStatus));

  gWebServer.on("/api/rules", HTTP_GET, api(handleGetRules));
  gWebServer.on("/api/parental", HTTP_POST, api(handleSaveParental));
  gWebServer.on("/api/filters/toggle", HTTP_POST, api(handleFilterToggle));
  gWebServer.on("/api/rules/add", HTTP_POST, api(handleRuleAdd));
  gWebServer.on("/api/rules/remove", HTTP_POST, api(handleRuleRemove));

  gWebServer.on("/api/local-dns", HTTP_GET, api(handleGetLocalDns));
  gWebServer.on("/api/local-dns/add", HTTP_POST, api(handleLocalDnsAdd));
  gWebServer.on("/api/local-dns/update", HTTP_POST, api(handleLocalDnsUpdate));
  gWebServer.on("/api/local-dns/toggle", HTTP_POST, api(handleLocalDnsToggle));
  gWebServer.on("/api/local-dns/delete", HTTP_POST, api(handleLocalDnsDelete));

  gWebServer.on("/api/settings", HTTP_GET, api(handleGetSettings));
  gWebServer.on("/api/settings/dns", HTTP_POST, api(handleSaveDnsSettings));
  gWebServer.on("/api/settings/retention", HTTP_POST, api(handleSaveRetention));
  gWebServer.on("/api/settings/ap", HTTP_POST, api(handleSaveApSecurity));
  gWebServer.on("/api/cache/clear", HTTP_POST, api(handleClearCache));
  gWebServer.on("/api/settings/network", HTTP_POST, api(handleSaveNetworkSettings));
  gWebServer.on("/api/settings/account", HTTP_POST, api(handleSaveAccountSettings));
  gWebServer.on("/api/settings/security", HTTP_POST, api(handleSaveSecuritySettings));

  gWebServer.on("/api/metrics", HTTP_GET, api(handleMetrics));
  gWebServer.on("/api/metrics/reset", HTTP_POST, api(handleResetMetrics));
#if DAUMBLOCK_PROMETHEUS
  gWebServer.on("/api/metrics/token", HTTP_POST, api(handleMetricsTokenCreate));
  gWebServer.on("/metrics", HTTP_GET, api(handlePrometheus));
#endif

  gWebServer.on("/api/system/reset-stats", HTTP_POST, api(handleResetStats));
  gWebServer.on("/api/system/reboot", HTTP_POST, api(handleReboot));
  gWebServer.on("/api/system/factory-reset", HTTP_POST, api(handleFactoryReset));

  gWebServer.onNotFound(handleNotFound);
  gWebServer.begin();
}
