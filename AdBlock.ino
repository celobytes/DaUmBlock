/*
 * ============================================================================
 * DáUmBlock (DaUmBlock) — Multi-Board ESP32 Home DNS AdBlocker & Privacy
 * ============================================================================
 * - Clean Green (#70ac76) & White Web Interface inspired by AdGuard Home
 * - Port 53 DNS Server with Encrypted DNS-over-HTTPS (DoH) Upstream
 * - 64-bit Hash Engine (FNV-1a) + RAM Bloom Filter (AdGuard & HaGeZi)
 * - Parental Controls (YouTube Restricted Mode, SafeSearch, Bedtime, Categories,
 *   Apps & Games), Native OS Trackers, Device Name Discovery & Data Retention
 * - Compatible with ESP32, ESP32-C3, ESP32-S2, ESP32-S3, ESP32-C6 (>= 4MB Flash)
 *
 * External libraries required: NONE (uses official ESP32 Arduino Core only)
 * Required Arduino IDE settings:
 *   - Board: Any ESP32 / ESP32-C3 / ESP32-S2 / ESP32-S3 / ESP32-C6 (>= 4MB Flash)
 *   - USB CDC On Boot: Enabled (for native USB chips: C3 / S2 / S3 / C6)
 *   - Partition Scheme: Custom (partitions.csv in this folder: 2x 1.6MB APP + LittleFS)
 *   - ESP32 Arduino core 3.3 or newer (certificate validation + OTA password hash)
 *
 * Build profiles (see profile.h): LITE for ESP32-C3 / C6 / S2 (reference
 * hardware), FULL for classic ESP32 and ESP32-S3.
 * ============================================================================
 */

#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <LittleFS.h>
#include <ESPmDNS.h>
#include <ArduinoOTA.h>
#include <time.h>
#include <esp_task_wdt.h>

#include "profile.h"
#include "core_util.h"
#include "config.h"
#include "stats.h"
#include "hash_engine.h"
#include "local_dns.h"
#include "dns_server.h"
#include "web_ui.h"
#include "web_server.h"

// ============================================================================
// Global Instances
// ============================================================================
AppConfig gConfig;
AuthSession gSessions[MAX_SESSIONS];
SemaphoreHandle_t gFsMutex = nullptr;
SemaphoreHandle_t gStateMutex = nullptr;
bool gWifiErasePending = false;

// The first admin account can only be created with physical presence: within
// SETUP_WINDOW_MS of power-on, or after a short press of the BOOT button.
// The setup Wi-Fi is open (a fixed password in the manual would protect
// nothing), so without this anyone in radio range could claim a device that
// was left unconfigured.
#define SETUP_WINDOW_MS 600000UL
volatile uint32_t gSetupUnlockUntilMs = 0;
int16_t gListLastStatus[MAX_BLOCKLISTS] = {0};

StatsEngine gStats;
HashEngine gHashEngine;
LocalDnsEngine gLocalDns;
AdBlockDnsServer gDnsServer;
WebServer gWebServer(80);

bool gApSetupMode = false;
bool gPendingFinishSetup = false;
uint32_t gPendingFinishMs = 0;
bool gPendingReboot = false;
uint32_t gPendingRebootMs = 0;
bool gOtaStarted = false;
static bool gOtaPausedDoh = false;
volatile bool gOtaReconfigPending = false; // set by the panel, applied in loop()
TaskHandle_t gLoopTaskHandle = nullptr;
TaskHandle_t gWebTaskHandle = nullptr;
static volatile bool gGotIpEvent = false;

static uint32_t gLastWifiCheckMs = 0;
static uint32_t gWifiDisconnectedSinceMs = 0;
static bool gRecoveryApStarted = false;
static uint32_t gBootBtnPressStartMs = 0;
static uint32_t gLedOffAtMs = 0;
static uint32_t gLastAutoSyncCheckMs = 0;
static uint32_t gAutoBootSyncAtMs = 0;

// ============================================================================
// LED & Sync Lifecycle Helpers
// ============================================================================
inline void initStatusLed() {
#ifdef PIN_STATUS_LED
  int pin = (int)PIN_STATUS_LED;
  if (pin >= 0) {
  #ifdef SOC_GPIO_PIN_COUNT
    if (pin < SOC_GPIO_PIN_COUNT) pinMode(pin, OUTPUT);
  #else
    pinMode(pin, OUTPUT);
  #endif
  }
#endif
}

inline void setLed(bool on) {
#ifdef PIN_STATUS_LED
  int pin = (int)PIN_STATUS_LED;
  if (pin >= 0) {
  #if LED_ACTIVE_LOW
    digitalWrite(pin, on ? LOW : HIGH);
  #else
    digitalWrite(pin, on ? HIGH : LOW);
  #endif
  }
#else
  (void)on;
#endif
}

void onHashSyncLifecycle(bool starting) {
  // Release persistent DoH TLS socket during GitHub HTTPS list download so ESP32-C3 keeps >100KB heap!
  gDnsServer.pauseDoHForSync(starting);
}

bool isDohTlsReleased() {
  return gDnsServer.isDohTlsFree();
}

// Guarantee ESP32's own outbound DNS (for GitHub & DoH host resolution) NEVER loops back to itself
// even when the home router assigns the ESP32's IP (e.g. 192.168.1.53) as DHCP DNS!
void enforceSafeOutboundDns() {
  IPAddress d1, d2;
  if (!d1.fromString(gConfig.upstream1)) d1 = IPAddress(1, 1, 1, 1);
  if (!d2.fromString(gConfig.upstream2)) d2 = IPAddress(9, 9, 9, 9);
  if (d1 == WiFi.localIP()) d1 = IPAddress(1, 1, 1, 1);
  if (d2 == WiFi.localIP()) d2 = IPAddress(9, 9, 9, 9);
  WiFi.setDNS(d1, d2);
}

void initHardwareWatchdog() {
#if defined(ESP_ARDUINO_VERSION_MAJOR) && (ESP_ARDUINO_VERSION_MAJOR >= 3)
  esp_task_wdt_config_t wdtCfg = {
    .timeout_ms = 30000,
    .idle_core_mask = 0,
    .trigger_panic = true
  };
  esp_task_wdt_reconfigure(&wdtCfg);
  esp_task_wdt_add(NULL);
#else
  esp_task_wdt_init(30, true);
  esp_task_wdt_add(NULL);
#endif
}

// Start AP using user's custom SSID, WPA2 password (if set) and Hidden SSID option.
// The first-setup AP may be open (there is no account yet and creating one needs
// the BOOT button); the recovery AP gives access to a configured panel, so it
// always gets a password: the owner's, or the one generated for this device.
void startSecuredSoftAp(const char *fallbackSsid, bool requirePassword) {
  const char *ssid = (gConfig.apSsid[0] != '\0') ? gConfig.apSsid : fallbackSsid;
  const char *pass = (strlen(gConfig.apPass) >= 8) ? gConfig.apPass : nullptr;
  if (!pass && requirePassword) {
    pass = getRecoveryApPassword();
    Serial.printf("[AP] Senha do Wi-Fi de recuperacao desta placa: %s\n", pass);
  }
  int hidden = gConfig.apHidden ? 1 : 0;

  WiFi.softAPConfig(IPAddress(192, 168, 4, 1), IPAddress(192, 168, 4, 1), IPAddress(255, 255, 255, 0));
  WiFi.softAP(ssid, pass, 1, hidden, 4);
  Serial.printf("[AP] Rede '%s' ativa | Protegida: %s | Oculta: %s -> http://192.168.4.1\n",
                ssid, pass ? "WPA2" : "Aberta", hidden ? "Sim" : "Nao");
}

// ============================================================================
// Wi-Fi OTA updates: OFF unless the owner turns them on AND sets a password.
// Without this, any device on the Wi-Fi could replace the firmware (port 3232).
// Only the SHA-256 of the password is stored.
// ============================================================================
void applyOtaConfig() {
  // We run mDNS ourselves (daumblock.local + the http service). Left to its own
  // devices ArduinoOTA.end() would tear mDNS down and take the .local name with it.
  ArduinoOTA.setMdnsEnabled(false);
  if (gOtaStarted) {
    ArduinoOTA.end();
    MDNS.disableArduino();
    gOtaStarted = false;
  }
  // Snapshot the settings under the state lock: a panel handler may be rewriting them.
  char host[sizeof(gConfig.hostname)];
  char passHash[sizeof(gConfig.otaPassHash)];
  bool wanted;
  {
    StateLock lock;
    safeStrCopy(host, gConfig.hostname, sizeof(host));
    safeStrCopy(passHash, gConfig.otaPassHash, sizeof(passHash));
    wanted = gConfig.otaEnabled && strlen(passHash) == 64 &&
             !gApSetupMode && WiFi.status() == WL_CONNECTED;
  }
  if (!wanted) return;

  ArduinoOTA.setHostname(host);
  ArduinoOTA.setPasswordHash(passHash);
  ArduinoOTA.onStart([]() {
    Serial.println("[OTA] Iniciando atualizacao via Wi-Fi...");
    gStats.saveToFlash();
    gDnsServer.pauseDoHForSync(true);
    gOtaPausedDoh = true;
    esp_task_wdt_reset();
  });
  ArduinoOTA.onProgress([](unsigned int progress, unsigned int total) {
    esp_task_wdt_reset();
    (void)progress;
    (void)total;
  });
  ArduinoOTA.onEnd([]() {
    Serial.println("\n[OTA] Firmware gravado com sucesso! Reiniciando...");
  });
  ArduinoOTA.onError([](ota_error_t error) {
    Serial.printf("[OTA] Erro (%u)\n", (unsigned)error);
    // A failed password attempt never paused anything: only undo our own pause,
    // so an unauthenticated device cannot restart DoH or clear the cache at will.
    if (gOtaPausedDoh) {
      gOtaPausedDoh = false;
      gDnsServer.pauseDoHForSync(false);
    }
  });
  ArduinoOTA.begin();
  MDNS.enableArduino(3232, true); // lets the Arduino IDE find the board; "true" = password required
  gOtaStarted = true;
  Serial.printf("[OTA] Wi-Fi OTA ativo com senha (porta 3232) em %s / %s.local\n",
                WiFi.localIP().toString().c_str(), gConfig.hostname);
}

// ============================================================================
// Network Modes
// ============================================================================
void startSetupApMode() {
  gApSetupMode = true;
  WiFi.mode(WIFI_AP);
  WiFi.setSleep(false);
  startSecuredSoftAp("DáUmBlock-Setup", false);
  gDnsServer.begin(true, IPAddress(192, 168, 4, 1));
}

void startHomeNetworkServices() {
  gApSetupMode = false;
  gRecoveryApStarted = false;
  gWifiDisconnectedSinceMs = 0;

  // Completely turn off ESP32 AP when connected to home router (invisible to neighbors!)
  WiFi.softAPdisconnect(true);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  enforceSafeOutboundDns();

  if (MDNS.begin(gConfig.hostname)) {
    MDNS.addService("http", "tcp", 80);
    Serial.printf("[NET] mDNS ativo: http://%s.local\n", gConfig.hostname);
  }

  applyOtaConfig();

  configTime((long)gConfig.tzOffsetHours * 3600L, 0, "a.st1.ntp.br", "pool.ntp.org", "time.google.com");

  // Start production DNS Server on Port 53 (with DoH encrypted upstream)
  gDnsServer.begin(false);

  Serial.printf("[NET] DaUmBlock online! Painel & DNS (Porta 53): http://%s\n", WiFi.localIP().toString().c_str());
  Serial.printf("[DNS] Modo: %s | Hashes: %lu | RAM de dados livre: %lu B\n",
                gConfig.upstreamMode == 0 ? "DoH (HTTPS Privado)" : "UDP 53",
                (unsigned long)gHashEngine.totalHashes, (unsigned long)dataHeapFree());

  if (gHashEngine.totalHashes == 0 || gConfig.lastSyncEpoch == 0) {
    gAutoBootSyncAtMs = millis() + 4000UL;
  }
}

bool connectStationWifi(uint32_t timeoutMs) {
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.setSleep(false);
  WiFi.setHostname(gConfig.hostname);

  if (gConfig.useStaticIp) {
    IPAddress sip, sgw, ssn, dns1;
    if (sip.fromString(gConfig.staticIp) && sgw.fromString(gConfig.gateway) && ssn.fromString(gConfig.subnet)) {
      if (!dns1.fromString(gConfig.upstream1)) dns1 = IPAddress(1, 1, 1, 1);
      WiFi.config(sip, sgw, ssn, dns1);
    }
  } else {
    WiFi.config(INADDR_NONE, INADDR_NONE, INADDR_NONE);
  }

  Serial.printf("[WIFI] Conectando em '%s'...\n", gConfig.wifiSsid);
  WiFi.begin(gConfig.wifiSsid, gConfig.wifiPass);

  uint32_t start = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - start) < timeoutMs) {
    setLed(((millis() / 250) % 2) == 0);
    esp_task_wdt_reset();
    delay(100);
  }
  setLed(false);
  return (WiFi.status() == WL_CONNECTED);
}

// ============================================================================
// Web panel task (DAUMBLOCK_WEB_TASK). Not subscribed to the task watchdog on
// purpose: a client that drips a request for minutes only blocks the panel.
// ============================================================================
#if DAUMBLOCK_WEB_TASK
void webTaskMain(void *) {
  while (true) {
    gWebServer.handleClient();
    vTaskDelay(pdMS_TO_TICKS(2));
  }
}
#endif

// ============================================================================
// Setup
// ============================================================================
void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.printf("\n=== DaUmBlock — %s DNS AdBlock & Privacidade (perfil=%s, reset=%d) ===\n",
                ESP.getChipModel(), DAUMBLOCK_PROFILE_NAME, (int)esp_reset_reason());

  initStatusLed();
  if ((int)PIN_BOOT_BUTTON >= 0) pinMode(PIN_BOOT_BUTTON, INPUT_PULLUP);
  setLed(true);

  gFsMutex = xSemaphoreCreateMutex();
  gStateMutex = xSemaphoreCreateRecursiveMutex();

  // A DHCP renewal or a short reconnect can hand us the router's DNS again,
  // which is often this very device. Re-apply our own upstream resolvers then.
  WiFi.onEvent([](arduino_event_id_t, arduino_event_info_t) { gGotIpEvent = true; },
               ARDUINO_EVENT_WIFI_STA_GOT_IP);
  memset(gSessions, 0, sizeof(gSessions));

  if (!LittleFS.begin(true)) {
    Serial.println("[FS] Erro ao montar LittleFS, formatando...");
    LittleFS.format();
    LittleFS.begin(true);
  }
  loadConfig();
  gStats.begin();
  gLocalDns.begin();
  gHashEngine.begin(onHashSyncLifecycle, isDohTlsReleased);
  Serial.printf("[FS] LittleFS: %u / %u bytes usados\n",
                (unsigned)LittleFS.usedBytes(), (unsigned)LittleFS.totalBytes());

  initHardwareWatchdog();
  unlockSetupWindow(); // just powered on: whoever plugged it in is physically here

  StateLock lock; // the DNS task (FULL profile) may start inside the calls below
  if (!gConfig.accountCreated || !gConfig.wifiConfigured || gConfig.wifiSsid[0] == '\0') {
    startSetupApMode();
  } else {
    if (connectStationWifi(18000UL)) {
      startHomeNetworkServices();
    } else {
      Serial.println("[WIFI] Roteador indisponivel no boot. Tentando reconectar em segundo plano...");
      gWifiDisconnectedSinceMs = millis();
      gDnsServer.begin(false);
    }
  }

  gLoopTaskHandle = xTaskGetCurrentTaskHandle();
  setupWebServerRoutes();
  gWebServer.enableDelay(false); // the caller yields; do not sleep twice
#if DAUMBLOCK_WEB_TASK
  if (xTaskCreate(webTaskMain, "WebTask", 8192, nullptr, 1, &gWebTaskHandle) != pdPASS) {
    gWebTaskHandle = nullptr; // no memory for the task: loop() serves the panel instead
  }
#endif
  setLed(false);
}

// ============================================================================
// Background 24/7 Maintenance Tasks
// ============================================================================
void unlockSetupWindow() {
  uint32_t until = millis() + SETUP_WINDOW_MS;
  gSetupUnlockUntilMs = until ? until : 1;
}

bool isSetupUnlocked() {
  uint32_t until = gSetupUnlockUntilMs;
  if (until == 0) return false;
  if ((int32_t)(millis() - until) >= 0) {
    gSetupUnlockUntilMs = 0; // expired for good (no comeback when millis() wraps)
    return false;
  }
  return true;
}

void checkBootButtonFactoryReset() {
  if ((int)PIN_BOOT_BUTTON < 0) return;
  if (digitalRead(PIN_BOOT_BUTTON) == LOW) {
    if (gBootBtnPressStartMs == 0) {
      gBootBtnPressStartMs = millis() ? millis() : 1;
    } else if (millis() - gBootBtnPressStartMs >= 5000UL) {
      Serial.println("[SYS] Botao BOOT pressionado por 5s -> Reset de Fabrica!");
      for (int i = 0; i < 8; i++) {
        setLed(i % 2 == 0);
        delay(80);
      }
      factoryResetSystem();
      if (gWifiErasePending) WiFi.disconnect(true, true);
      ESP.restart();
    }
  } else {
    if (gBootBtnPressStartMs != 0) {
      // Released before the 5 s factory reset: a short press (50 ms - 2 s) reopens
      // the account-creation window while the device is still unconfigured.
      uint32_t held = millis() - gBootBtnPressStartMs;
      if (held >= 50UL && held <= 2000UL && !gConfig.accountCreated) {
        unlockSetupWindow();
        Serial.println("[SYS] Botao BOOT: criacao de conta liberada por 10 minutos.");
        for (int i = 0; i < 6; i++) {
          setLed(i % 2 == 0);
          delay(60);
        }
      }
    }
    gBootBtnPressStartMs = 0;
  }
}

void maintainWifi24x7() {
  if (gApSetupMode) return;

  uint32_t now = millis();
  if (now - gLastWifiCheckMs < 15000UL) return;
  gLastWifiCheckMs = now;

  if (WiFi.status() == WL_CONNECTED) {
    if (gWifiDisconnectedSinceMs != 0 || gRecoveryApStarted) {
      Serial.println("[WIFI] Reconectado ao roteador!");
      gStats.metrics.wifiReconnects++;
      startHomeNetworkServices();
    }
  } else {
    if (gWifiDisconnectedSinceMs == 0) {
      gWifiDisconnectedSinceMs = now;
      Serial.println("[WIFI] Conexao perdida, tentando reconectar...");
    }
    WiFi.reconnect();

    // Open secured recovery AP only if enabled by user and offline > 2 minutes
    if (gConfig.recoveryApEnabled && !gRecoveryApStarted && (now - gWifiDisconnectedSinceMs > 120000UL)) {
      gRecoveryApStarted = true;
      WiFi.mode(WIFI_AP_STA);
      startSecuredSoftAp("DáUmBlock-Recovery", true);
    }
  }
}

// With no data memory left the Wi-Fi stack stops moving packets without any
// crash: the device stays associated to the router but answers nothing, and the
// task watchdog never fires (seen on a classic ESP32 with tables that were too
// big). Only a restart brings it back, so restart when the heap stays nearly
// empty for two minutes. A list sync is excluded: it runs low on purpose.
#define LOW_HEAP_BYTES     4096U
#define LOW_HEAP_HOLD_MS   120000UL
void maintainLowMemoryGuard() {
  static uint32_t lowSinceMs = 0;
  if (gHashEngine.sync.running || dataHeapFree() >= LOW_HEAP_BYTES) {
    lowSinceMs = 0;
    return;
  }
  uint32_t now = millis();
  if (lowSinceMs == 0) {
    lowSinceMs = now ? now : 1;
    return;
  }
  if (now - lowSinceMs < LOW_HEAP_HOLD_MS) return;
  Serial.printf("[MEM] Memoria de dados esgotada (%lu B livres ha 2 min). Reiniciando...\n",
                (unsigned long)dataHeapFree());
  gStats.saveToFlash();
  ESP.restart();
}

void checkScheduledBlocklistSync() {
  if (gApSetupMode || gConfig.autoUpdateMode == 0 || gHashEngine.sync.running) return;
  if (WiFi.status() != WL_CONNECTED) return;

  uint32_t nowMs = millis();
  if (nowMs - gLastAutoSyncCheckMs < 600000UL) return;
  gLastAutoSyncCheckMs = nowMs;

  time_t epoch = time(nullptr);
  if (epoch < 1700000000) return;

  uint32_t intervalSec = (gConfig.autoUpdateMode == 1) ? 86400UL : (7UL * 86400UL);
  if (gConfig.lastSyncEpoch == 0 || ((uint32_t)epoch - gConfig.lastSyncEpoch) >= intervalSec) {
    Serial.println("[SYNC] Atualizacao automatica agendada iniciada...");
    gHashEngine.startSyncAsync();
  }
}

void updateStatusLed() {
  uint32_t now = millis();
  if (gApSetupMode) {
    setLed(((now / 800UL) % 2) == 0);
    return;
  }
  if (gHashEngine.sync.running) {
    setLed(((now / 150UL) % 2) == 0);
    return;
  }
  if (gDnsServer.blockedPulseFlag) {
    gDnsServer.blockedPulseFlag = false;
    setLed(true);
    gLedOffAtMs = now + 35UL;
  }
  if (gLedOffAtMs > 0 && (int32_t)(now - gLedOffAtMs) >= 0) {
    setLed(false);
    gLedOffAtMs = 0;
  }
}

// ============================================================================
// Main Loop
// ============================================================================
void loop() {
  esp_task_wdt_reset();

  if (gWebTaskHandle == nullptr) gWebServer.handleClient(); // no web task: serve the panel here

  // OTA is (re)configured here, never from a panel handler: ArduinoOTA.handle()
  // below runs in this task and must not race with begin()/end().
  if (gOtaReconfigPending) {
    gOtaReconfigPending = false;
    applyOtaConfig();
  }
  if (gOtaStarted) ArduinoOTA.handle();

  {
    StateLock lock; // shared with the panel task and, on FULL, with the DNS task

#if !DAUMBLOCK_DNS_TASK
    gDnsServer.handle();
#endif

    if (gPendingFinishSetup && (int32_t)(millis() - gPendingFinishMs) >= 0) {
      gPendingFinishSetup = false;
      startHomeNetworkServices();
      if (gHashEngine.totalHashes == 0) {
        gHashEngine.startSyncAsync();
      }
    }
    if (gPendingReboot && (int32_t)(millis() - gPendingRebootMs) >= 0) {
      gPendingReboot = false;
      if (gWifiErasePending) WiFi.disconnect(true, true); // factory reset: forget the stored network
      ESP.restart();
    }

    if (gGotIpEvent) {
      gGotIpEvent = false;
      if (!gApSetupMode && WiFi.status() == WL_CONNECTED) enforceSafeOutboundDns();
    }

    checkBootButtonFactoryReset();
    maintainWifi24x7();
    if (gAutoBootSyncAtMs > 0 && (int32_t)(millis() - gAutoBootSyncAtMs) >= 0) {
      gAutoBootSyncAtMs = 0;
      if (WiFi.status() == WL_CONNECTED) gHashEngine.requestBackgroundSync(false);
    }
    if (gHashEngine.resyncRequested && !gHashEngine.sync.running && !gApSetupMode && WiFi.status() == WL_CONNECTED) {
      gHashEngine.requestBackgroundSync(false);
    }
    checkScheduledBlocklistSync();
    gStats.periodicSave();
    maintainAuthTimers();
    maintainLowMemoryGuard();
    updateStatusLed();
  }

  delay(1);
}
