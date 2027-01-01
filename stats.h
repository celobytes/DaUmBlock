#pragma once

#include <Arduino.h>
#include <LittleFS.h>
#include <IPAddress.h>
#include <time.h>
#include <esp_timer.h>
#include <esp_heap_caps.h>
#include "config.h"

#define TOP_TABLE_SIZE     20
#define TOP_REPORT_COUNT   10
#define MAX_HISTORY_DAYS   90

enum QueryStatus : uint8_t {
  QS_ALLOWED          = 0,
  QS_BLOCKED_LIST     = 1,
  QS_BLOCKED_CUSTOM   = 2,
  QS_BLOCKED_APP      = 3,
  QS_WHITELISTED      = 4,
  QS_CACHED           = 5,
  QS_BLOCKED_NATIVE   = 6,
  QS_BLOCKED_CATEGORY = 7,
  QS_SAFE_REDIRECT    = 8, // YouTube Restricted Mode / SafeSearch Forced
  QS_BLOCKED_BEDTIME  = 9, // Bedtime / Study Schedule Block
  QS_LOCAL_DNS        = 10 // Custom Local DNS Record (A / AAAA)
};

inline bool isBlockedStatus(uint8_t s) {
  return (s == QS_BLOCKED_LIST || s == QS_BLOCKED_CUSTOM ||
          s == QS_BLOCKED_APP || s == QS_BLOCKED_NATIVE ||
          s == QS_BLOCKED_CATEGORY || s == QS_BLOCKED_BEDTIME);
}

struct QueryLogEntry {
  char domain[52];
  uint32_t clientIp;
  uint32_t timestamp;
  uint16_t qtype;
  uint16_t latencyMs;
  uint8_t status;
  bool valid;
};

struct TopDomainEntry {
  char domain[48];
  uint32_t count;
};

struct TopClientEntry {
  uint32_t ip;
  uint32_t count;
  uint32_t blocked;
};

struct DailyStatEntry {
  int32_t dayIndex; // epoch/86400
  uint32_t allowed;
  uint32_t blocked;
};

struct KnownClient {
  uint32_t ip;
  char name[32];
  uint8_t icon;       // 0=Generic, 1=Phone, 2=PC, 3=SmartTV, 4=Console, 5=Tablet
  bool customName;
  bool probeAttempted;
  uint32_t lastSeen;
};

struct PersistentStats {
  uint32_t magic;
  uint32_t totalQueries;
  uint32_t blockedQueries;
  uint32_t cachedQueries;
  uint32_t whitelistedQueries;
  uint64_t totalLatencyMs;
  uint32_t hourlyAllowed[24];
  uint32_t hourlyBlocked[24];
  int32_t  lastHourIndex;
  DailyStatEntry dailyHistory[MAX_HISTORY_DAYS];
};

// ============================================================================
// Runtime diagnostics. Plain uint32_t counters in RAM (about 400 bytes): cheap
// enough for the ESP32-C3 and never written to flash.
// ============================================================================
enum LatencyPath : uint8_t {
  LP_LOCAL = 0, // answered by the ESP32 itself (blocked, local DNS, safe redirect)
  LP_CACHE = 1,
  LP_DOH   = 2,
  LP_UDP   = 3,
  LP_COUNT = 4
};

enum QtypeSlot : uint8_t { QT_A = 0, QT_AAAA = 1, QT_HTTPS = 2, QT_PTR = 3, QT_OTHER = 4, QT_COUNT = 5 };

#define QS_STATUS_COUNT 11

struct RuntimeMetrics {
  // Upstream (DoH counters have a single writer: the DoH worker task)
  uint32_t dohOk;
  uint32_t dohFail;
  uint32_t dohOversize;                 // DoH answers larger than DOH_MAX_PKT
  uint32_t dohHandshakes;               // TLS connections opened
  uint32_t dohLastHandshakeMs;
  uint32_t dohMaxHandshakeMs;
  uint32_t dohQueueFull;                // queries that overflowed the DoH queue
  uint32_t dohBreakerTrips;             // times DoH was paused after repeated failures
  uint32_t plaintextFallback;           // queries sent in clear text while DoH was selected
  uint32_t strictDropped;               // queries refused because strict DoH forbids plaintext
  uint32_t udpSent;
  uint32_t udpRetry;                    // retried on the secondary upstream
  uint32_t udpTimeout;                  // no upstream answer at all
  uint32_t udpEvicted;                  // pending query overwritten by a newer one
  uint32_t upstreamRejected;            // replies dropped: wrong source or question mismatch

  // Cache
  uint32_t cacheHit;
  uint32_t cacheMiss;
  uint32_t cacheStore;
  uint32_t cacheEvict;                  // live entry replaced

  // Filter engine
  uint32_t bloomTests;
  uint32_t bloomPass;                   // Bloom said "maybe" -> flash lookup needed
  uint32_t flashLookups;
  uint32_t flashHits;                   // lookup confirmed a blocked domain
  uint32_t flashReads;                  // LittleFS reads spent on lookups
  uint32_t flashBusy;                   // lookup skipped because the filesystem was busy
  uint32_t negCacheHits;                // flash reads avoided by the "known absent" cache

  // Ingress
  uint32_t dropNonLan;
  uint32_t dropMalformed;
  uint32_t truncatedReplies;            // answers sent with the TC bit

  uint32_t qtypeCount[QT_COUNT];
  uint32_t statusCount[QS_STATUS_COUNT];

  // Latency per path: fixed-bucket histogram (see core_util.h) + maximum
  uint32_t latHist[LP_COUNT][LAT_BUCKETS];
  uint32_t latMaxMs[LP_COUNT];
  uint32_t localMaxUs;                  // slowest local decision, microseconds
  uint64_t localTotalUs;
  uint32_t localCount;

  // Health
  uint32_t loopMaxGapMs;                // longest stall of the DNS service loop
  uint32_t wifiReconnects;
  uint32_t syncRuns;
  uint32_t syncFailures;
  uint32_t lastSyncDurationSec;
  uint32_t domainsOverCapacity;         // domains dropped in the last sync (store full)
  uint32_t bootCount;                   // persisted in NVS
  uint32_t crashCount;                  // boots caused by panic / watchdog / brownout (NVS)
};

inline uint8_t qtypeSlot(uint16_t qtype) {
  switch (qtype) {
    case 1:  return QT_A;
    case 28: return QT_AAAA;
    case 64: case 65: return QT_HTTPS;
    case 12: return QT_PTR;
    default: return QT_OTHER;
  }
}

inline uint64_t uptimeSeconds() {
  return (uint64_t)esp_timer_get_time() / 1000000ULL;
}

class StatsEngine {
public:
  PersistentStats data;
  RuntimeMetrics metrics;
  QueryLogEntry *logRing = nullptr;      // QUERY_LOG_SIZE entries (heap, allocated once at boot)
  uint16_t logHead = 0;

  // Dedicated ring buffer exclusively for blocked domains!
  QueryLogEntry *blockedRing = nullptr;  // BLOCKED_LOG_SIZE entries
  uint16_t blockedHead = 0;

  TopDomainEntry topQueried[TOP_TABLE_SIZE];
  TopDomainEntry topBlocked[TOP_TABLE_SIZE];
  TopClientEntry topClients[TOP_TABLE_SIZE];

  KnownClient knownClients[MAX_KNOWN_CLIENTS];

  bool dirty = false;
  uint32_t lastSaveMs = 0;
  bool clientsDirty = false;
  uint32_t lastClientsSaveMs = 0;

  void begin() {
    memset(&data, 0, sizeof(data));
    data.magic = 0x57A75002;
    data.lastHourIndex = -1;
    memset(&metrics, 0, sizeof(metrics));
    if (!logRing) logRing = (QueryLogEntry *)calloc(QUERY_LOG_SIZE, sizeof(QueryLogEntry));
    if (!blockedRing) blockedRing = (QueryLogEntry *)calloc(BLOCKED_LOG_SIZE, sizeof(QueryLogEntry));
    if (!logRing || !blockedRing) {
      Serial.println("[STATS] Sem memoria para os logs de consulta. Reiniciando...");
      delay(1000);
      ESP.restart();
    }
    memset(topQueried, 0, sizeof(topQueried));
    memset(topBlocked, 0, sizeof(topBlocked));
    memset(topClients, 0, sizeof(topClients));
    memset(knownClients, 0, sizeof(knownClients));
    loadFromFlash();
    loadClientNames();
    applyRetentionPruning();
    loadBootCounters();
    lastSaveMs = millis();
  }

  // Boot / crash counters live in NVS: one small write per boot, no LittleFS wear.
  void loadBootCounters() {
    Preferences prefs;
    if (!prefs.begin("daumblock", false)) return;
    metrics.bootCount = prefs.getUInt("boots", 0) + 1;
    metrics.crashCount = prefs.getUInt("crashes", 0);
    esp_reset_reason_t rr = esp_reset_reason();
    if (rr == ESP_RST_PANIC || rr == ESP_RST_INT_WDT || rr == ESP_RST_TASK_WDT ||
        rr == ESP_RST_WDT || rr == ESP_RST_BROWNOUT) {
      metrics.crashCount++;
      prefs.putUInt("crashes", metrics.crashCount);
    }
    prefs.putUInt("boots", metrics.bootCount);
    prefs.end();
  }

  void recordLatency(uint8_t path, uint32_t latencyMs) {
    if (path >= LP_COUNT) return;
    metrics.latHist[path][latencyBucketIndex(latencyMs)]++;
    if (latencyMs > metrics.latMaxMs[path]) metrics.latMaxMs[path] = latencyMs;
  }

  void recordLocalDecisionUs(uint32_t us) {
    metrics.localTotalUs += us;
    metrics.localCount++;
    if (us > metrics.localMaxUs) metrics.localMaxUs = us;
  }

  void resetMetrics() {
    uint32_t boots = metrics.bootCount, crashes = metrics.crashCount;
    memset(&metrics, 0, sizeof(metrics));
    metrics.bootCount = boots;
    metrics.crashCount = crashes;
  }

  uint32_t getCurrentTimestamp() {
    time_t now = time(nullptr);
    if (now > 1700000000) return (uint32_t)now;
    return millis() / 1000UL;
  }

  int32_t getCurrentHourBucket() {
    time_t now = time(nullptr);
    if (now > 1700000000) {
      now += (time_t)gConfig.tzOffsetHours * 3600;
      return (int32_t)(now / 3600);
    }
    return (int32_t)(millis() / 3600000UL);
  }

  int32_t getCurrentDayBucket() {
    time_t now = time(nullptr);
    if (now > 1700000000) {
      now += (time_t)gConfig.tzOffsetHours * 3600;
      return (int32_t)(now / 86400);
    }
    return (int32_t)(millis() / 86400000UL);
  }

  void rotateHourlyIfNeeded() {
    int32_t curHour = getCurrentHourBucket();
    if (data.lastHourIndex < 0) {
      data.lastHourIndex = curHour;
      return;
    }
    if (curHour > data.lastHourIndex) {
      int32_t diff = curHour - data.lastHourIndex;
      if (diff >= 24) {
        memset(data.hourlyAllowed, 0, sizeof(data.hourlyAllowed));
        memset(data.hourlyBlocked, 0, sizeof(data.hourlyBlocked));
      } else {
        for (int32_t i = 0; i < 24 - diff; i++) {
          data.hourlyAllowed[i] = data.hourlyAllowed[i + diff];
          data.hourlyBlocked[i] = data.hourlyBlocked[i + diff];
        }
        for (int32_t i = 24 - diff; i < 24; i++) {
          data.hourlyAllowed[i] = 0;
          data.hourlyBlocked[i] = 0;
        }
      }
      data.lastHourIndex = curHour;
      applyRetentionPruning();
      dirty = true;
    }
  }

  void applyRetentionPruning() {
    uint16_t keepDays = gConfig.retentionDays;
    if (keepDays < 1) keepDays = 1;
    if (keepDays > MAX_HISTORY_DAYS) keepDays = MAX_HISTORY_DAYS;

    int32_t curDay = getCurrentDayBucket();
    int32_t minDay = curDay - (int32_t)keepDays + 1;

    for (int i = 0; i < MAX_HISTORY_DAYS; i++) {
      if (data.dailyHistory[i].dayIndex > 0 && data.dailyHistory[i].dayIndex < minDay) {
        data.dailyHistory[i].dayIndex = 0;
        data.dailyHistory[i].allowed = 0;
        data.dailyHistory[i].blocked = 0;
        dirty = true;
      }
    }

    // Prune query log & blocked log entries older than retention when NTP is synced
    time_t now = time(nullptr);
    if (now > 1700000000) {
      uint32_t cutoff = (uint32_t)now - ((uint32_t)keepDays * 86400UL);
      for (int i = 0; i < QUERY_LOG_SIZE; i++) {
        if (logRing[i].valid && logRing[i].timestamp > 1700000000 && logRing[i].timestamp < cutoff) {
          logRing[i].valid = false;
        }
      }
      for (int i = 0; i < BLOCKED_LOG_SIZE; i++) {
        if (blockedRing[i].valid && blockedRing[i].timestamp > 1700000000 && blockedRing[i].timestamp < cutoff) {
          blockedRing[i].valid = false;
        }
      }
    }
  }

  void recordDailyStat(bool isBlocked) {
    int32_t curDay = getCurrentDayBucket();
    int emptyIdx = -1;
    int oldestIdx = 0;
    int32_t oldestDay = INT32_MAX;

    for (int i = 0; i < MAX_HISTORY_DAYS; i++) {
      if (data.dailyHistory[i].dayIndex == curDay) {
        if (isBlocked) data.dailyHistory[i].blocked++;
        else data.dailyHistory[i].allowed++;
        return;
      }
      if (data.dailyHistory[i].dayIndex == 0 && emptyIdx < 0) {
        emptyIdx = i;
      }
      if (data.dailyHistory[i].dayIndex > 0 && data.dailyHistory[i].dayIndex < oldestDay) {
        oldestDay = data.dailyHistory[i].dayIndex;
        oldestIdx = i;
      }
    }

    int target = (emptyIdx >= 0) ? emptyIdx : oldestIdx;
    data.dailyHistory[target].dayIndex = curDay;
    data.dailyHistory[target].allowed = isBlocked ? 0 : 1;
    data.dailyHistory[target].blocked = isBlocked ? 1 : 0;
  }

  // Seconds since a client last asked anything, or -1 when nobody has since power-on.
  // Lifetime totals survive reboots, so they cannot tell whether the house is
  // using this device as its DNS right now.
  uint32_t lastQueryMs = 0;
  bool sawQuery = false;
  int32_t queryIdleSeconds() const {
    if (!sawQuery) return -1;
    return (int32_t)((millis() - lastQueryMs) / 1000UL);
  }

  void recordQuery(const char *domain, uint32_t clientIp, uint16_t qtype, uint8_t status,
                   uint16_t latencyMs, uint8_t path = LP_LOCAL) {
    rotateHourlyIfNeeded();
    touchKnownClient(clientIp);

    lastQueryMs = millis();
    sawQuery = true;
    data.totalQueries++;
    data.totalLatencyMs += latencyMs;
    recordLatency(path, latencyMs);
    metrics.qtypeCount[qtypeSlot(qtype)]++;
    if (status < QS_STATUS_COUNT) metrics.statusCount[status]++;

    bool isBlocked = isBlockedStatus(status);
    recordDailyStat(isBlocked);

    uint32_t ts = getCurrentTimestamp();

    if (isBlocked) {
      data.blockedQueries++;
      data.hourlyBlocked[23]++;
      incrementTopDomain(topBlocked, domain);

      // Push into dedicated blocked log ring!
      QueryLogEntry &b = blockedRing[blockedHead];
      safeStrCopy(b.domain, domain, sizeof(b.domain));
      b.clientIp = clientIp;
      b.timestamp = ts;
      b.qtype = qtype;
      b.latencyMs = latencyMs;
      b.status = status;
      b.valid = true;
      blockedHead = (blockedHead + 1) % BLOCKED_LOG_SIZE;
    } else {
      data.hourlyAllowed[23]++;
      if (status == QS_CACHED) data.cachedQueries++;
      if (status == QS_WHITELISTED) data.whitelistedQueries++;
    }

    incrementTopDomain(topQueried, domain);
    incrementTopClient(clientIp, isBlocked);

    // Push into general query log ring
    QueryLogEntry &e = logRing[logHead];
    safeStrCopy(e.domain, domain, sizeof(e.domain));
    e.clientIp = clientIp;
    e.timestamp = ts;
    e.qtype = qtype;
    e.latencyMs = latencyMs;
    e.status = status;
    e.valid = true;
    logHead = (logHead + 1) % QUERY_LOG_SIZE;

    dirty = true;
  }

  // --------------------------------------------------------------------------
  // Client / Device Name Management (Auto-discovered + User Custom Names)
  // --------------------------------------------------------------------------
  int findOrCreateClient(uint32_t ip) {
    if (ip == 0) return -1;
    int emptyIdx = -1;
    int oldestIdx = 0;
    uint32_t oldestSeen = UINT32_MAX;

    for (int i = 0; i < MAX_KNOWN_CLIENTS; i++) {
      if (knownClients[i].ip == ip) return i;
      if (knownClients[i].ip == 0 && emptyIdx < 0) emptyIdx = i;
      if (!knownClients[i].customName && knownClients[i].lastSeen < oldestSeen) {
        oldestSeen = knownClients[i].lastSeen;
        oldestIdx = i;
      }
    }
    int idx = (emptyIdx >= 0) ? emptyIdx : oldestIdx;
    knownClients[idx].ip = ip;
    knownClients[idx].name[0] = '\0';
    knownClients[idx].icon = 0;
    knownClients[idx].customName = false;
    knownClients[idx].probeAttempted = false;
    knownClients[idx].lastSeen = getCurrentTimestamp();
    return idx;
  }

  void touchKnownClient(uint32_t ip) {
    int idx = findOrCreateClient(ip);
    if (idx >= 0) knownClients[idx].lastSeen = getCurrentTimestamp();
  }

  // Called by NetBIOS/PTR auto-discovery (never overrides user custom name!)
  void setDiscoveredClientName(uint32_t ip, const char *discoveredName) {
    if (!discoveredName || discoveredName[0] == '\0') return;
    int idx = findOrCreateClient(ip);
    if (idx < 0) return;
    if (knownClients[idx].customName) return; // Respect user's manual rename

    // Clean up trailing .local / .lan / spaces
    char clean[32];
    safeStrCopy(clean, discoveredName, sizeof(clean));
    sanitizeNetworkText(clean, true); // comes from any device on the LAN: never trust it
    size_t len = strlen(clean);
    while (len > 0 && (clean[len - 1] == ' ' || clean[len - 1] == '.')) clean[--len] = '\0';
    char *dotLocal = strstr(clean, ".local");
    if (dotLocal) *dotLocal = '\0';
    char *dotLan = strstr(clean, ".lan");
    if (dotLan) *dotLan = '\0';
    char *dotHome = strstr(clean, ".home");
    if (dotHome) *dotHome = '\0';
    if (clean[0] == '\0') return;

    if (strcmp(knownClients[idx].name, clean) != 0) {
      safeStrCopy(knownClients[idx].name, clean, sizeof(knownClients[idx].name));
      clientsDirty = true; // written by periodicSave(), at most once a minute: no flash write per packet
    }
  }

  void setCustomClientName(uint32_t ip, const char *customName, uint8_t icon = 255) {
    int idx = findOrCreateClient(ip);
    if (idx < 0) return;
    safeStrCopy(knownClients[idx].name, customName, sizeof(knownClients[idx].name));
    for (char *c = knownClients[idx].name; *c; c++) {
      if ((unsigned char)*c < 0x20 || *c == 0x7F) *c = ' '; // keeps clients.txt one record per line
    }
    knownClients[idx].customName = (customName && customName[0] != '\0');
    if (icon <= 5) knownClients[idx].icon = icon;
    knownClients[idx].probeAttempted = true;
    saveClientNames();
  }

  uint8_t getClientIcon(uint32_t ip) const {
    for (int i = 0; i < MAX_KNOWN_CLIENTS; i++) {
      if (knownClients[i].ip == ip) return knownClients[i].icon;
    }
    return 0;
  }

  const char *getClientName(uint32_t ip) const {
    for (int i = 0; i < MAX_KNOWN_CLIENTS; i++) {
      if (knownClients[i].ip == ip && knownClients[i].name[0] != '\0') {
        return knownClients[i].name;
      }
    }
    return "";
  }

  // Pick next unnamed client IP that hasn't been probed yet for NetBIOS/PTR discovery
  uint32_t popNextClientToProbe() {
    for (int i = 0; i < MAX_KNOWN_CLIENTS; i++) {
      if (knownClients[i].ip != 0 && !knownClients[i].probeAttempted && knownClients[i].name[0] == '\0') {
        knownClients[i].probeAttempted = true;
        return knownClients[i].ip;
      }
    }
    return 0;
  }

  void saveClientNames() {
    clientsDirty = false;
    lastClientsSaveMs = millis();
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    File f = LittleFS.open("/clients.tmp", "w");
    if (f) {
      for (int i = 0; i < MAX_KNOWN_CLIENTS; i++) {
        if (knownClients[i].ip != 0 && (knownClients[i].name[0] != '\0' || knownClients[i].icon > 0)) {
          IPAddress ip(knownClients[i].ip);
          f.printf("%s|%d|%u|%s\n", ip.toString().c_str(), knownClients[i].customName ? 1 : 0,
                   (unsigned)knownClients[i].icon, knownClients[i].name);
        }
      }
      f.close();
      atomicReplaceFile("/clients.tmp", "/clients.txt");
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
  }

  void loadClientNames() {
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if (LittleFS.exists("/clients.txt")) {
      File f = LittleFS.open("/clients.txt", "r");
      if (f) {
        int slot = 0;
        while (f.available() && slot < MAX_KNOWN_CLIENTS) {
          String line = f.readStringUntil('\n');
          line.trim();
          int p1 = line.indexOf('|');
          int p2 = line.indexOf('|', p1 + 1);
          int p3 = (p2 > 0) ? line.indexOf('|', p2 + 1) : -1;
          if (p1 > 0 && p2 > p1) {
            IPAddress ip;
            if (ip.fromString(line.substring(0, p1))) {
              knownClients[slot].ip = (uint32_t)ip;
              knownClients[slot].customName = (line.substring(p1 + 1, p2) == "1");
              if (p3 > p2) {
                knownClients[slot].icon = (uint8_t)line.substring(p2 + 1, p3).toInt();
                safeStrCopy(knownClients[slot].name, line.substring(p3 + 1).c_str(), sizeof(knownClients[slot].name));
              } else {
                knownClients[slot].icon = 0;
                safeStrCopy(knownClients[slot].name, line.substring(p2 + 1).c_str(), sizeof(knownClients[slot].name));
              }
              if (!knownClients[slot].customName) sanitizeNetworkText(knownClients[slot].name, true);
              if (knownClients[slot].icon > 5) knownClients[slot].icon = 0;
              knownClients[slot].probeAttempted = knownClients[slot].customName;
              slot++;
            }
          }
        }
        f.close();
      }
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
  }

  void periodicSave() {
    if (dirty && (millis() - lastSaveMs >= 1800000UL)) {
      saveToFlash();
    }
    if (clientsDirty && (millis() - lastClientsSaveMs >= 60000UL)) {
      saveClientNames();
    }
  }

  void saveToFlash() {
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    File f = LittleFS.open("/stats.tmp", "w");
    if (f) {
      size_t w = f.write((const uint8_t *)&data, sizeof(data));
      f.close();
      if (w == sizeof(data)) atomicReplaceFile("/stats.tmp", "/stats.bin");
      else LittleFS.remove("/stats.tmp");
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
    dirty = false;
    lastSaveMs = millis();
  }

  void loadFromFlash() {
    if (gFsMutex) xSemaphoreTake(gFsMutex, portMAX_DELAY);
    if (LittleFS.exists("/stats.bin")) {
      File f = LittleFS.open("/stats.bin", "r");
      if (f) {
        PersistentStats tmp;
        if (f.read((uint8_t *)&tmp, sizeof(tmp)) == sizeof(tmp) && tmp.magic == 0x57A75002) {
          data = tmp;
        }
        f.close();
      }
    }
    if (gFsMutex) xSemaphoreGive(gFsMutex);
  }

  void resetAll() {
    memset(&data, 0, sizeof(data));
    data.magic = 0x57A75002;
    data.lastHourIndex = getCurrentHourBucket();
    memset(logRing, 0, QUERY_LOG_SIZE * sizeof(QueryLogEntry));
    memset(blockedRing, 0, BLOCKED_LOG_SIZE * sizeof(QueryLogEntry));
    memset(topQueried, 0, sizeof(topQueried));
    memset(topBlocked, 0, sizeof(topBlocked));
    memset(topClients, 0, sizeof(topClients));
    resetMetrics();
    logHead = 0;
    blockedHead = 0;
    saveToFlash();
  }

  float getAvgLatencyMs() const {
    if (data.totalQueries == 0) return 0.0f;
    return (float)data.totalLatencyMs / (float)data.totalQueries;
  }

  float getBlockedPercent() const {
    if (data.totalQueries == 0) return 0.0f;
    return (100.0f * (float)data.blockedQueries) / (float)data.totalQueries;
  }

  float getCacheHitPercent() const {
    uint32_t allowed = data.totalQueries - data.blockedQueries;
    if (allowed == 0) return 0.0f;
    return (100.0f * (float)data.cachedQueries) / (float)allowed;
  }

private:
  void incrementTopDomain(TopDomainEntry *table, const char *domain) {
    int emptyIdx = -1;
    int minIdx = 0;
    uint32_t minCount = UINT32_MAX;

    for (int i = 0; i < TOP_TABLE_SIZE; i++) {
      if (table[i].count == 0) {
        if (emptyIdx < 0) emptyIdx = i;
      } else {
        if (strncmp(table[i].domain, domain, sizeof(table[i].domain) - 1) == 0) {
          table[i].count++;
          return;
        }
        if (table[i].count < minCount) {
          minCount = table[i].count;
          minIdx = i;
        }
      }
    }
    int target = (emptyIdx >= 0) ? emptyIdx : minIdx;
    safeStrCopy(table[target].domain, domain, sizeof(table[target].domain));
    table[target].count = (emptyIdx >= 0) ? 1 : (minCount + 1);
  }

  void incrementTopClient(uint32_t ip, bool isBlocked) {
    int emptyIdx = -1;
    int minIdx = 0;
    uint32_t minCount = UINT32_MAX;

    for (int i = 0; i < TOP_TABLE_SIZE; i++) {
      if (topClients[i].count == 0) {
        if (emptyIdx < 0) emptyIdx = i;
      } else {
        if (topClients[i].ip == ip) {
          topClients[i].count++;
          if (isBlocked) topClients[i].blocked++;
          return;
        }
        if (topClients[i].count < minCount) {
          minCount = topClients[i].count;
          minIdx = i;
        }
      }
    }
    int target = (emptyIdx >= 0) ? emptyIdx : minIdx;
    topClients[target].ip = ip;
    topClients[target].count = (emptyIdx >= 0) ? 1 : (minCount + 1);
    topClients[target].blocked = isBlocked ? 1 : 0;
  }
};

extern StatsEngine gStats;
