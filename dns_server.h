#pragma once

#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <WiFiClientSecure.h>
#include <esp_task_wdt.h>
#include <lwip/sockets.h>
#include <fcntl.h>
#include "config.h"
#include "hash_engine.h"
#include "local_dns.h"
#include "stats.h"

#define DNS_PORT                53
#define DNS_DISCOVERY_LOCALPORT 53539
#define DNS_RETRY_MS            800UL
#define DNS_TIMEOUT_MS          2600UL
#define DNS_PENDING_QUERY_MAX   160       // queries up to this size can be retried on the secondary upstream
#define DNS_PORT_ROTATE_MS      600000UL  // upstream UDP source port is re-randomized every 10 minutes
#define DOH_JOB_DEADLINE_MS     4000UL    // total time one query may spend in the DoH path
#define DOH_BREAKER_MS          20000UL   // after repeated failures DoH is skipped for this long
#define DOH_BREAKER_STRICT_MS   5000UL
#define DOH_CONNECT_TIMEOUT_MS  4000
#define DOH_HANDSHAKE_TIMEOUT_S 6
#define DOH_OVERSIZE            (-9)      // DoH answer larger than DOH_MAX_PKT
#define DOH_MISMATCH            (-10)     // DoH answer does not match the question asked

// Capacities (DNS_PENDING_SLOTS, DNS_CACHE_SLOTS, DOH_QUEUE_SIZE, DNS_MAX_PACKET,
// DOH_MAX_PKT ...) come from profile.h.

// ============================================================================
// Minimal non-blocking UDP socket on top of lwIP.
// The Arduino WiFiUDP class keeps a leftover receive buffer when a datagram is
// larger than the caller reads, and cannot dequeue an empty datagram at all;
// in both cases parsePacket() returns 0 forever and the port goes deaf until
// reboot (one stray packet was enough). recvfrom() has neither problem, and it
// also saves two heap allocations per packet.
// ============================================================================
class UdpSock {
public:
  bool begin(uint16_t port) {
    stop();
    fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return false;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (::bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
      stop();
      return false;
    }
    ::fcntl(fd, F_SETFL, O_NONBLOCK);
    return true;
  }

  void stop() {
    if (fd >= 0) {
      ::close(fd);
      fd = -1;
    }
  }

  bool isOpen() const { return fd >= 0; }

  // Dequeues one datagram. Returns its length (0 is a valid, empty datagram;
  // anything beyond `maxLen` is discarded by the stack) or -1 when none waits.
  int recv(uint8_t *buf, size_t maxLen, uint32_t &ipOut, uint16_t &portOut) {
    if (fd < 0) return -1;
    struct sockaddr_in from;
    socklen_t fromLen = sizeof(from);
    int n = ::recvfrom(fd, buf, maxLen, MSG_DONTWAIT, (struct sockaddr *)&from, &fromLen);
    if (n < 0) return -1;
    ipOut = from.sin_addr.s_addr;
    portOut = ntohs(from.sin_port);
    return n;
  }

  bool send(uint32_t ip, uint16_t port, const uint8_t *buf, size_t len) {
    if (fd < 0) return false;
    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = ip;
    bool ok = (::sendto(fd, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) == (int)len);
    if (!ok) sendFailures++;
    return ok;
  }

  uint32_t sendFailures = 0; // datagrams the network stack refused (out of buffers)

  // Same call sequence as WiFiUDP, so the reply builders read naturally.
  void beginPacket(const IPAddress &ip, uint16_t port) { txIp = (uint32_t)ip; txPort = port; }
  void write(const uint8_t *buf, size_t len) { txBuf = buf; txLen = len; }
  void endPacket() { if (txBuf) send(txIp, txPort, txBuf, txLen); txBuf = nullptr; }

private:
  int fd = -1;
  uint32_t txIp = 0;
  uint16_t txPort = 0;
  const uint8_t *txBuf = nullptr;
  size_t txLen = 0;
};

struct DnsPendingSlot {
  bool active;
  bool whitelisted;
  bool retriedSecondary;
  bool noCache;           // the blocklist could not be consulted for this name: do not cache the answer
  uint32_t clientIp;
  uint16_t clientPort;
  uint16_t origTxId;
  uint16_t upstreamTxId;
  uint16_t qtype;
  uint32_t startMs;       // when the client asked (latency)
  uint32_t sentMs;        // when this query went upstream (retry / timeout clock)
  uint64_t qkey;          // hash of the full question (name + type): replies must match it
  char domain[64];
  uint8_t queryCopy[DNS_PENDING_QUERY_MAX];
  uint16_t queryLen;
  uint8_t cacheEpoch;     // cache generation when the query left (see AdBlockDnsServer::cacheEpoch)
};

struct DohJob {
  bool used;
  bool whitelisted;
  bool noCache;
  uint8_t cacheEpoch;
  uint32_t clientIp;
  uint16_t clientPort;
  uint16_t origTxId;
  uint16_t qtype;
  uint16_t clientMaxUdp;  // largest UDP answer the client accepts
  uint32_t startMs;
  uint64_t qkey;
  char domain[64];
  uint16_t queryLen;
  uint8_t queryBuf[DOH_MAX_QUERY];
};

// Thread-safe reply handoff: DoHWorker NEVER touches clientUdp directly!
struct DohReply {
  uint8_t failCode; // 0 = answer in buf; otherwise buf holds the query for the fallback path
  bool whitelisted;
  bool noCache;
  uint8_t cacheEpoch;
  uint32_t clientIp;
  uint16_t clientPort;
  uint16_t origTxId;
  uint16_t qtype;
  uint16_t clientMaxUdp;
  uint32_t startMs;
  uint64_t qkey;
  char domain[64];
  uint16_t len;
  uint8_t buf[DOH_MAX_PKT];
};

struct DnsCacheEntry {
  bool valid;
  uint64_t key;
  uint32_t expiresMs;
  uint32_t lastUsedMs;
  uint16_t len;
  uint8_t payload[DNS_CACHE_MAX_LEN];
};

struct ParsedDohUrl {
  char host[96];
  char path[96];
  uint16_t port;
  bool valid;
};

inline bool parseDohUrl(const char *url, ParsedDohUrl &out) {
  memset(&out, 0, sizeof(out));
  if (!url || strncmp(url, "https://", 8) != 0) return false;
  if (!isSafePublicUrl(url, true)) return false;
  const char *p = url + 8;
  const char *slash = strchr(p, '/');
  const char *colon = strchr(p, ':');

  out.port = 443;
  size_t hostLen = 0;
  if (colon && (!slash || colon < slash)) {
    hostLen = (size_t)(colon - p);
    out.port = (uint16_t)atoi(colon + 1);
    if (out.port == 0) out.port = 443;
  } else if (slash) {
    hostLen = (size_t)(slash - p);
  } else {
    hostLen = strlen(p);
  }
  if (hostLen == 0 || hostLen >= sizeof(out.host)) return false;
  memcpy(out.host, p, hostLen);
  out.host[hostLen] = '\0';

  if (slash) safeStrCopy(out.path, slash, sizeof(out.path));
  else safeStrCopy(out.path, "/dns-query", sizeof(out.path));
  // The path goes into an HTTP request line: no spaces or control characters.
  for (const char *c = out.path; *c; c++) {
    if ((unsigned char)*c <= 0x20 || *c == 0x7F) return false;
  }

  out.valid = true;
  return true;
}

// Cybersecurity: Only answer DNS queries originating from private LAN / local subnets
inline bool isPrivateLanIp(const IPAddress &ip) {
  uint8_t a = ip[0], b = ip[1];
  if (a == 192 && b == 168) return true;             // 192.168.0.0/16
  if (a == 10) return true;                          // 10.0.0.0/8
  if (a == 172 && b >= 16 && b <= 31) return true;   // 172.16.0.0/12
  if (a == 169 && b == 254) return true;             // Link-local
  if (a == 127) return true;                         // Loopback
  return false;
}

class AdBlockDnsServer {
public:
  UdpSock clientUdp;
  UdpSock upstreamUdp;
  UdpSock discoveryUdp;

  bool running = false;
  bool captivePortalMode = false;
  IPAddress captiveIp = IPAddress(192, 168, 4, 1);

  // Tables are allocated once on the heap at boot (sizes come from profile.h),
  // so the bigger FULL profile does not overflow the static RAM segment.
  DnsPendingSlot *pending = nullptr;
  DnsCacheEntry *cache = nullptr;

  // Monotonic pause timer (immune to NTP clock jumps and to millis() rollover)
  uint32_t pauseUntilUptimeSec = 0;

  // Thread-safe DoH request + reply queues
  DohJob *dohQueue = nullptr;
  uint8_t dohHead = 0;
  uint8_t dohTail = 0;

  DohReply *dohReplyQueue = nullptr;
  uint8_t dohReplyHead = 0;
  uint8_t dohReplyTail = 0;

  SemaphoreHandle_t dnsMutex = nullptr;
  TaskHandle_t dohTaskHandle = nullptr;
  TaskHandle_t dnsTaskHandle = nullptr;
  volatile bool dohPausedForSync = false;
  volatile bool dohResetRequested = false;
  volatile bool dohConnected = false;
  volatile bool dohTlsActive = false;
  volatile bool cacheClearRequested = false;
  volatile uint32_t dohBreakerUntilMs = 0;   // DoH skipped until then (set by the worker after failures)
  volatile bool dohFailing = false;          // the most recent DoH query failed (shown on the dashboard)
  uint32_t recentProbeIp[4] = {0, 0, 0, 0};  // devices we asked for their name...
  uint32_t recentProbeMs[4] = {0, 0, 0, 0};  // ...and when: only they may answer
  uint8_t recentProbeIdx = 0;
  uint32_t lastSupervisorMs = 0;

  // Upstream UDP: random source port + the only two addresses we accept answers from
  uint16_t upstreamPort = 0;
  bool upstreamSocketOk = false;
  uint32_t lastPortRotateMs = 0;
  uint32_t upstreamIp1 = 0;
  uint32_t upstreamIp2 = 0;
  uint32_t lastHandleMs = 0;

  // Discovery timer
  uint32_t lastProbeMs = 0;
  uint16_t discoveryTxId = 0x7700;
  uint32_t pendingProbeIp[4] = {0, 0, 0, 0};
  uint16_t pendingProbeTx[4] = {0, 0, 0, 0};

  volatile bool blockedPulseFlag = false;

  void begin(bool captiveMode, IPAddress portalIp = IPAddress(192, 168, 4, 1)) {
    if (!dnsMutex) dnsMutex = xSemaphoreCreateMutex();
    stop();
    if (!allocateTables()) {
      Serial.println("[DNS] Sem memoria para as tabelas do servidor DNS. Reiniciando...");
      delay(1000);
      ESP.restart();
    }
    captivePortalMode = captiveMode;
    captiveIp = portalIp;
    memset(pending, 0, DNS_PENDING_SLOTS * sizeof(DnsPendingSlot));
    if (dnsMutex) xSemaphoreTake(dnsMutex, portMAX_DELAY);
    memset(dohQueue, 0, DOH_QUEUE_SIZE * sizeof(DohJob));
    memset(dohReplyQueue, 0, DOH_QUEUE_SIZE * sizeof(DohReply));
    dohHead = dohTail = 0;
    dohReplyHead = dohReplyTail = 0;
    if (dnsMutex) xSemaphoreGive(dnsMutex);
    clearCache();
    refreshUpstreamIps();
    lastHandleMs = 0;
    dohBreakerUntilMs = 0;

    clientUdp.begin(DNS_PORT);
    if (!captiveMode) {
      openUpstreamSocket();
      discoveryUdp.begin(DNS_DISCOVERY_LOCALPORT);
      ensureDohTaskStarted();
    }
    running = true;
#if DAUMBLOCK_DNS_TASK
    ensureDnsTaskStarted();
#endif
  }

  void stop() {
    if (running) {
      clientUdp.stop();
      upstreamUdp.stop();
      discoveryUdp.stop();
      running = false;
    }
  }

  void pauseDoHForSync(bool pause) {
    dohPausedForSync = pause;
    if (pause) {
      dohResetRequested = true;
    } else {
      // Lists changed: answers cached before the sync may now belong to blocked domains.
      cacheClearRequested = true;
      if (!captivePortalMode && running) ensureDohTaskStarted();
    }
  }

  bool isDohTlsFree() const { return !dohTlsActive && (dohTaskHandle == nullptr); }

  void notifyUpstreamConfigChanged() {
    dohResetRequested = true;
    refreshUpstreamIps();
    clearCache();
  }

  // Bumped on every cache wipe. A query is filtered when it arrives and its
  // answer cached when it comes back; if the cache was wiped in between (filter
  // turned back on, lists synced, upstream changed), that answer was decided
  // under the old rules and must not be cached, or it would be served for its
  // whole TTL without ever meeting the current filter.
  uint8_t cacheEpoch = 0;

  void clearCache() {
    cacheEpoch++;
    if (cache) memset(cache, 0, DNS_CACHE_SLOTS * sizeof(DnsCacheEntry));
  }

  // The DoH worker clears its handle under dnsMutex before deleting itself, so
  // a reader holding the same mutex never asks about a task that is gone.
  uint32_t dohStackFree() {
    uint32_t freeWords = 0;
    if (dnsMutex) xSemaphoreTake(dnsMutex, portMAX_DELAY);
    if (dohTaskHandle != nullptr) freeWords = (uint32_t)uxTaskGetStackHighWaterMark(dohTaskHandle);
    if (dnsMutex) xSemaphoreGive(dnsMutex);
    return freeWords;
  }

  uint16_t getCacheUsedCount() const {
    if (!cache) return 0;
    uint32_t now = millis();
    uint16_t c = 0;
    for (int i = 0; i < DNS_CACHE_SLOTS; i++) {
      if (cache[i].valid && (int32_t)(cache[i].expiresMs - now) > 0) c++;
    }
    return c;
  }

  uint8_t getPendingActiveCount() const {
    if (!pending) return 0;
    uint8_t c = 0;
    for (int i = 0; i < DNS_PENDING_SLOTS; i++) if (pending[i].active) c++;
    return c;
  }

  void setPauseSeconds(uint32_t seconds) {
    if (seconds == 0) {
      pauseUntilUptimeSec = 0;
    } else {
      pauseUntilUptimeSec = (uint32_t)uptimeSeconds() + seconds;
    }
    // The cache is consulted before the blocklist, so it must not outlive a protection change.
    clearCache();
  }

  uint32_t getPauseRemainingSec() {
    if (!gConfig.protectionEnabled || pauseUntilUptimeSec == 0) return 0;
    uint32_t nowSec = (uint32_t)uptimeSeconds();
    if (nowSec >= pauseUntilUptimeSec) {
      pauseUntilUptimeSec = 0;
      clearCache();
      return 0;
    }
    return pauseUntilUptimeSec - nowSec;
  }

  bool isProtectionActiveNow() {
    if (!gConfig.protectionEnabled) return false;
    if (pauseUntilUptimeSec > 0) {
      uint32_t nowSec = (uint32_t)uptimeSeconds();
      if (nowSec < pauseUntilUptimeSec) return false;
      pauseUntilUptimeSec = 0;
      clearCache(); // answers cached while paused may belong to blocked domains
    }
    return true;
  }

  void handle() {
    if (!running) return;

    uint32_t nowMs = millis();
    if (lastHandleMs != 0) {
      uint32_t gap = nowMs - lastHandleMs;
      if (gap > gStats.metrics.loopMaxGapMs) gStats.metrics.loopMaxGapMs = gap;
    }
    lastHandleMs = nowMs ? nowMs : 1;

    if (cacheClearRequested) {
      cacheClearRequested = false;
      clearCache();
    }

    // 1. Drain finished DoH replies on the DNS thread (100% thread-safe WiFiUDP!)
    if (!captivePortalMode) {
      drainDohReplies();
    }

    uint32_t srcIp = 0;
    uint16_t srcPort = 0;

    // 2. Handle UDP upstream responses
    if (!captivePortalMode) {
      for (int iter = 0; iter < 12; iter++) {
        int n = upstreamUdp.recv(pktBuf, sizeof(pktBuf), srcIp, srcPort);
        if (n < 0) break;
        handleUpstreamPacket(n, srcIp, srcPort);
      }
    }

    // 3. Handle incoming client DNS queries on Port 53. lwIP queues only a few
    // datagrams per socket, so drain a burst in one pass (bounded in count and time).
    for (int iter = 0; iter < 24 && (millis() - nowMs) < 15UL; iter++) {
      int n = clientUdp.recv(pktBuf, sizeof(pktBuf), srcIp, srcPort);
      if (n < 0) break;
      handleClientPacket(n, srcIp, srcPort);
    }

    // The client socket must always exist: reopen it if the bind ever failed.
    if (!clientUdp.isOpen()) clientUdp.begin(DNS_PORT);

    // 4. Sweep pending UDP slots + LAN device name discovery
    if (!captivePortalMode) {
      sweepPendingSlots();
      rotateUpstreamPortIfIdle();
      handleDeviceDiscovery();
      superviseDohWorker();
    }
  }

  // True when a query can be handed to the DoH worker right now.
  bool isDohUsable() const {
    if (dohPausedForSync || dohTaskHandle == nullptr) return false;
    uint32_t until = dohBreakerUntilMs;
    return until == 0 || (int32_t)(millis() - until) >= 0;
  }

private:
  uint8_t pktBuf[DNS_MAX_PACKET + 1]; // +1 so an oversized datagram is detected, not silently cut

  // The DoH worker exits during a list sync and is recreated afterwards. If that
  // ever fails (no memory for its stack), keep trying instead of losing DoH for good.
  void superviseDohWorker() {
    uint32_t now = millis();
    if (now - lastSupervisorMs < 1000UL) return;
    lastSupervisorMs = now;
    uint32_t until = dohBreakerUntilMs;
    if (until != 0 && (int32_t)(now - until) >= 0) dohBreakerUntilMs = 0;
    if (gConfig.upstreamMode != 0) dohFailing = false;
    if (gConfig.upstreamMode == 0 && !dohPausedForSync && dohTaskHandle == nullptr) {
      ensureDohTaskStarted();
    }
  }

  bool allocateTables() {
    if (!pending) pending = (DnsPendingSlot *)calloc(DNS_PENDING_SLOTS, sizeof(DnsPendingSlot));
    if (!cache) cache = (DnsCacheEntry *)calloc(DNS_CACHE_SLOTS, sizeof(DnsCacheEntry));
    if (!dohQueue) dohQueue = (DohJob *)calloc(DOH_QUEUE_SIZE, sizeof(DohJob));
    if (!dohReplyQueue) dohReplyQueue = (DohReply *)calloc(DOH_QUEUE_SIZE, sizeof(DohReply));
    return pending && cache && dohQueue && dohReplyQueue;
  }

  void refreshUpstreamIps() {
    IPAddress a, b;
    if (!a.fromString(gConfig.upstream1) || a == WiFi.localIP() || (uint32_t)a == 0) a = IPAddress(1, 1, 1, 1);
    if (!b.fromString(gConfig.upstream2) || b == WiFi.localIP() || (uint32_t)b == 0) b = IPAddress(9, 9, 9, 9);
    upstreamIp1 = (uint32_t)a;
    upstreamIp2 = (uint32_t)b;
  }

  // Random ephemeral source port: together with the random query ID it makes
  // forging an upstream answer from outside the path impractical.
  void openUpstreamSocket() {
    upstreamUdp.stop();
    upstreamSocketOk = false;
    for (int attempt = 0; attempt < 6 && !upstreamSocketOk; attempt++) {
      upstreamPort = (uint16_t)(49152U + (esp_random() % 16000U));
      if (upstreamPort == DNS_DISCOVERY_LOCALPORT) continue;
      upstreamSocketOk = upstreamUdp.begin(upstreamPort);
    }
    lastPortRotateMs = millis();
  }

  void rotateUpstreamPortIfIdle() {
    // A socket that failed to open is retried every 5 s; a healthy one rotates every 10 min.
    uint32_t interval = upstreamSocketOk ? DNS_PORT_ROTATE_MS : 5000UL;
    if (millis() - lastPortRotateMs < interval) return;
    if (getPendingActiveCount() != 0) return; // never drop answers that are still on their way
    openUpstreamSocket();
  }

  void ensureDohTaskStarted() {
    if (dohPausedForSync) return;
    // Called from the DNS thread (supervisor) and from the sync task (unpause):
    // the mutex guarantees a single worker.
    if (dnsMutex) xSemaphoreTake(dnsMutex, portMAX_DELAY);
    if (dohTaskHandle == nullptr) {
      // 12 KB stack: TLS handshake with certificate chain validation.
      if (xTaskCreate(dohWorkerTrampoline, "DoHWorker", 12288, this, 1, &dohTaskHandle) != pdPASS) {
        dohTaskHandle = nullptr;
      }
    }
    if (dnsMutex) xSemaphoreGive(dnsMutex);
  }

#if DAUMBLOCK_DNS_TASK
  // DNS gets its own task so a slow browser, a Wi-Fi scan or a flash write in
  // the web panel can never stall name resolution for the whole house.
  void ensureDnsTaskStarted() {
    if (dnsTaskHandle != nullptr) return;
  #if CONFIG_FREERTOS_UNICORE
    xTaskCreate(dnsTaskTrampoline, "DnsTask", 10240, this, 3, &dnsTaskHandle);
  #else
    xTaskCreatePinnedToCore(dnsTaskTrampoline, "DnsTask", 10240, this, 3, &dnsTaskHandle, 1);
  #endif
  }

  static void dnsTaskTrampoline(void *param) {
    AdBlockDnsServer *self = (AdBlockDnsServer *)param;
    esp_task_wdt_add(NULL);
    while (true) {
      esp_task_wdt_reset();
      if (stateLockTake(200)) {
        self->handle();
        stateLockGive();
      }
      vTaskDelay(1);
    }
  }
#endif

  // ==========================================================================
  // Thread-safe DoH Queues (Zero concurrent WiFiUDP access!)
  // ==========================================================================
  bool enqueueDohJob(uint32_t cip, uint16_t cport, uint16_t origTxId, uint16_t qtype,
                     bool whitelisted, bool noCache, uint32_t startMs, const char *domain, uint64_t qkey,
                     uint16_t clientMaxUdp, const uint8_t *rawQuery, int queryLen) {
    if (queryLen <= 12 || queryLen > DOH_MAX_QUERY) return false;
    bool ok = false;
    // Strict DoH has no plaintext escape hatch, so it may use the whole queue.
    uint8_t limit = gConfig.strictDoh ? (uint8_t)(DOH_QUEUE_SIZE - 1) : (uint8_t)DOH_BURST_DEPTH;
    if (dnsMutex) xSemaphoreTake(dnsMutex, portMAX_DELAY);
    uint8_t depth = (uint8_t)((dohHead + DOH_QUEUE_SIZE - dohTail) % DOH_QUEUE_SIZE);
    // Burst guard: beyond `limit` queued jobs, overflow cleanly to fast UDP!
    // No worker (it exits during a list sync): never park a job nobody will take.
    if (dohTaskHandle != nullptr && depth < limit) {
      uint8_t nextHead = (uint8_t)((dohHead + 1) % DOH_QUEUE_SIZE);
      if (nextHead != dohTail) {
        DohJob &j = dohQueue[dohHead];
        j.used = true;
        j.whitelisted = whitelisted;
        j.noCache = noCache;
        j.cacheEpoch = cacheEpoch;
        j.clientIp = cip;
        j.clientPort = cport;
        j.origTxId = origTxId;
        j.qtype = qtype;
        j.clientMaxUdp = clientMaxUdp;
        j.startMs = startMs;
        j.qkey = qkey;
        safeStrCopy(j.domain, domain, sizeof(j.domain));
        j.queryLen = (uint16_t)queryLen;
        memcpy(j.queryBuf, rawQuery, queryLen);
        j.queryBuf[0] = 0; // RFC 8484: DNS ID 0 over HTTPS
        j.queryBuf[1] = 0;
        dohHead = nextHead;
        ok = true;
        xTaskNotifyGive(dohTaskHandle); // wake the worker at once (handle is valid: we hold the mutex)
      }
    }
    if (dnsMutex) xSemaphoreGive(dnsMutex);
    return ok;
  }

  bool dequeueDohJob(DohJob &out) {
    bool found = false;
    if (dnsMutex) xSemaphoreTake(dnsMutex, portMAX_DELAY);
    if (dohTail != dohHead) {
      out = dohQueue[dohTail];
      dohQueue[dohTail].used = false;
      dohTail = (uint8_t)((dohTail + 1) % DOH_QUEUE_SIZE);
      found = true;
    }
    if (dnsMutex) xSemaphoreGive(dnsMutex);
    return found;
  }

  // failCode 0: `buf` is the answer. Otherwise `buf` is the original query,
  // handed back so the DNS thread can fall back (or refuse, in strict mode).
  void pushDohReply(const DohJob &job, const uint8_t *buf, uint16_t len, uint8_t failCode) {
    // The DNS thread drains this ring every pass; wait briefly for room rather
    // than throwing a finished answer away.
    for (int wait = 0; wait < 100; wait++) {
      if (dnsMutex) xSemaphoreTake(dnsMutex, portMAX_DELAY);
      bool full = ((uint8_t)((dohReplyHead + 1) % DOH_QUEUE_SIZE) == dohReplyTail);
      if (dnsMutex) xSemaphoreGive(dnsMutex);
      if (!full) break;
      vTaskDelay(pdMS_TO_TICKS(2));
    }
    if (dnsMutex) xSemaphoreTake(dnsMutex, portMAX_DELAY);
    uint8_t nextHead = (uint8_t)((dohReplyHead + 1) % DOH_QUEUE_SIZE);
    if (nextHead != dohReplyTail) {
      DohReply &r = dohReplyQueue[dohReplyHead];
      r.failCode = failCode;
      r.whitelisted = job.whitelisted;
      r.noCache = job.noCache;
      r.cacheEpoch = job.cacheEpoch;
      r.clientIp = job.clientIp;
      r.clientPort = job.clientPort;
      r.origTxId = job.origTxId;
      r.qtype = job.qtype;
      r.clientMaxUdp = job.clientMaxUdp;
      r.startMs = job.startMs;
      r.qkey = job.qkey;
      safeStrCopy(r.domain, job.domain, sizeof(r.domain));
      r.len = (len <= DOH_MAX_PKT) ? len : DOH_MAX_PKT;
      if (buf && r.len > 0) memcpy(r.buf, buf, r.len);
      dohReplyHead = nextHead;
    }
    if (dnsMutex) xSemaphoreGive(dnsMutex);
  }

  void sendServFail(uint8_t *query, int len, uint32_t cip, uint16_t cport, uint16_t origTxId) {
    int qEnd = dnsQuestionEnd(query, len);
    if (qEnd < 0) return;
    query[0] = (uint8_t)(origTxId >> 8);
    query[1] = (uint8_t)(origTxId & 0xFF);
    query[2] = (uint8_t)(0x80 | (query[2] & 0x79)); // QR=1, keep opcode + RD
    query[3] = 0x82;                                // RA=1, RCODE=2 (SERVFAIL)
    query[6] = query[7] = query[8] = query[9] = query[10] = query[11] = 0;
    clientUdp.beginPacket(IPAddress(cip), cport);
    clientUdp.write(query, qEnd);
    clientUdp.endPacket();
  }

  void drainDohReplies() {
    static DohReply r; // only the DNS thread runs this; keeps ~900 B off its stack
    for (int iter = 0; iter < 6; iter++) {
      bool has = false;
      if (dnsMutex) xSemaphoreTake(dnsMutex, portMAX_DELAY);
      if (dohReplyTail != dohReplyHead) {
        r = dohReplyQueue[dohReplyTail];
        dohReplyTail = (uint8_t)((dohReplyTail + 1) % DOH_QUEUE_SIZE);
        has = true;
      }
      if (dnsMutex) xSemaphoreGive(dnsMutex);
      if (!has) break;

      if (r.failCode != 0) {
        if (gConfig.strictDoh && gConfig.upstreamMode == 0) {
          // Strict DoH: never leak the question in clear text. Tell the client it failed.
          gStats.metrics.strictDropped++;
          sendServFail(r.buf, r.len, r.clientIp, r.clientPort, r.origTxId);
          continue;
        }
        // Transparent failover to fast UDP upstream so the client NEVER loses internet!
        if (gConfig.upstreamMode == 0) gStats.metrics.plaintextFallback++;
        forwardQueryViaUdp(r.clientIp, r.clientPort, r.origTxId, r.qtype,
                           r.whitelisted, r.noCache || r.cacheEpoch != cacheEpoch,
                           r.startMs, r.domain, r.qkey, r.buf, r.len);
      } else if (r.len >= 12) {
        if (!r.noCache && r.cacheEpoch == cacheEpoch) storeInCache(r.qkey, r.buf, r.len);
        int outLen = r.len;
        if (outLen > (int)r.clientMaxUdp) {
          // Bigger than the client can take over UDP: send a proper truncated answer.
          outLen = dnsMakeTruncated(r.buf, r.len);
          gStats.metrics.truncatedReplies++;
          if (outLen <= 0) continue;
        }
        r.buf[0] = (uint8_t)(r.origTxId >> 8);
        r.buf[1] = (uint8_t)(r.origTxId & 0xFF);
        clientUdp.beginPacket(IPAddress(r.clientIp), r.clientPort);
        clientUdp.write(r.buf, outLen);
        clientUdp.endPacket();

        uint16_t lat = (uint16_t)min((uint32_t)65535UL, millis() - r.startMs);
        gStats.recordQuery(r.domain, r.clientIp, r.qtype,
                           r.whitelisted ? QS_WHITELISTED : QS_ALLOWED, lat, LP_DOH);
      }
    }
  }

  static void dohWorkerTrampoline(void *param) {
    AdBlockDnsServer *self = (AdBlockDnsServer *)param;
    self->runDohWorkerLoop();
  }

  int readHttpLine(WiFiClientSecure &cli, char *buf, size_t maxLen, uint32_t timeoutMs) {
    size_t pos = 0;
    uint32_t start = millis();
    while ((millis() - start) < timeoutMs) {
      if (cli.available()) {
        int c = cli.read();
        if (c < 0) break;
        if (c == '\n') {
          if (pos > 0 && buf[pos - 1] == '\r') pos--;
          buf[pos] = '\0';
          return (int)pos;
        }
        if (pos + 1 < maxLen) buf[pos++] = (char)c;
      } else {
        if (!cli.connected()) break;
        vTaskDelay(1);
      }
    }
    buf[pos] = '\0';
    return -1;
  }

  int readExactBytes(WiFiClientSecure &cli, uint8_t *dst, int count, uint32_t timeoutMs) {
    int got = 0;
    uint32_t start = millis();
    while (got < count && (millis() - start) < timeoutMs) {
      int avail = cli.available();
      if (avail > 0) {
        int want = count - got;
        if (want > avail) want = avail;
        int n = cli.read(dst + got, want);
        if (n > 0) got += n;
      } else {
        if (!cli.connected()) break;
        vTaskDelay(1);
      }
    }
    return got;
  }

  // Reads and throws away `count` body bytes so the keep-alive connection stays usable.
  bool discardBytes(WiFiClientSecure &cli, int count, uint32_t timeoutMs) {
    uint8_t sink[64];
    while (count > 0) {
      int d = count > (int)sizeof(sink) ? (int)sizeof(sink) : count;
      int got = readExactBytes(cli, sink, d, timeoutMs);
      if (got <= 0) return false;
      count -= got;
    }
    return true;
  }

  int executeDohExchange(WiFiClientSecure &cli, const ParsedDohUrl &u,
                         const uint8_t *query, uint16_t queryLen,
                         uint8_t *respOut, int respMax, bool &connClose) {
    connClose = false;
    if (!cli.connected()) {
      applyTlsTrust(cli); // validates the server certificate unless the user turned it off
      // Stream::setTimeout() does not reach the TLS layer: without these two the
      // defaults are 30 s to connect and 120 s for the handshake.
      cli.setHandshakeTimeout(DOH_HANDSHAKE_TIMEOUT_S);
      uint32_t hs0 = millis();
      if (!cli.connect(u.host, u.port, DOH_CONNECT_TIMEOUT_MS)) return -1;
      uint32_t hsMs = millis() - hs0;
      gStats.metrics.dohHandshakes++;
      gStats.metrics.dohLastHandshakeMs = hsMs;
      if (hsMs > gStats.metrics.dohMaxHandshakeMs) gStats.metrics.dohMaxHandshakeMs = hsMs;
    }

    char reqHdr[320];
    int hdrLen = snprintf(reqHdr, sizeof(reqHdr),
      "POST %s HTTP/1.1\r\n"
      "Host: %s\r\n"
      "Content-Type: application/dns-message\r\n"
      "Accept: application/dns-message\r\n"
      "Content-Length: %u\r\n"
      "Connection: keep-alive\r\n\r\n",
      u.path, u.host, (unsigned)queryLen);
    if (hdrLen <= 0 || hdrLen >= (int)sizeof(reqHdr)) return -2;

    if (cli.write((const uint8_t *)reqHdr, hdrLen) != (size_t)hdrLen) return -2;
    if (cli.write(query, queryLen) != queryLen) return -2;

    char line[160];
    if (readHttpLine(cli, line, sizeof(line), 2500) < 0) return -3;
    int statusCode = 0;
    char *sp = strchr(line, ' ');
    if (sp) statusCode = atoi(sp + 1);
    if (statusCode != 200) { connClose = true; return -4; }

    int contentLen = -1;
    bool chunked = false;
    uint32_t exchangeStartMs = millis();
    int headerLines = 0;
    while (true) {
      // Endless headers must not pin the worker.
      if (++headerLines > 48 || (millis() - exchangeStartMs) > 5000UL) { connClose = true; return -5; }
      int l = readHttpLine(cli, line, sizeof(line), 2000);
      if (l < 0) return -5;
      if (l == 0) break;
      if (strncasecmp(line, "Content-Length:", 15) == 0) contentLen = atoi(line + 15);
      else if (strncasecmp(line, "Transfer-Encoding:", 18) == 0 && strcasestr(line, "chunked")) chunked = true;
      else if (strncasecmp(line, "Connection:", 11) == 0 && strcasestr(line, "close")) connClose = true;
    }

    int respLen = 0;
    if (chunked) {
      bool overflow = false;
      while (true) {
        if ((millis() - exchangeStartMs) > 6000UL) { connClose = true; return -6; }
        if (readHttpLine(cli, line, sizeof(line), 2000) < 0) return -6;
        long chunkSize = strtol(line, nullptr, 16);
        if (chunkSize <= 0) { readHttpLine(cli, line, sizeof(line), 800); break; }
        if (chunkSize > 8192) { connClose = true; return DOH_OVERSIZE; }
        int toStore = (int)chunkSize;
        if (respLen + toStore > respMax) { toStore = respMax - respLen; overflow = true; }
        if (toStore > 0) {
          int got = readExactBytes(cli, respOut + respLen, toStore, 2000);
          if (got != toStore) return -6;
          respLen += got;
        }
        int discard = (int)chunkSize - toStore;
        if (discard > 0 && !discardBytes(cli, discard, 1500)) { connClose = true; return -6; }
        readHttpLine(cli, line, sizeof(line), 800);
      }
      // A cut-off DNS message is garbage: never hand it to a client.
      if (overflow) return DOH_OVERSIZE;
    } else if (contentLen > 0) {
      if (contentLen > respMax) {
        // Too big for our buffer. Drain it so the TLS session survives (a new
        // handshake costs over a second on the C3), then let the caller fall back.
        if (contentLen > 8192 || !discardBytes(cli, contentLen, 2000)) connClose = true;
        return DOH_OVERSIZE;
      }
      respLen = readExactBytes(cli, respOut, contentLen, 2500);
      if (respLen != contentLen) return -7;
    } else {
      connClose = true;
      return -8;
    }

    return respLen;
  }

  void runDohWorkerLoop() {
    WiFiClientSecure *tls = nullptr;
    char activeUrl[160] = "";
    uint32_t lastUsedMs = 0;
    uint8_t respBuf[DOH_MAX_PKT];
    DohJob job;
    uint8_t consecutiveFailures = 0;

    while (true) {
      bool shouldClose = dohPausedForSync || dohResetRequested ||
                         (gConfig.upstreamMode != 0) ||
                         (WiFi.status() != WL_CONNECTED) ||
                         (tls && tls->connected() && (millis() - lastUsedMs > 25000UL));
      if (shouldClose && tls) {
        tls->stop();
        delete tls;
        tls = nullptr;
        dohConnected = false;
        dohTlsActive = false;
        activeUrl[0] = '\0';
      }
      if (dohResetRequested && !tls) dohResetRequested = false;

      // Exit task completely during GitHub Sync to free stack + TLS heap!
      // Drain any remaining queued jobs with failed=true for instant UDP failover.
      if (dohPausedForSync) {
        // Retire the handle first (under the mutex), so nothing new is queued,
        // then hand back whatever is still waiting.
        if (dnsMutex) xSemaphoreTake(dnsMutex, portMAX_DELAY);
        dohTaskHandle = nullptr;
        if (dnsMutex) xSemaphoreGive(dnsMutex);
        while (dequeueDohJob(job)) {
          pushDohReply(job, job.queryBuf, job.queryLen, 1);
        }
        dohTlsActive = false;
        vTaskDelete(nullptr);
        return;
      }

      if (gConfig.upstreamMode != 0 || WiFi.status() != WL_CONNECTED) {
        dohTlsActive = false;
        // Nothing can be resolved over DoH right now: hand queued jobs back at once.
        while (dequeueDohJob(job)) {
          pushDohReply(job, job.queryBuf, job.queryLen, 1);
        }
        vTaskDelay(pdMS_TO_TICKS(50));
        continue;
      }

      if (!dequeueDohJob(job)) {
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(20)); // woken by enqueueDohJob()
        continue;
      }

      if ((millis() - job.startMs) > 2500UL) {
        // Too old in DoH queue -> fail over to fast UDP!
        pushDohReply(job, job.queryBuf, job.queryLen, 1);
        continue;
      }

      // Copy the URLs: the web panel may rewrite gConfig while we are connecting.
      char urlCopy[2][160];
      safeStrCopy(urlCopy[0], gConfig.dohUrl1, sizeof(urlCopy[0]));
      safeStrCopy(urlCopy[1], gConfig.dohUrl2, sizeof(urlCopy[1]));
      int respLen = -1;
      bool oversize = false;

      for (int attempt = 0; attempt < 2 && !oversize; attempt++) {
        const char *targetUrl = urlCopy[attempt];
        if (targetUrl[0] == '\0') continue;
        // A query must not sit here longer than a client is willing to wait.
        if ((millis() - job.startMs) > DOH_JOB_DEADLINE_MS) break;
        ParsedDohUrl parsed;
        if (!parseDohUrl(targetUrl, parsed)) continue;

        if (!tls) {
          tls = new WiFiClientSecure();
          if (tls) dohTlsActive = true;
        }
        if (!tls) break;

        if (strcmp(activeUrl, targetUrl) != 0) {
          tls->stop();
          safeStrCopy(activeUrl, targetUrl, sizeof(activeUrl));
        }

        bool connClose = false;
        respLen = executeDohExchange(*tls, parsed, job.queryBuf, job.queryLen, respBuf, DOH_MAX_PKT, connClose);
        if (respLen < 12 && respLen != DOH_OVERSIZE && (millis() - job.startMs) <= DOH_JOB_DEADLINE_MS) {
          // Stale keep-alive socket is the usual cause: one clean retry on a new connection.
          tls->stop();
          respLen = executeDohExchange(*tls, parsed, job.queryBuf, job.queryLen, respBuf, DOH_MAX_PKT, connClose);
        }
        if (respLen == DOH_OVERSIZE) oversize = true; // the other server would answer the same size

        // The answer must be for exactly the question we asked.
        if (respLen >= 12 && !dnsResponseMatchesQuery(respBuf, respLen, job.queryBuf, job.queryLen)) {
          respLen = DOH_MISMATCH;
          connClose = true;
        }

        if (connClose) { tls->stop(); dohConnected = false; }
        else if (respLen >= 12 || oversize) { dohConnected = true; lastUsedMs = millis(); }

        if (respLen >= 12) break;
      }

      if (respLen >= 12) {
        gStats.metrics.dohOk++;
        consecutiveFailures = 0;
        dohBreakerUntilMs = 0;
        dohFailing = false;
        pushDohReply(job, respBuf, (uint16_t)respLen, 0);
      } else {
        if (oversize) {
          gStats.metrics.dohOversize++;
        } else {
          gStats.metrics.dohFail++;
          dohFailing = true;
          // Circuit breaker: when the DoH servers are unreachable, stop feeding them
          // queries for a while so clients fall back at once instead of timing out.
          if (++consecutiveFailures >= 2) {
            consecutiveFailures = 0;
            uint32_t until = millis() + (gConfig.strictDoh ? DOH_BREAKER_STRICT_MS : DOH_BREAKER_MS);
            dohBreakerUntilMs = until ? until : 1;
            gStats.metrics.dohBreakerTrips++;
          }
        }
        // NEVER silently drop! Hand back to the DNS thread for the fallback decision
        pushDohReply(job, job.queryBuf, job.queryLen, oversize ? 2 : 1);
      }
      vTaskDelay(1);
    }
  }

  // ==========================================================================
  // Automatic LAN Device Name Discovery (NetBIOS NBSTAT + Router PTR + mDNS PTR)
  // ==========================================================================
  void sendNetbiosProbe(const IPAddress &targetIp) {
    static const uint8_t nbstat[50] = {
      0xA5, 0x5A, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
      0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
      0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00,
      0x00, 0x21, 0x00, 0x01
    };
    discoveryUdp.beginPacket(targetIp, 137);
    discoveryUdp.write(nbstat, sizeof(nbstat));
    discoveryUdp.endPacket();
  }

  void sendReversePtrProbe(const IPAddress &targetIp, const IPAddress &dnsTarget, uint16_t port) {
    char revName[48];
    snprintf(revName, sizeof(revName), "%u.%u.%u.%u.in-addr.arpa",
             targetIp[3], targetIp[2], targetIp[1], targetIp[0]);

    uint8_t q[96];
    memset(q, 0, sizeof(q));
    uint16_t tx = ++discoveryTxId;
    q[0] = (uint8_t)(tx >> 8);
    q[1] = (uint8_t)(tx & 0xFF);
    q[2] = 0x01;
    q[5] = 0x01;

    int pos = 12;
    const char *p = revName;
    while (*p && pos < 80) {
      const char *dot = strchr(p, '.');
      size_t l = dot ? (size_t)(dot - p) : strlen(p);
      q[pos++] = (uint8_t)l;
      memcpy(q + pos, p, l);
      pos += (int)l;
      if (!dot) break;
      p = dot + 1;
    }
    q[pos++] = 0x00;
    q[pos++] = 0x00; q[pos++] = 0x0C;
    q[pos++] = 0x00; q[pos++] = 0x01;

    uint8_t slot = (uint8_t)(tx & 3);
    pendingProbeTx[slot] = tx;
    pendingProbeIp[slot] = (uint32_t)targetIp;

    discoveryUdp.beginPacket(dnsTarget, port);
    discoveryUdp.write(q, pos);
    discoveryUdp.endPacket();
  }

  bool decodeDnsName(const uint8_t *buf, int len, int offset, char *out, size_t outMax) {
    size_t outPos = 0;
    int pos = offset;
    int jumps = 0;
    bool first = true;
    while (pos < len && jumps < 8) {
      uint8_t l = buf[pos];
      if (l == 0) break;
      if ((l & 0xC0) == 0xC0) {
        if (pos + 1 >= len) return false;
        pos = ((l & 0x3F) << 8) | buf[pos + 1];
        jumps++;
        continue;
      }
      pos++;
      if (pos + l > len) return false;
      if (!first && outPos + 1 < outMax) out[outPos++] = '.';
      first = false;
      for (uint8_t i = 0; i < l && outPos + 1 < outMax; i++) out[outPos++] = (char)buf[pos++];
    }
    out[outPos] = '\0';
    return outPos > 0;
  }

  bool wasRecentlyProbed(uint32_t ip) const {
    uint32_t now = millis();
    for (int i = 0; i < 4; i++) {
      if (recentProbeIp[i] == ip && recentProbeMs[i] != 0 && (now - recentProbeMs[i]) < 15000UL) return true;
    }
    return false;
  }

  void handleDeviceDiscovery() {
    for (int iter = 0; iter < 4; iter++) {
      uint8_t buf[300];
      uint32_t srcRaw = 0;
      uint16_t srcPort = 0;
      int len = discoveryUdp.recv(buf, sizeof(buf), srcRaw, srcPort);
      if (len < 0) break;
      IPAddress srcIp(srcRaw);

      // NetBIOS and mDNS answers are accepted only from a device we probed in the
      // last 15 s. Unsolicited ones let any device rename itself over and over,
      // and every rename used to be a flash write.
      bool solicited = wasRecentlyProbed(srcRaw);
      if (srcPort == 137 && solicited && len >= 75 && buf[0] == 0xA5 && buf[1] == 0x5A) {
        uint8_t numNames = buf[56];
        if (numNames > 0 && 57 + 18 <= len) {
          for (uint8_t k = 0; k < numNames && (57 + (k + 1) * 18) <= len; k++) {
            const uint8_t *entry = buf + 57 + k * 18;
            uint8_t suffix = entry[15];
            uint16_t flags = ((uint16_t)entry[16] << 8) | entry[17];
            bool isGroup = (flags & 0x8000) != 0;
            if (!isGroup && (suffix == 0x00 || suffix == 0x20)) {
              char nbName[16];
              memcpy(nbName, entry, 15);
              nbName[15] = '\0';
              int end = 14;
              while (end >= 0 && nbName[end] == ' ') nbName[end--] = '\0';
              if (nbName[0] != '\0') { gStats.setDiscoveredClientName((uint32_t)srcIp, nbName); break; }
            }
          }
        }
      } else if (((srcPort == 5353 && solicited) || (srcPort == 53 && srcIp == WiFi.gatewayIP())) && len > 20) {
        uint16_t tx = ((uint16_t)buf[0] << 8) | buf[1];
        uint16_t qd = ((uint16_t)buf[4] << 8) | buf[5];
        uint16_t an = ((uint16_t)buf[6] << 8) | buf[7];
        if (an == 0) continue;

        uint32_t mappedIp = (srcPort == 5353) ? (uint32_t)srcIp : 0;
        if (mappedIp == 0) {
          for (int s = 0; s < 4; s++) {
            if (pendingProbeTx[s] == tx) { mappedIp = pendingProbeIp[s]; break; }
          }
        }
        if (mappedIp == 0) continue;

        int pos = 12;
        for (uint16_t q = 0; q < qd && pos < len; q++) {
          while (pos < len) {
            uint8_t l = buf[pos];
            if (l == 0) { pos++; break; }
            if ((l & 0xC0) == 0xC0) { pos += 2; break; }
            pos += l + 1;
          }
          pos += 4;
        }
        for (uint16_t a = 0; a < an && pos < len; a++) {
          while (pos < len) {
            uint8_t l = buf[pos];
            if (l == 0) { pos++; break; }
            if ((l & 0xC0) == 0xC0) { pos += 2; break; }
            pos += l + 1;
          }
          if (pos + 10 > len) break;
          uint16_t rtype = ((uint16_t)buf[pos] << 8) | buf[pos + 1];
          uint16_t rdlen = ((uint16_t)buf[pos + 8] << 8) | buf[pos + 9];
          pos += 10;
          if (rtype == 12 && pos < len) {
            char host[48];
            if (decodeDnsName(buf, len, pos, host, sizeof(host))) {
              gStats.setDiscoveredClientName(mappedIp, host);
              break;
            }
          }
          pos += rdlen;
        }
      }
    }

    uint32_t now = millis();
    if (now - lastProbeMs >= 2500UL && WiFi.status() == WL_CONNECTED) {
      lastProbeMs = now;
      uint32_t nextIpRaw = gStats.popNextClientToProbe();
      if (nextIpRaw != 0) {
        IPAddress targetIp(nextIpRaw);
        recentProbeIp[recentProbeIdx] = nextIpRaw;
        recentProbeMs[recentProbeIdx] = now ? now : 1;
        recentProbeIdx = (uint8_t)((recentProbeIdx + 1) & 3);
        sendNetbiosProbe(targetIp);
        IPAddress gw = WiFi.gatewayIP();
        if ((uint32_t)gw != 0) sendReversePtrProbe(targetIp, gw, 53);
        sendReversePtrProbe(targetIp, targetIp, 5353);
      }
    }
  }

  // ==========================================================================
  // DNS Packet Parsing, Replies & Cache (DNS thread only!)
  // ==========================================================================
  bool parseQuestion(const uint8_t *buf, int len, char *domainOut, size_t domainMax,
                     uint16_t &qtype, uint16_t &qclass, int &qEndOffset) {
    if (len < 17) return false;
    uint16_t qdCount = ((uint16_t)buf[4] << 8) | buf[5];
    if (qdCount == 0) return false;

    int pos = 12;
    size_t outPos = 0;
    bool firstLabel = true;

    while (pos < len) {
      uint8_t labelLen = buf[pos++];
      if (labelLen == 0) break;
      if ((labelLen & 0xC0) != 0) return false;
      if (labelLen > 63 || pos + labelLen > len) return false;

      if (!firstLabel) {
        if (outPos + 1 >= domainMax) return false;
        domainOut[outPos++] = '.';
      }
      firstLabel = false;

      for (uint8_t i = 0; i < labelLen; i++) {
        char c = (char)buf[pos++];
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        if (outPos + 1 < domainMax) domainOut[outPos++] = c;
      }
    }
    domainOut[outPos] = '\0';

    if (pos + 4 > len) return false;
    qtype  = ((uint16_t)buf[pos] << 8) | buf[pos + 1];
    qclass = ((uint16_t)buf[pos + 2] << 8) | buf[pos + 3];
    qEndOffset = pos + 4;
    return outPos > 0;
  }

  void sendCaptiveReply(const IPAddress &cip, uint16_t cport, int qEndOffset, uint16_t qtype) {
    pktBuf[2] = 0x81; pktBuf[3] = 0x80;
    pktBuf[4] = 0x00; pktBuf[5] = 0x01;
    pktBuf[8] = 0x00; pktBuf[9] = 0x00;
    pktBuf[10] = 0x00; pktBuf[11] = 0x00;

    int respLen = qEndOffset;
    if (qtype == 1 && respLen + 16 <= DNS_MAX_PACKET) {
      pktBuf[6] = 0x00; pktBuf[7] = 0x01;
      pktBuf[respLen++] = 0xC0; pktBuf[respLen++] = 0x0C;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x01;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x01;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x00;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x1E;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x04;
      pktBuf[respLen++] = captiveIp[0]; pktBuf[respLen++] = captiveIp[1];
      pktBuf[respLen++] = captiveIp[2]; pktBuf[respLen++] = captiveIp[3];
    } else {
      pktBuf[6] = 0x00; pktBuf[7] = 0x00;
    }

    clientUdp.beginPacket(cip, cport);
    clientUdp.write(pktBuf, respLen);
    clientUdp.endPacket();
  }

  void sendBlockedReply(const IPAddress &cip, uint16_t cport, int qEndOffset, uint16_t qtype) {
    pktBuf[2] = 0x81;
    pktBuf[4] = 0x00; pktBuf[5] = 0x01;
    pktBuf[8] = 0x00; pktBuf[9] = 0x00;
    pktBuf[10] = 0x00; pktBuf[11] = 0x00;

    int respLen = qEndOffset;
    if (gConfig.blockMode == 1) {
      pktBuf[3] = 0x83; // NXDOMAIN
      pktBuf[6] = 0x00; pktBuf[7] = 0x00;
    } else {
      pktBuf[3] = 0x80; // 0.0.0.0 / :: / NODATA
      if (qtype == 1 && respLen + 16 <= DNS_MAX_PACKET) {
        pktBuf[6] = 0x00; pktBuf[7] = 0x01;
        pktBuf[respLen++] = 0xC0; pktBuf[respLen++] = 0x0C;
        pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x01;
        pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x01;
        pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x00;
        pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x1E;
        pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x04;
        pktBuf[respLen++] = 0; pktBuf[respLen++] = 0;
        pktBuf[respLen++] = 0; pktBuf[respLen++] = 0;
      } else if (qtype == 28 && gConfig.blockIPv6Ads && respLen + 28 <= DNS_MAX_PACKET) {
        pktBuf[6] = 0x00; pktBuf[7] = 0x01;
        pktBuf[respLen++] = 0xC0; pktBuf[respLen++] = 0x0C;
        pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x1C;
        pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x01;
        pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x00;
        pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x1E;
        pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x10;
        for (int i = 0; i < 16; i++) pktBuf[respLen++] = 0;
      } else {
        pktBuf[6] = 0x00; pktBuf[7] = 0x00;
      }
    }

    clientUdp.beginPacket(cip, cport);
    clientUdp.write(pktBuf, respLen);
    clientUdp.endPacket();
  }

  uint64_t makeCacheKey(const char *domain, uint16_t qtype) const {
    return fnv1a64(domain) ^ ((uint64_t)qtype * 0x9E3779B97F4A7C15ULL);
  }

  // `query` is the client's packet: a cached answer is only served when its
  // question section is byte-for-byte the one being asked (no hash collisions).
  bool tryServeFromCache(uint64_t key, const uint8_t *query, int queryLen, uint16_t origTxId,
                         const IPAddress &cip, uint16_t cport) {
    if (!gConfig.cacheEnabled) return false;
    uint32_t now = millis();

    for (int i = 0; i < DNS_CACHE_SLOTS; i++) {
      if (cache[i].valid && cache[i].key == key) {
        if ((int32_t)(cache[i].expiresMs - now) > 0) {
          if (!dnsResponseMatchesQuery(cache[i].payload, cache[i].len, query, queryLen)) continue;
          cache[i].lastUsedMs = now;
          cache[i].payload[0] = (uint8_t)(origTxId >> 8);
          cache[i].payload[1] = (uint8_t)(origTxId & 0xFF);
          clientUdp.beginPacket(cip, cport);
          clientUdp.write(cache[i].payload, cache[i].len);
          clientUdp.endPacket();
          gStats.metrics.cacheHit++;
          return true;
        } else {
          cache[i].valid = false;
        }
      }
    }
    gStats.metrics.cacheMiss++;
    return false;
  }

  uint32_t extractMinTtl(const uint8_t *buf, int len) const {
    if (len < 12) return 60;
    uint16_t qd = ((uint16_t)buf[4] << 8) | buf[5];
    uint16_t an = ((uint16_t)buf[6] << 8) | buf[7];
    if (an == 0) return 30;

    int pos = 12;
    for (uint16_t q = 0; q < qd && pos < len; q++) {
      while (pos < len) {
        uint8_t l = buf[pos];
        if (l == 0) { pos++; break; }
        if ((l & 0xC0) == 0xC0) { pos += 2; break; }
        pos += l + 1;
      }
      pos += 4;
    }

    uint32_t minTtl = 300;
    bool found = false;
    for (uint16_t a = 0; a < an && pos < len; a++) {
      while (pos < len) {
        uint8_t l = buf[pos];
        if (l == 0) { pos++; break; }
        if ((l & 0xC0) == 0xC0) { pos += 2; break; }
        pos += l + 1;
      }
      if (pos + 10 > len) break;
      uint32_t ttl = ((uint32_t)buf[pos + 4] << 24) |
                     ((uint32_t)buf[pos + 5] << 16) |
                     ((uint32_t)buf[pos + 6] << 8) |
                     (uint32_t)buf[pos + 7];
      uint16_t rdlen = ((uint16_t)buf[pos + 8] << 8) | buf[pos + 9];
      if (!found || ttl < minTtl) { minTtl = ttl; found = true; }
      pos += 10 + rdlen;
    }
    if (!found) return 60;
    if (minTtl < 30) minTtl = 30;
    if (minTtl > 1800) minTtl = 1800;
    return minTtl;
  }

  void storeInCache(uint64_t key, const uint8_t *resp, int len) {
    if (!gConfig.cacheEnabled || len <= 12 || len > DNS_CACHE_MAX_LEN) return;
    uint8_t rcode = resp[3] & 0x0F;
    bool truncated = (resp[2] & 0x02) != 0;
    uint16_t anCount = ((uint16_t)resp[6] << 8) | resp[7];
    if (truncated || (rcode != 0 && rcode != 3)) return;

    uint32_t now = millis();
    // "No such name" / "no record of this type" are kept for 30 s only. Every
    // modern client asks A + AAAA + HTTPS for each name, and for most sites two
    // of the three come back empty: without this they all went upstream again.
    bool negative = (rcode == 3 || anCount == 0);
    uint32_t ttlSec = negative ? 30UL : extractMinTtl(resp, len);

    int target = 0;
    bool reusingLive = true;
    uint32_t oldestUse = UINT32_MAX;
    for (int i = 0; i < DNS_CACHE_SLOTS; i++) {
      if (cache[i].valid && cache[i].key == key) { target = i; reusingLive = false; break; }
      if (!cache[i].valid || (int32_t)(cache[i].expiresMs - now) <= 0) { target = i; reusingLive = false; break; }
      if (cache[i].lastUsedMs < oldestUse) { oldestUse = cache[i].lastUsedMs; target = i; }
    }
    if (reusingLive) gStats.metrics.cacheEvict++;
    gStats.metrics.cacheStore++;
    cache[target].valid = true;
    cache[target].key = key;
    cache[target].expiresMs = now + (ttlSec * 1000UL);
    cache[target].lastUsedMs = now;
    cache[target].len = (uint16_t)len;
    memcpy(cache[target].payload, resp, len);
  }

  // Parental Control DNS Rewrites: YouTube Restricted Mode & SafeSearch
  bool getSafeRedirectIp(const char *domain, IPAddress &outIp) const {
    if (gConfig.youtubeRestrictMode > 0) {
      if (strcmp(domain, "youtube.com") == 0 ||
          strcmp(domain, "www.youtube.com") == 0 ||
          strcmp(domain, "m.youtube.com") == 0 ||
          strcmp(domain, "music.youtube.com") == 0 ||
          strcmp(domain, "youtubei.googleapis.com") == 0 ||
          strcmp(domain, "youtube.googleapis.com") == 0 ||
          strcmp(domain, "youtube-nocookie.com") == 0 ||
          strcmp(domain, "www.youtube-nocookie.com") == 0) {
        outIp = (gConfig.youtubeRestrictMode == 2) ? IPAddress(216, 239, 38, 120) : IPAddress(216, 239, 38, 119);
        return true;
      }
    }
    if (gConfig.safeSearchEnabled) {
      if (strcmp(domain, "www.google.com") == 0 ||
          strcmp(domain, "google.com") == 0 ||
          strcmp(domain, "www.google.com.br") == 0 ||
          strcmp(domain, "google.com.br") == 0) {
        outIp = IPAddress(216, 239, 38, 120);
        return true;
      }
      if (strcmp(domain, "www.bing.com") == 0 || strcmp(domain, "bing.com") == 0) {
        outIp = IPAddress(204, 79, 197, 220);
        return true;
      }
      if (strcmp(domain, "www.duckduckgo.com") == 0 || strcmp(domain, "duckduckgo.com") == 0) {
        outIp = IPAddress(52, 142, 124, 215);
        return true;
      }
    }
    return false;
  }

  void sendLocalDnsReply(const IPAddress &cip, uint16_t cport, int qEndOffset,
                         const LocalDnsRecord *rec) {
    // QR=1, AA=1 (Authoritative for local DNS), preserve RD, RA=1, RCODE=0 (NOERROR)
    pktBuf[2] = (uint8_t)(0x84 | (pktBuf[2] & 0x01));
    pktBuf[3] = 0x80;
    pktBuf[4] = 0x00; pktBuf[5] = 0x01;
    pktBuf[8] = 0x00; pktBuf[9] = 0x00;
    pktBuf[10] = 0x00; pktBuf[11] = 0x00;

    int respLen = qEndOffset;
    if (rec && rec->type == LOCAL_DNS_TYPE_A && respLen + 16 <= DNS_MAX_PACKET) {
      pktBuf[6] = 0x00; pktBuf[7] = 0x01;
      pktBuf[respLen++] = 0xC0; pktBuf[respLen++] = 0x0C; // Name pointer to QNAME
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x01; // TYPE A
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x01; // CLASS IN
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x00;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x3C; // TTL 60s
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x04; // RDLENGTH 4
      for (int i = 0; i < 4; i++) pktBuf[respLen++] = rec->ip[i];
    } else if (rec && rec->type == LOCAL_DNS_TYPE_AAAA && respLen + 28 <= DNS_MAX_PACKET) {
      pktBuf[6] = 0x00; pktBuf[7] = 0x01;
      pktBuf[respLen++] = 0xC0; pktBuf[respLen++] = 0x0C; // Name pointer to QNAME
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x1C; // TYPE AAAA
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x01; // CLASS IN
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x00;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x3C; // TTL 60s
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x10; // RDLENGTH 16
      for (int i = 0; i < 16; i++) pktBuf[respLen++] = rec->ip[i];
    } else {
      pktBuf[6] = 0x00; pktBuf[7] = 0x00; // NODATA
    }

    clientUdp.beginPacket(cip, cport);
    clientUdp.write(pktBuf, respLen);
    clientUdp.endPacket();
  }

  void sendSafeRedirectReply(const IPAddress &cip, uint16_t cport, int qEndOffset,
                             uint16_t qtype, const IPAddress &targetIp) {
    pktBuf[2] = 0x81; pktBuf[3] = 0x80;
    pktBuf[4] = 0x00; pktBuf[5] = 0x01;
    pktBuf[8] = 0x00; pktBuf[9] = 0x00;
    pktBuf[10] = 0x00; pktBuf[11] = 0x00;

    int respLen = qEndOffset;
    if (qtype == 1 && respLen + 16 <= DNS_MAX_PACKET) {
      pktBuf[6] = 0x00; pktBuf[7] = 0x01;
      pktBuf[respLen++] = 0xC0; pktBuf[respLen++] = 0x0C;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x01;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x01;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x00;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x3C;
      pktBuf[respLen++] = 0x00; pktBuf[respLen++] = 0x04;
      pktBuf[respLen++] = targetIp[0]; pktBuf[respLen++] = targetIp[1];
      pktBuf[respLen++] = targetIp[2]; pktBuf[respLen++] = targetIp[3];
    } else {
      pktBuf[6] = 0x00; pktBuf[7] = 0x00;
    }

    clientUdp.beginPacket(cip, cport);
    clientUdp.write(pktBuf, respLen);
    clientUdp.endPacket();
  }

  // Unpredictable 16-bit ID, unique among the queries still waiting for an answer.
  uint16_t newUpstreamTxId() {
    for (int attempt = 0; attempt < 16; attempt++) {
      uint16_t id = (uint16_t)esp_random();
      if (id == 0) continue;
      bool clash = false;
      for (int i = 0; i < DNS_PENDING_SLOTS; i++) {
        if (pending[i].active && pending[i].upstreamTxId == id) { clash = true; break; }
      }
      if (!clash) return id;
    }
    return (uint16_t)(esp_random() | 1U);
  }

  // `rawQuery` is modified in place (EDNS size + query ID).
  void forwardQueryViaUdp(uint32_t cip, uint16_t cport, uint16_t origTxId, uint16_t qtype,
                          bool whitelisted, bool noCache, uint32_t startMs, const char *domain, uint64_t qkey,
                          uint8_t *rawQuery, int len) {
    if (len < 12 || len > DNS_MAX_PACKET) return;
    int slot = allocatePendingSlot();
    DnsPendingSlot &s = pending[slot];
    s.active = true;
    s.whitelisted = whitelisted;
    s.noCache = noCache;
    s.cacheEpoch = cacheEpoch;
    s.retriedSecondary = false;
    s.clientIp = cip;
    s.clientPort = cport;
    s.origTxId = origTxId;
    s.upstreamTxId = newUpstreamTxId();
    s.qtype = qtype;
    s.startMs = startMs;
    s.sentMs = millis(); // a query that failed over from DoH gets a full timeout of its own
    s.qkey = qkey;
    safeStrCopy(s.domain, domain, sizeof(s.domain));

    // The upstream must never answer with more than our receive buffer holds.
    dnsClampEdnsPayload(rawQuery, len, DNS_MAX_PACKET);
    rawQuery[0] = (uint8_t)(s.upstreamTxId >> 8);
    rawQuery[1] = (uint8_t)(s.upstreamTxId & 0xFF);

    if (len <= (int)sizeof(s.queryCopy)) {
      memcpy(s.queryCopy, rawQuery, len);
      s.queryLen = (uint16_t)len;
    } else {
      s.queryLen = 0;
    }

    upstreamUdp.beginPacket(IPAddress(upstreamIp1), 53);
    upstreamUdp.write(rawQuery, len);
    upstreamUdp.endPacket();
    gStats.metrics.udpSent++;
  }

  void handleClientPacket(int len, uint32_t srcIpRaw, uint16_t cport) {
    if (len > DNS_MAX_PACKET || len < 12) { gStats.metrics.dropMalformed++; return; }
    if (pktBuf[2] & 0x80) return; // a response: never answer it (reflection loops)

    IPAddress cip(srcIpRaw);

    // Cybersecurity: reject non-LAN source IPs (prevents DNS amplification abuse)
    if (!captivePortalMode && !isPrivateLanIp(cip)) { gStats.metrics.dropNonLan++; return; }

    uint16_t origTxId = ((uint16_t)pktBuf[0] << 8) | pktBuf[1];

    char domain[256];
    uint16_t qtype = 0, qclass = 0;
    int qEndOffset = 0;
    if (!parseQuestion(pktBuf, len, domain, sizeof(domain), qtype, qclass, qEndOffset)) {
      gStats.metrics.dropMalformed++;
      return;
    }
    // The name ends up in logs and in the web panel: keep only harmless printable ASCII.
    sanitizeNetworkText(domain, false);

    if (captivePortalMode) {
      sendCaptiveReply(cip, cport, qEndOffset, qtype);
      return;
    }

    uint32_t t0 = millis();
    uint32_t us0 = micros();
    uint32_t clientIpRaw = (uint32_t)cip;
    // Clamped to what our own reply path can carry.
    uint16_t clientMaxUdp = dnsClientMaxUdp(pktBuf, len, DNS_MAX_PACKET);

    char localFqdn[48];
    snprintf(localFqdn, sizeof(localFqdn), "%s.local", gConfig.hostname);
    if (strcmp(domain, localFqdn) == 0 || strcmp(domain, gConfig.hostname) == 0) {
      IPAddress saved = captiveIp;
      captiveIp = WiFi.localIP();
      sendCaptiveReply(cip, cport, qEndOffset, qtype);
      captiveIp = saved;
      recordLocal(domain, clientIpRaw, qtype, QS_ALLOWED, t0, us0);
      return;
    }

    // Custom Local DNS Records (active even when adblock filter is paused/off)
    if (qclass == 1 || qclass == 255) {
      LocalDnsRecord localRec;
      LocalDnsMatchResult lres = gLocalDns.resolve(domain, qtype, localRec);
      if (lres == LDNS_MATCH_RECORD) {
        sendLocalDnsReply(cip, cport, qEndOffset, &localRec);
        recordLocal(domain, clientIpRaw, qtype, QS_LOCAL_DNS, t0, us0);
        return;
      } else if (lres == LDNS_MATCH_NODATA) {
        sendLocalDnsReply(cip, cport, qEndOffset, nullptr);
        recordLocal(domain, clientIpRaw, qtype, QS_LOCAL_DNS, t0, us0);
        return;
      }
    }

    // Only filter when protection is active (when paused/off, pass straight through!)
    // Step 1: rules that live in RAM (allow / deny / categories / apps / bedtime / native).
    bool protActive = isProtectionActiveNow();
    uint8_t matchResult = protActive ? gHashEngine.checkRamRules(domain) : (uint8_t)QS_ALLOWED;

    if (isBlockedStatus(matchResult)) {
      sendBlockedReply(cip, cport, qEndOffset, qtype);
      blockedPulseFlag = true;
      recordLocal(domain, clientIpRaw, qtype, matchResult, t0, us0);
      return;
    }

    if (protActive && matchResult != QS_WHITELISTED) {
      IPAddress safeIp;
      if (getSafeRedirectIp(domain, safeIp)) {
        sendSafeRedirectReply(cip, cport, qEndOffset, qtype, safeIp);
        recordLocal(domain, clientIpRaw, qtype, QS_SAFE_REDIRECT, t0, us0);
        return;
      }
    }

    // Step 2: the answer cache. Only answers of allowed names are ever stored and
    // the cache is cleared whenever rules, lists or the protection state change,
    // so a hit skips the flash lookup below.
    uint64_t qkey = makeCacheKey(domain, qtype);
    if (tryServeFromCache(qkey, pktBuf, len, origTxId, cip, cport)) {
      gStats.recordLocalDecisionUs(micros() - us0);
      gStats.recordQuery(domain, clientIpRaw, qtype, QS_CACHED, (uint16_t)(millis() - t0), LP_CACHE);
      return;
    }

    // Step 3: the big blocklist (Bloom filter in RAM + sorted hashes on flash).
    bool noCache = false;
    if (protActive && matchResult != QS_WHITELISTED) {
      // `noCache` comes back true when the flash could not be read just now: the
      // name passes this once, but its answer must not be cached as "allowed".
      uint8_t storeResult = gHashEngine.checkBlocklistStore(domain, &noCache);
      if (isBlockedStatus(storeResult)) {
        sendBlockedReply(cip, cport, qEndOffset, qtype);
        blockedPulseFlag = true;
        recordLocal(domain, clientIpRaw, qtype, storeResult, t0, us0);
        return;
      }
    }
    gStats.recordLocalDecisionUs(micros() - us0);

    // Encrypted DoH (with automatic overflow to fast UDP during bursts or pause!)
    bool whitelisted = (matchResult == QS_WHITELISTED);
    if (gConfig.upstreamMode == 0 && gConfig.dohUrl1[0] != '\0') {
      bool usable = isDohUsable();
      if (usable && enqueueDohJob(clientIpRaw, cport, origTxId, qtype, whitelisted, noCache, t0, domain, qkey,
                                  clientMaxUdp, pktBuf, len)) {
        return;
      }
      if (usable && len <= DOH_MAX_QUERY) gStats.metrics.dohQueueFull++;
      if (gConfig.strictDoh) {
        // No plaintext allowed.
        gStats.metrics.strictDropped++;
        if (usable && len <= DOH_MAX_QUERY) return; // queue momentarily full: stay silent, the client retries shortly
        // DoH is down, paused for the list update, or the query is too big for it:
        // fail fast instead of making apps hang.
        sendServFail(pktBuf, len, clientIpRaw, cport, origTxId);
        return;
      }
      gStats.metrics.plaintextFallback++;
    }

    forwardQueryViaUdp(clientIpRaw, cport, origTxId, qtype, whitelisted, noCache, t0, domain, qkey, pktBuf, len);
  }

  void recordLocal(const char *domain, uint32_t clientIpRaw, uint16_t qtype, uint8_t status,
                   uint32_t t0, uint32_t us0) {
    gStats.recordLocalDecisionUs(micros() - us0);
    gStats.recordQuery(domain, clientIpRaw, qtype, status, (uint16_t)(millis() - t0), LP_LOCAL);
  }

  void handleUpstreamPacket(int len, uint32_t srcRaw, uint16_t srcPort) {
    // Only our two configured resolvers, from port 53, may answer.
    if (srcPort != 53 || (srcRaw != upstreamIp1 && srcRaw != upstreamIp2)) {
      gStats.metrics.upstreamRejected++;
      return;
    }
    if (len > DNS_MAX_PACKET || len < 12 || !(pktBuf[2] & 0x80)) {
      gStats.metrics.upstreamRejected++;
      return;
    }

    uint16_t upTxId = ((uint16_t)pktBuf[0] << 8) | pktBuf[1];
    for (int i = 0; i < DNS_PENDING_SLOTS; i++) {
      if (pending[i].active && pending[i].upstreamTxId == upTxId) {
        DnsPendingSlot &s = pending[i];

        // The answer must repeat the question we sent (name + type), otherwise it
        // is a forgery or a stray packet. The slot stays open for the real answer.
        char respDomain[256];
        uint16_t rType = 0, rClass = 0;
        int rEnd = 0;
        if (!parseQuestion(pktBuf, len, respDomain, sizeof(respDomain), rType, rClass, rEnd)) {
          gStats.metrics.upstreamRejected++;
          return;
        }
        sanitizeNetworkText(respDomain, false);
        if (rType != s.qtype || makeCacheKey(respDomain, rType) != s.qkey) {
          gStats.metrics.upstreamRejected++;
          return;
        }
        // When the original query is still at hand, compare the question byte for byte
        // (one question only, same class): stricter than the hash above.
        if (s.queryLen > 0 && !dnsResponseMatchesQuery(pktBuf, len, s.queryCopy, s.queryLen)) {
          gStats.metrics.upstreamRejected++;
          return;
        }

        if (!s.noCache && s.cacheEpoch == cacheEpoch) storeInCache(s.qkey, pktBuf, len);

        pktBuf[0] = (uint8_t)(s.origTxId >> 8);
        pktBuf[1] = (uint8_t)(s.origTxId & 0xFF);
        clientUdp.beginPacket(IPAddress(s.clientIp), s.clientPort);
        clientUdp.write(pktBuf, len);
        clientUdp.endPacket();

        uint16_t lat = (uint16_t)min((uint32_t)65535UL, millis() - s.startMs);
        gStats.recordQuery(s.domain, s.clientIp, s.qtype,
                           s.whitelisted ? QS_WHITELISTED : QS_ALLOWED, lat, LP_UDP);
        s.active = false;
        return;
      }
    }
    gStats.metrics.upstreamRejected++; // unknown ID: late duplicate or forgery
  }

  void sweepPendingSlots() {
    uint32_t now = millis();

    for (int i = 0; i < DNS_PENDING_SLOTS; i++) {
      if (!pending[i].active) continue;
      uint32_t elapsed = now - pending[i].sentMs;
      if (elapsed >= DNS_TIMEOUT_MS) {
        pending[i].active = false;
        gStats.metrics.udpTimeout++;
      } else if (elapsed >= DNS_RETRY_MS && !pending[i].retriedSecondary && pending[i].queryLen > 12) {
        pending[i].retriedSecondary = true;
        upstreamUdp.beginPacket(IPAddress(upstreamIp2), 53);
        upstreamUdp.write(pending[i].queryCopy, pending[i].queryLen);
        upstreamUdp.endPacket();
        gStats.metrics.udpRetry++;
      }
    }
  }

  int allocatePendingSlot() {
    int oldestIdx = 0;
    uint32_t oldestAge = 0;
    uint32_t now = millis();
    for (int i = 0; i < DNS_PENDING_SLOTS; i++) {
      if (!pending[i].active) return i;
      uint32_t age = now - pending[i].sentMs;
      if (age >= oldestAge) { oldestAge = age; oldestIdx = i; }
    }
    gStats.metrics.udpEvicted++;
    return oldestIdx;
  }
};

extern AdBlockDnsServer gDnsServer;
