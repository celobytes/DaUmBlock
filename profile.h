#pragma once

#include <Arduino.h>

// Firmware version. docs/manifest.json must carry the same value (tools/build.sh checks).
#define DAUMBLOCK_VERSION "3.3.0"

// ============================================================================
// DaUmBlock build profiles
// ----------------------------------------------------------------------------
// LITE  ESP32-C3 / ESP32-C6 / ESP32-S2. The reference hardware of the project:
//       single core, ~400 KB RAM, 4 MB flash. Everything is sized for it.
// FULL  Classic ESP32 (WROOM-32) and ESP32-S3: dual core and more RAM, so DNS
//       runs in its own task, tables are bigger and the Bloom filter is 2x
//       larger (fewer flash lookups). Sized for boards WITHOUT PSRAM: the
//       extra tables cost about 60 KB of heap.
//
// The profile is picked from the chip. Force one with a build flag:
//   -DDAUMBLOCK_PROFILE_FULL=1   or   -DDAUMBLOCK_PROFILE_LITE=1
// Any individual value below can also be overridden with -D.
// ============================================================================
#if !defined(DAUMBLOCK_PROFILE_FULL) && !defined(DAUMBLOCK_PROFILE_LITE)
  #if defined(CONFIG_IDF_TARGET_ESP32) || defined(CONFIG_IDF_TARGET_ESP32S3)
    #define DAUMBLOCK_PROFILE_FULL 1
  #else
    #define DAUMBLOCK_PROFILE_LITE 1
  #endif
#endif

#if defined(DAUMBLOCK_PROFILE_FULL) && DAUMBLOCK_PROFILE_FULL
  #define DAUMBLOCK_PROFILE_NAME "full"
  #ifndef DAUMBLOCK_DNS_TASK
    #define DAUMBLOCK_DNS_TASK      1      // DNS in a dedicated task (never blocked by the web panel)
  #endif
  #ifndef DAUMBLOCK_PROMETHEUS
    #define DAUMBLOCK_PROMETHEUS    1      // GET /metrics in Prometheus text format
  #endif
  #ifndef DAUMBLOCK_FILTER_DURING_SYNC
    #define DAUMBLOCK_FILTER_DURING_SYNC 1 // keep blocking while lists download (small stores only: a
                                           // big store must be deleted first to make room on flash)
  #endif
  #ifndef DNS_PENDING_SLOTS
    #define DNS_PENDING_SLOTS       24
  #endif
  #ifndef DNS_CACHE_SLOTS
    #define DNS_CACHE_SLOTS         64
  #endif
  #ifndef DOH_QUEUE_SIZE
    #define DOH_QUEUE_SIZE          8
  #endif
  #ifndef DOH_BURST_DEPTH
    #define DOH_BURST_DEPTH         6
  #endif
  #ifndef QUERY_LOG_SIZE
    #define QUERY_LOG_SIZE          120
  #endif
  #ifndef BLOCKED_LOG_SIZE
    #define BLOCKED_LOG_SIZE        120
  #endif
  #ifndef MAX_KNOWN_CLIENTS
    #define MAX_KNOWN_CLIENTS       48
  #endif
  #ifndef BLOOM_BYTES
    #define BLOOM_BYTES             32768U // 2x the LITE filter: ~3x fewer flash lookups
  #endif
  #ifndef BLOOM_K
    #define BLOOM_K                 3      // best for ~3.7 bits per domain
  #endif
  #ifndef DNS_CACHE_MAX_LEN
    #define DNS_CACHE_MAX_LEN       384    // CDN answers with long CNAME chains fit
  #endif
  #ifndef BUCKET_BUF_HASHES
    #define BUCKET_BUF_HASHES       64U
  #endif
#elif defined(CONFIG_IDF_TARGET_ESP32S2)
  // ESP32-S2 has the smallest DRAM of the family: compact tables.
  #define DAUMBLOCK_PROFILE_NAME "lite-s2"
  #ifndef DNS_PENDING_SLOTS
    #define DNS_PENDING_SLOTS       8
  #endif
  #ifndef DNS_CACHE_SLOTS
    #define DNS_CACHE_SLOTS         12
  #endif
  #ifndef QUERY_LOG_SIZE
    #define QUERY_LOG_SIZE          20
  #endif
  #ifndef BLOCKED_LOG_SIZE
    #define BLOCKED_LOG_SIZE        24
  #endif
  #ifndef MAX_KNOWN_CLIENTS
    #define MAX_KNOWN_CLIENTS       16
  #endif
  #ifndef BLOOM_BYTES
    #define BLOOM_BYTES             8192U
  #endif
  #ifndef BLOOM_K
    #define BLOOM_K                 1      // under 1 bit per domain at capacity: one probe is best
  #endif
  #ifndef BUCKET_BUF_HASHES
    #define BUCKET_BUF_HASHES       32U
  #endif
#else
  #define DAUMBLOCK_PROFILE_NAME "lite"
#endif

// ---------------------------------------------------------------------------
// LITE defaults (also the fallback for anything a profile did not set)
// ---------------------------------------------------------------------------
#ifndef DAUMBLOCK_DNS_TASK
  #define DAUMBLOCK_DNS_TASK        0
#endif
#ifndef DAUMBLOCK_PROMETHEUS
  #define DAUMBLOCK_PROMETHEUS      0
#endif
#ifndef DAUMBLOCK_FILTER_DURING_SYNC
  #define DAUMBLOCK_FILTER_DURING_SYNC 0
#endif
#ifndef DNS_PENDING_SLOTS
  #define DNS_PENDING_SLOTS         12
#endif
#ifndef DNS_CACHE_SLOTS
  #define DNS_CACHE_SLOTS           32
#endif
#ifndef DOH_QUEUE_SIZE
  #define DOH_QUEUE_SIZE            4
#endif
#ifndef DOH_BURST_DEPTH
  #define DOH_BURST_DEPTH           2      // queries queued for DoH before overflowing to UDP
#endif
#ifndef QUERY_LOG_SIZE
  #define QUERY_LOG_SIZE            60
#endif
#ifndef BLOCKED_LOG_SIZE
  #define BLOCKED_LOG_SIZE          80
#endif
#ifndef MAX_KNOWN_CLIENTS
  #define MAX_KNOWN_CLIENTS         28
#endif
#ifndef BLOOM_BYTES
  #define BLOOM_BYTES               16384U
#endif
#ifndef BLOOM_K
  #define BLOOM_K                   2      // 16 KB: 43% false positives at capacity (3 probes gave 52%)
#endif
#ifndef DNS_CACHE_MAX_LEN
  #define DNS_CACHE_MAX_LEN         192
#endif
#ifndef BUCKET_BUF_HASHES
  #define BUCKET_BUF_HASHES         64U
#endif

// The web panel runs in its own task on every profile. The core's HTTP server
// blocks while it reads a request, so inside the main loop one slow (or hostile)
// browser stalled DNS and, past 30 s, tripped the watchdog into a reboot. In its
// own task it can only stall the panel. Set to 0 to serve it from loop() again.
#ifndef DAUMBLOCK_WEB_TASK
  #define DAUMBLOCK_WEB_TASK        1
#endif

// DNS wire sizes shared by every profile.
#ifndef DNS_MAX_PACKET
  #define DNS_MAX_PACKET            1232   // EDNS0 safe UDP payload (RFC 9715 / DNS flag day 2020)
#endif
#ifndef DOH_MAX_QUERY
  #define DOH_MAX_QUERY             320    // largest client query forwarded over DoH
#endif
#ifndef DOH_MAX_PKT
  #define DOH_MAX_PKT               768    // largest DoH response kept (bigger ones retry over UDP)
#endif
