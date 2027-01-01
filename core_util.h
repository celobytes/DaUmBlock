#pragma once

// ============================================================================
// DaUmBlock core utilities — pure C++ (no Arduino / ESP-IDF dependencies).
// Everything here is unit-tested on the host: see tests/host/.
// ============================================================================
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

// ============================================================================
// Strings & validators
// ============================================================================
inline void safeStrCopy(char *dst, const char *src, size_t dstSize) {
  if (!dst || dstSize == 0) return;
  if (!src) { dst[0] = '\0'; return; }
  strncpy(dst, src, dstSize - 1);
  dst[dstSize - 1] = '\0';
}

// Constant-time comparison of two NUL-terminated strings (length leak only).
inline bool constantTimeEquals(const char *a, const char *b) {
  if (!a || !b) return false;
  size_t la = strlen(a), lb = strlen(b);
  uint8_t diff = (uint8_t)(la != lb);
  size_t n = la < lb ? la : lb;
  for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0;
}

// Parses a dotted IPv4 host in any inet_aton-style form (decimal, octal 0NNN,
// hex 0xNN, 1 to 4 parts). Returns true and the address when `host` is numeric.
inline bool parseNumericIpv4Host(const char *host, uint32_t &ipOut) {
  if (!host || !*host) return false;
  uint32_t parts[4];
  int n = 0;
  const char *p = host;
  while (true) {
    if (n >= 4) return false;
    if (*p == '\0' || *p == '.') return false;
    char *end = nullptr;
    unsigned long v = strtoul(p, &end, 0);
    if (end == p) return false;
    parts[n++] = (uint32_t)v;
    if (v > 0xFFFFFFFFUL) return false;
    if (*end == '\0') break;
    if (*end != '.') return false;
    p = end + 1;
  }
  uint32_t ip = 0;
  for (int i = 0; i < n - 1; i++) {
    if (parts[i] > 255) return false;
    ip |= parts[i] << (24 - 8 * i);
  }
  uint32_t last = parts[n - 1];
  uint32_t maxLast = (n == 1) ? 0xFFFFFFFFUL : ((1UL << (8 * (5 - n))) - 1UL);
  if (last > maxLast) return false;
  ip |= last;
  ipOut = ip;
  return true;
}

// True for loopback, private, link-local, CGNAT, multicast and reserved IPv4.
inline bool isNonPublicIpv4(uint32_t ip) {
  uint8_t a = (uint8_t)(ip >> 24), b = (uint8_t)(ip >> 16), c = (uint8_t)(ip >> 8);
  if (a == 0 || a == 10 || a == 127) return true;
  if (a == 100 && b >= 64 && b <= 127) return true;   // 100.64.0.0/10 CGNAT
  if (a == 169 && b == 254) return true;              // link-local
  if (a == 172 && b >= 16 && b <= 31) return true;
  if (a == 192 && b == 168) return true;
  if (a == 192 && b == 0 && c == 0) return true;      // 192.0.0.0/24
  if (a == 198 && (b == 18 || b == 19)) return true;  // benchmarking
  if (a >= 224) return true;                          // multicast + reserved
  return false;
}

// Strict dotted quad ("192.168.1.10"): four decimal parts of 0-255, with no
// leading zeros, signs, spaces or the other inet_aton forms.
inline bool parseIpv4Strict(const char *s, uint32_t &ipOut) {
  if (!s) return false;
  uint32_t ip = 0;
  for (int part = 0; part < 4; part++) {
    if (*s < '0' || *s > '9') return false;
    if (*s == '0' && s[1] >= '0' && s[1] <= '9') return false;
    uint32_t v = 0;
    int digits = 0;
    while (*s >= '0' && *s <= '9') {
      v = v * 10 + (uint32_t)(*s - '0');
      if (++digits > 3 || v > 255) return false;
      s++;
    }
    ip = (ip << 8) | v;
    if (part < 3) {
      if (*s != '.') return false;
      s++;
    }
  }
  if (*s != '\0') return false;
  ipOut = ip;
  return true;
}

inline void formatIpv4(uint32_t ip, char *out, size_t outSize) {
  if (!out || outSize == 0) return;
  char buf[16];
  int n = 0;
  for (int shift = 24; shift >= 0; shift -= 8) {
    uint8_t v = (uint8_t)(ip >> shift);
    if (v >= 100) buf[n++] = (char)('0' + v / 100);
    if (v >= 10) buf[n++] = (char)('0' + (v / 10) % 10);
    buf[n++] = (char)('0' + v % 10);
    if (shift) buf[n++] = '.';
  }
  buf[n] = '\0';
  safeStrCopy(out, buf, outSize);
}

// A fixed address that cannot work leaves the device unreachable until a
// factory reset, so the three values are checked together before being saved.
enum StaticNetError : uint8_t {
  STATIC_NET_OK = 0,
  STATIC_NET_FORMAT,    // not three dotted quads
  STATIC_NET_MASK,      // mask not contiguous, or no room for two hosts
  STATIC_NET_RESERVED,  // network, broadcast, loopback or multicast address
  STATIC_NET_SAME,      // device and gateway share one address
  STATIC_NET_SUBNET     // device and gateway are in different subnets
};

inline StaticNetError validateStaticNetwork(const char *ipStr, const char *gwStr, const char *maskStr,
                                            uint32_t &ip, uint32_t &gw, uint32_t &mask) {
  if (!parseIpv4Strict(ipStr, ip) || !parseIpv4Strict(gwStr, gw) || !parseIpv4Strict(maskStr, mask))
    return STATIC_NET_FORMAT;
  uint32_t hostBits = ~mask;
  // Contiguous ones followed by zeros, from /1 to /30.
  if (mask == 0 || hostBits < 3 || (hostBits & (hostBits + 1)) != 0) return STATIC_NET_MASK;
  const uint32_t addrs[2] = { ip, gw };
  for (int i = 0; i < 2; i++) {
    uint8_t first = (uint8_t)(addrs[i] >> 24);
    uint32_t host = addrs[i] & hostBits;
    if (first == 0 || first == 127 || first >= 224 || host == 0 || host == hostBits) return STATIC_NET_RESERVED;
  }
  if (ip == gw) return STATIC_NET_SAME;
  if ((ip & mask) != (gw & mask)) return STATIC_NET_SUBNET;
  return STATIC_NET_OK;
}

// SSRF protection: reject local/private/loopback targets for blocklist & DoH URLs.
// Numeric hosts are decoded first, so 0177.0.0.1, 0x7f.1 or 2130706433 are caught.
inline bool isSafePublicUrl(const char *url, bool requireHttps) {
  if (!url) return false;
  const char *p = nullptr;
  if (strncmp(url, "https://", 8) == 0) p = url + 8;
  else if (!requireHttps && strncmp(url, "http://", 7) == 0) p = url + 7;
  else return false;

  // No userinfo at all: "https://good.com:x@10.0.0.1/" would otherwise hide the real host.
  for (const char *a = p; *a && *a != '/' && *a != '?' && *a != '#'; a++) {
    if (*a == '@') return false;
  }

  char host[96];
  size_t i = 0;
  while (p[i] && p[i] != '/' && p[i] != ':' && p[i] != '?' && p[i] != '#') {
    if (i >= sizeof(host) - 1) return false;
    char c = p[i];
    if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    if (c == '@' || c == ' ' || c == '\r' || c == '\n' || c == '\\' || c == '[' || c == ']' || c == '%') return false;
    host[i++] = c;
  }
  host[i] = '\0';
  while (i > 0 && host[i - 1] == '.') host[--i] = '\0';
  if (i < 3 || strchr(host, '.') == nullptr) return false;

  uint32_t ip = 0;
  if (parseNumericIpv4Host(host, ip)) return !isNonPublicIpv4(ip);

  if (strcmp(host, "localhost") == 0) return false;
  size_t hl = strlen(host);
  if (hl > 10 && strcmp(host + hl - 10, ".localhost") == 0) return false;
  return true;
}

inline bool normalizeDomain(const char *input, char *out, size_t outSize) {
  if (!input || !out || outSize < 4) return false;
  while (*input == ' ' || *input == '\t' || *input == '\r' || *input == '\n') input++;

  size_t len = 0;
  bool hasDot = false;
  while (*input && len < outSize - 1) {
    char c = *input++;
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '#' || c == '/' || c == '^' || c == '$') break;
    if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
      if (c == '.') hasDot = true;
      out[len++] = c;
    } else {
      return false;
    }
  }
  while (len > 0 && out[len - 1] == '.') len--;
  size_t start = 0;
  while (start < len && out[start] == '.') start++;
  if (start > 0) {
    memmove(out, out + start, len - start);
    len -= start;
  }
  out[len] = '\0';

  if (len < 3 || !hasDot) return false;
  if (strcmp(out, "localhost") == 0 || strcmp(out, "localhost.localdomain") == 0) return false;
  if (strcmp(out, "0.0.0.0") == 0 || strcmp(out, "127.0.0.1") == 0) return false;
  bool allDigitsAndDots = true;
  for (size_t i = 0; i < len; i++) {
    if (!((out[i] >= '0' && out[i] <= '9') || out[i] == '.')) {
      allDigitsAndDots = false;
      break;
    }
  }
  if (allDigitsAndDots) return false;
  return true;
}

// Extracts the domain from one blocklist line. Understands hosts files
// ("0.0.0.0 name"), AdGuard rules ("||name^") and plain domain lists. Returns
// false for comments, exceptions ("@@"), patterns, and rules whose modifier
// means something other than "block this name" (blocking those would be wrong).
inline bool extractBlocklistDomain(const char *line, char *out, size_t outSize) {
  while (*line == ' ' || *line == '\t') line++;
  if (*line == '\0' || *line == '#' || *line == '!' || *line == '[' || *line == '@') return false;
  if (line[0] == '|' && line[1] == '|') {
    line += 2;
    const char *q = line;
    for (; *q && *q != '^' && *q != '$' && *q != '\r' && *q != '\n'; q++) {
      if (*q == '/' || *q == '*' || *q == '?') return false;
    }
    const char *mod = strchr(q, '$');
    if (mod) {
      static const char *const notABlock[] = { "badfilter", "dnsrewrite", "denyallow", "client", "ctag", "dnstype" };
      for (size_t i = 0; i < sizeof(notABlock) / sizeof(notABlock[0]); i++) {
        if (strstr(mod, notABlock[i])) return false;
      }
    }
    return normalizeDomain(line, out, outSize);
  }
  if (strncmp(line, "0.0.0.0", 7) == 0 && (line[7] == ' ' || line[7] == '\t')) return normalizeDomain(line + 8, out, outSize);
  if (strncmp(line, "127.0.0.1", 9) == 0 && (line[9] == ' ' || line[9] == '\t')) return normalizeDomain(line + 10, out, outSize);
  if (strncmp(line, "::", 2) == 0 && (line[2] == ' ' || line[2] == '\t' || line[2] == '1')) {
    while (*line && *line != ' ' && *line != '\t') line++;
    return normalizeDomain(line, out, outSize);
  }
  return normalizeDomain(line, out, outSize);
}

// Text that came from the network (DNS names, NetBIOS / PTR device names) is
// reduced to harmless printable ASCII before it is stored, logged or shown.
// With `displayName` true (device names) spaces and well-formed UTF-8 are kept,
// so "Televisão da Sala" survives; domain names stay strictly ASCII.
inline void sanitizeNetworkText(char *s, bool displayName) {
  if (!s) return;
  while (*s) {
    unsigned char c = (unsigned char)*s;
    if (displayName && c >= 0xC2 && c <= 0xF4) {
      int extra = (c >= 0xF0) ? 3 : (c >= 0xE0) ? 2 : 1;
      bool valid = true;
      for (int k = 1; k <= extra; k++) {
        unsigned char n = (unsigned char)s[k];
        if (n < 0x80 || n > 0xBF) { valid = false; break; }
      }
      if (valid) { s += extra + 1; continue; }
    }
    bool ok = (c > 0x20 && c < 0x7F) || (displayName && c == ' ');
    if (c == '<' || c == '>' || c == '"' || c == '\'' || c == '&' || c == '`' || c == '\\') ok = false;
    if (!ok) *s = '?';
    s++;
  }
}

// ============================================================================
// Hashes
// ============================================================================
inline uint64_t fnv1a64(const char *str) {
  uint64_t h = 14695981039346656037ULL;
  while (*str) {
    h ^= (uint8_t)(*str++);
    h *= 1099511628211ULL;
  }
  return h;
}

inline uint64_t splitmix64(uint64_t x) {
  x += 0x9E3779B97F4A7C15ULL;
  x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
  x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
  return x ^ (x >> 31);
}

// ============================================================================
// SHA-256 (RFC 6234), HMAC-SHA256 and PBKDF2-HMAC-SHA256 (RFC 8018)
// ============================================================================
struct Sha256Ctx {
  uint32_t h[8];
  uint64_t totalLen;
  uint8_t buf[64];
  size_t bufLen;
};

inline void sha256Transform(uint32_t h[8], const uint8_t block[64]) {
  static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  };
#define DU_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
  uint32_t w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
           ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = DU_ROTR(w[i - 15], 7) ^ DU_ROTR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = DU_ROTR(w[i - 2], 17) ^ DU_ROTR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t S1 = DU_ROTR(e, 6) ^ DU_ROTR(e, 11) ^ DU_ROTR(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t t1 = hh + S1 + ch + K[i] + w[i];
    uint32_t S0 = DU_ROTR(a, 2) ^ DU_ROTR(a, 13) ^ DU_ROTR(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = S0 + maj;
    hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
#undef DU_ROTR
  h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

inline void sha256Init(Sha256Ctx &c) {
  static const uint32_t init[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  };
  memcpy(c.h, init, sizeof(init));
  c.totalLen = 0;
  c.bufLen = 0;
}

inline void sha256Update(Sha256Ctx &c, const uint8_t *data, size_t len) {
  c.totalLen += len;
  while (len > 0) {
    if (c.bufLen == 0 && len >= 64) {
      sha256Transform(c.h, data);
      data += 64;
      len -= 64;
      continue;
    }
    size_t take = 64 - c.bufLen;
    if (take > len) take = len;
    memcpy(c.buf + c.bufLen, data, take);
    c.bufLen += take;
    data += take;
    len -= take;
    if (c.bufLen == 64) {
      sha256Transform(c.h, c.buf);
      c.bufLen = 0;
    }
  }
}

inline void sha256Final(Sha256Ctx &c, uint8_t out[32]) {
  uint64_t bitLen = c.totalLen * 8ULL;
  uint8_t pad = 0x80;
  sha256Update(c, &pad, 1);
  uint8_t zero = 0;
  while (c.bufLen != 56) sha256Update(c, &zero, 1);
  uint8_t lenBytes[8];
  for (int i = 0; i < 8; i++) lenBytes[7 - i] = (uint8_t)(bitLen >> (i * 8));
  sha256Update(c, lenBytes, 8);
  for (int i = 0; i < 8; i++) {
    out[i * 4]     = (uint8_t)(c.h[i] >> 24);
    out[i * 4 + 1] = (uint8_t)(c.h[i] >> 16);
    out[i * 4 + 2] = (uint8_t)(c.h[i] >> 8);
    out[i * 4 + 3] = (uint8_t)(c.h[i]);
  }
}

inline void sha256Compute(const uint8_t *data, size_t len, uint8_t out[32]) {
  Sha256Ctx c;
  sha256Init(c);
  sha256Update(c, data, len);
  sha256Final(c, out);
}

// PBKDF2-HMAC-SHA256 producing one 32-byte block. The HMAC inner/outer pad
// states are computed once, so every iteration costs two SHA-256 compressions.
inline void pbkdf2HmacSha256(const uint8_t *pass, size_t passLen,
                             const uint8_t *salt, size_t saltLen,
                             uint32_t iterations, uint8_t out[32]) {
  uint8_t key[64];
  memset(key, 0, sizeof(key));
  if (passLen > 64) sha256Compute(pass, passLen, key);
  else if (passLen > 0) memcpy(key, pass, passLen);

  uint8_t pad[64];
  Sha256Ctx inner, outer;
  for (int i = 0; i < 64; i++) pad[i] = (uint8_t)(key[i] ^ 0x36);
  sha256Init(inner);
  sha256Update(inner, pad, 64);
  for (int i = 0; i < 64; i++) pad[i] = (uint8_t)(key[i] ^ 0x5c);
  sha256Init(outer);
  sha256Update(outer, pad, 64);

  static const uint8_t blockIndex[4] = { 0, 0, 0, 1 };
  uint8_t u[32], t[32];
  Sha256Ctx c = inner;
  sha256Update(c, salt, saltLen);
  sha256Update(c, blockIndex, 4);
  sha256Final(c, u);
  c = outer;
  sha256Update(c, u, 32);
  sha256Final(c, u);
  memcpy(t, u, 32);

  for (uint32_t it = 1; it < iterations; it++) {
    c = inner;
    sha256Update(c, u, 32);
    sha256Final(c, u);
    c = outer;
    sha256Update(c, u, 32);
    sha256Final(c, u);
    for (int i = 0; i < 32; i++) t[i] ^= u[i];
  }
  memcpy(out, t, 32);
  memset(key, 0, sizeof(key));
  memset(pad, 0, sizeof(pad));
}

inline void bytesToHex(const uint8_t *in, size_t len, char *outHex) {
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    outHex[i * 2]     = hex[(in[i] >> 4) & 0x0F];
    outHex[i * 2 + 1] = hex[in[i] & 0x0F];
  }
  outHex[len * 2] = '\0';
}

// ============================================================================
// DNS wire-format helpers
// ============================================================================

// Skips an encoded name starting at `pos`. Returns the offset right after it,
// or -1 when the packet is malformed.
inline int dnsSkipName(const uint8_t *buf, int len, int pos) {
  while (pos < len) {
    uint8_t l = buf[pos];
    if (l == 0) return pos + 1;
    if ((l & 0xC0) == 0xC0) return (pos + 2 <= len) ? pos + 2 : -1;
    if ((l & 0xC0) != 0) return -1;
    pos += l + 1;
  }
  return -1;
}

// Offset right after the first question (name + QTYPE + QCLASS), or -1.
inline int dnsQuestionEnd(const uint8_t *buf, int len) {
  if (len < 12) return -1;
  int pos = dnsSkipName(buf, len, 12);
  if (pos < 0 || pos + 4 > len) return -1;
  return pos + 4;
}

// True when `resp` is a response that echoes the question of `query`
// (same name, case-insensitive, same QTYPE and QCLASS). Rejects anything that
// is not an answer to exactly what was asked.
inline bool dnsResponseMatchesQuery(const uint8_t *resp, int respLen,
                                    const uint8_t *query, int queryLen) {
  if (respLen < 12 || queryLen < 12) return false;
  if (!(resp[2] & 0x80)) return false;                       // must be a response
  if ((((uint16_t)resp[4] << 8) | resp[5]) != 1) return false; // exactly one question
  int qEnd = dnsQuestionEnd(query, queryLen);
  if (qEnd < 0 || qEnd > respLen) return false;
  for (int i = 12; i < qEnd - 4; i++) {
    uint8_t a = resp[i], b = query[i];
    if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32);
    if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32);
    if (a != b) return false;
  }
  return memcmp(resp + qEnd - 4, query + qEnd - 4, 4) == 0;
}

// Offset of the OPT pseudo-record's TYPE field (EDNS0), or -1 when absent.
inline int dnsFindOpt(const uint8_t *pkt, int len) {
  if (len < 12) return -1;
  uint16_t qd = ((uint16_t)pkt[4] << 8) | pkt[5];
  uint32_t rr = (uint32_t)(((uint16_t)pkt[6] << 8) | pkt[7]) +
                (uint32_t)(((uint16_t)pkt[8] << 8) | pkt[9]) +
                (uint32_t)(((uint16_t)pkt[10] << 8) | pkt[11]);
  int pos = 12;
  for (uint16_t q = 0; q < qd; q++) {
    pos = dnsSkipName(pkt, len, pos);
    if (pos < 0 || pos + 4 > len) return -1;
    pos += 4;
  }
  for (uint32_t r = 0; r < rr; r++) {
    pos = dnsSkipName(pkt, len, pos);
    if (pos < 0 || pos + 10 > len) return -1;
    uint16_t type = ((uint16_t)pkt[pos] << 8) | pkt[pos + 1];
    uint16_t rdlen = ((uint16_t)pkt[pos + 8] << 8) | pkt[pos + 9];
    if (type == 41) return pos;
    pos += 10 + rdlen;
    if (pos > len) return -1;
  }
  return -1;
}

// Largest UDP answer the client can take: its EDNS0 payload size (at least
// 512), or 512 when it sent no OPT record. Never more than `cap`.
inline uint16_t dnsClientMaxUdp(const uint8_t *pkt, int len, uint16_t cap) {
  int opt = dnsFindOpt(pkt, len);
  uint16_t size = 512;
  if (opt >= 0) {
    uint16_t adv = ((uint16_t)pkt[opt + 2] << 8) | pkt[opt + 3];
    if (adv > size) size = adv;
  }
  return size > cap ? cap : size;
}

// Lowers the EDNS0 advertised UDP payload size of a query to `maxPayload`, so
// the upstream never sends more than our buffers hold. Returns true when an
// OPT record was found.
inline bool dnsClampEdnsPayload(uint8_t *pkt, int len, uint16_t maxPayload) {
  int opt = dnsFindOpt(pkt, len);
  if (opt < 0) return false;
  uint16_t cur = ((uint16_t)pkt[opt + 2] << 8) | pkt[opt + 3];
  if (cur > maxPayload) {
    pkt[opt + 2] = (uint8_t)(maxPayload >> 8);
    pkt[opt + 3] = (uint8_t)(maxPayload & 0xFF);
  }
  return true;
}

// Turns an oversized response into a valid truncated one: header + question
// only, TC bit set, so the client retries or falls back instead of getting a
// corrupt packet. Returns the new length (or 0 when the packet is unusable).
inline int dnsMakeTruncated(uint8_t *pkt, int len) {
  int qEnd = dnsQuestionEnd(pkt, len);
  if (qEnd < 0) return 0;
  pkt[2] |= 0x02; // TC
  pkt[6] = pkt[7] = pkt[8] = pkt[9] = pkt[10] = pkt[11] = 0;
  return qEnd;
}

// ============================================================================
// Latency histogram (fixed buckets, 4 bytes each)
// ============================================================================
#define LAT_BUCKETS 9
static const uint16_t LAT_BUCKET_BOUNDS_MS[LAT_BUCKETS - 1] = { 1, 5, 20, 50, 100, 250, 500, 1000 };

inline uint8_t latencyBucketIndex(uint32_t ms) {
  for (uint8_t i = 0; i < LAT_BUCKETS - 1; i++) {
    if (ms <= LAT_BUCKET_BOUNDS_MS[i]) return i;
  }
  return LAT_BUCKETS - 1;
}

// Upper bound (ms) of the bucket holding the given percentile; 0 when empty.
// The last bucket is open-ended and reported as `overflowMs`.
inline uint32_t latencyPercentileMs(const uint32_t *hist, uint8_t pct, uint32_t overflowMs) {
  uint64_t total = 0;
  for (int i = 0; i < LAT_BUCKETS; i++) total += hist[i];
  if (total == 0) return 0;
  uint64_t need = (total * pct + 99) / 100;
  if (need == 0) need = 1;
  uint64_t acc = 0;
  for (int i = 0; i < LAT_BUCKETS; i++) {
    acc += hist[i];
    if (acc >= need) return (i < LAT_BUCKETS - 1) ? LAT_BUCKET_BOUNDS_MS[i] : overflowMs;
  }
  return overflowMs;
}

// ============================================================================
// Sorted 64-bit hash store lookup
// ============================================================================
// Hashes are uniformly distributed, so the position of `target` inside a
// sorted range can be predicted. One window read around the prediction is
// almost always enough (vs ~7 seeks for a plain binary search on flash).
// `readAt(index, count, out)` must return how many entries it read.
#define HS_WINDOW 64U

template <typename ReadFn>
inline bool hashStoreContains(uint64_t target, uint32_t lo, uint32_t hi,
                              uint64_t loBound, uint64_t hiBound,
                              ReadFn readAt, uint8_t *readsOut = nullptr) {
  uint64_t win[HS_WINDOW];
  uint8_t reads = 0;
  bool found = false;
  for (int iter = 0; lo < hi; iter++) {
    uint32_t n = hi - lo;
    uint32_t start = lo;
    if (n > HS_WINDOW) {
      uint32_t pos;
      if (iter < 3 && hiBound > loBound && target >= loBound && target <= hiBound) {
        uint64_t span = hiBound - loBound;
        uint64_t off = target - loBound;
        int shift = 0;
        while ((span >> shift) > 0xFFFFFFFFULL) shift++;
        pos = (uint32_t)(((off >> shift) * (uint64_t)n) / ((span >> shift) + 1ULL));
      } else {
        pos = n / 2; // bisect: guarantees termination on skewed data
      }
      if (pos >= n) pos = n - 1;
      uint32_t center = lo + pos;
      start = (center - lo > HS_WINDOW / 2) ? center - HS_WINDOW / 2 : lo;
      if (start > hi - HS_WINDOW) start = hi - HS_WINDOW;
    }
    uint32_t cnt = hi - start;
    if (cnt > HS_WINDOW) cnt = HS_WINDOW;
    reads++;
    if (readAt(start, cnt, win) != cnt) break;
    if (target < win[0]) { hi = start; hiBound = win[0]; continue; }
    if (target > win[cnt - 1]) { lo = start + cnt; loBound = win[cnt - 1]; continue; }
    uint32_t l = 0, r = cnt;
    while (l < r) {
      uint32_t m = l + ((r - l) >> 1);
      if (win[m] == target) { found = true; break; }
      if (win[m] < target) l = m + 1;
      else r = m;
    }
    break;
  }
  if (readsOut) *readsOut = reads;
  return found;
}
