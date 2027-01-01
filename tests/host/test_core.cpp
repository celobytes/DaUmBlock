// Host unit tests for core_util.h (pure logic, no ESP32 needed).
// Run: tests/host/run.sh
#include <algorithm>
#include <cstdio>
#include <random>
#include <string>
#include <vector>

#include "../../core_util.h"

static int gFailed = 0;
static int gChecks = 0;

#define CHECK(cond) do { gChecks++; if (!(cond)) { gFailed++; printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

static std::string hexOf(const uint8_t *b, size_t n) {
  char buf[129];
  bytesToHex(b, n, buf);
  return std::string(buf);
}

// Builds a DNS query for `name` with the given type; optional EDNS OPT record.
static std::vector<uint8_t> makeQuery(const char *name, uint16_t qtype, uint16_t txid, int ednsSize = 0) {
  std::vector<uint8_t> p = { (uint8_t)(txid >> 8), (uint8_t)txid, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, (uint8_t)(ednsSize ? 1 : 0) };
  const char *s = name;
  while (*s) {
    const char *dot = strchr(s, '.');
    size_t l = dot ? (size_t)(dot - s) : strlen(s);
    p.push_back((uint8_t)l);
    p.insert(p.end(), s, s + l);
    if (!dot) break;
    s = dot + 1;
  }
  p.push_back(0);
  p.push_back((uint8_t)(qtype >> 8)); p.push_back((uint8_t)qtype);
  p.push_back(0); p.push_back(1);
  if (ednsSize) {
    uint8_t opt[11] = { 0, 0, 41, (uint8_t)(ednsSize >> 8), (uint8_t)ednsSize, 0, 0, 0, 0, 0, 0 };
    p.insert(p.end(), opt, opt + 11);
  }
  return p;
}

static std::vector<uint8_t> makeResponse(const std::vector<uint8_t> &q, int extraBytes = 16) {
  std::vector<uint8_t> r = q;
  r[2] |= 0x80;
  r[7] = 1;
  r[11] = 0;
  int qEnd = dnsQuestionEnd(q.data(), (int)q.size());
  r.resize(qEnd);
  for (int i = 0; i < extraBytes; i++) r.push_back((uint8_t)i);
  return r;
}

static void testUrls() {
  CHECK(isSafePublicUrl("https://dns.quad9.net/dns-query", true));
  CHECK(isSafePublicUrl("https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", true));
  CHECK(isSafePublicUrl("https://1.1.1.1/dns-query", true));
  CHECK(isSafePublicUrl("http://example.com/list.txt", false));
  CHECK(!isSafePublicUrl("http://example.com/list.txt", true));
  CHECK(!isSafePublicUrl("ftp://example.com/x", false));
  CHECK(!isSafePublicUrl(nullptr, false));
  // private / loopback in plain form
  CHECK(!isSafePublicUrl("https://127.0.0.1/x", true));
  CHECK(!isSafePublicUrl("https://10.0.0.5/x", true));
  CHECK(!isSafePublicUrl("https://192.168.1.1/x", true));
  CHECK(!isSafePublicUrl("https://172.16.0.1/x", true));
  CHECK(!isSafePublicUrl("https://172.31.255.1/x", true));
  CHECK(isSafePublicUrl("https://172.32.0.1/x", true));
  CHECK(!isSafePublicUrl("https://169.254.169.254/latest", true));
  CHECK(!isSafePublicUrl("https://100.64.0.1/x", true));
  CHECK(!isSafePublicUrl("https://0.0.0.0/x", true));
  CHECK(!isSafePublicUrl("https://224.0.0.1/x", true));
  // obfuscated numeric forms that the old string check let through
  CHECK(!isSafePublicUrl("https://0177.0.0.1/x", true));
  CHECK(!isSafePublicUrl("https://0x7f.0.0.1/x", true));
  CHECK(!isSafePublicUrl("https://127.1/x", true));
  CHECK(!isSafePublicUrl("https://0xc0.0xa8.1.1/x", true));
  CHECK(!isSafePublicUrl("https://192.168.257/x", true));
  CHECK(!isSafePublicUrl("https://127.0.0.1./x", true));
  // names and tricks
  CHECK(!isSafePublicUrl("https://localhost/x", true));
  CHECK(isSafePublicUrl("https://adguard.lan/dns-query", true)); // home DoH servers by name keep working
  CHECK(!isSafePublicUrl("https://app.localhost/x", true));
  CHECK(!isSafePublicUrl("https://user@evil.com/x", true));
  CHECK(!isSafePublicUrl("https://example.com:x@192.168.1.1/a", true)); // userinfo hides the real host
  CHECK(!isSafePublicUrl("https://example.com:443@10.0.0.1/a", true));
  CHECK(isSafePublicUrl("https://example.com/a@b", true));               // '@' in the path is harmless
  CHECK(!isSafePublicUrl("https://[::1]/x", true));
  CHECK(!isSafePublicUrl("https://evil.com%2f@10.0.0.1/x", true));
  CHECK(!isSafePublicUrl("https://nodot/x", true));
  CHECK(isSafePublicUrl("https://dns.example.com:8443/dns-query", true));
  CHECK(isSafePublicUrl("https://123.example.com/x", true));
}

static void testNormalizeAndSanitize() {
  char out[128];
  CHECK(normalizeDomain("  Ads.Example.COM  ", out, sizeof(out)) && strcmp(out, "ads.example.com") == 0);
  CHECK(normalizeDomain("example.com.", out, sizeof(out)) && strcmp(out, "example.com") == 0);
  CHECK(normalizeDomain("tracker.net^$third-party", out, sizeof(out)) && strcmp(out, "tracker.net") == 0);
  CHECK(!normalizeDomain("localhost", out, sizeof(out)));
  CHECK(!normalizeDomain("0.0.0.0", out, sizeof(out)));
  CHECK(!normalizeDomain("1.2.3.4", out, sizeof(out)));
  CHECK(!normalizeDomain("exa<mple.com", out, sizeof(out)));
  CHECK(!normalizeDomain("nodot", out, sizeof(out)));
  CHECK(!normalizeDomain("", out, sizeof(out)));

  char a[] = "<img src=x onerror=alert(1)>.evil.com";
  sanitizeNetworkText(a, false);
  CHECK(strpbrk(a, "<>\"'&`\\ ") == nullptr);
  char b[] = "Sala de \"TV\"\x01\xff";
  sanitizeNetworkText(b, true);
  CHECK(strcmp(b, "Sala de ?TV???") == 0);
  char u[] = "Televis\xc3\xa3o <b>";
  sanitizeNetworkText(u, true);
  CHECK(strcmp(u, "Televis\xc3\xa3o ?b?") == 0);  // valid UTF-8 kept, markup removed
  char bad[] = "caf\xc3";                           // truncated UTF-8 sequence
  sanitizeNetworkText(bad, true);
  CHECK(strcmp(bad, "caf?") == 0);
  char dom[] = "caf\xc3\xa9.example";              // domains stay ASCII-only
  sanitizeNetworkText(dom, false);
  CHECK(strcmp(dom, "caf??.example") == 0);
  char c[] = "normal-host_01.lan";
  sanitizeNetworkText(c, false);
  CHECK(strcmp(c, "normal-host_01.lan") == 0);

  CHECK(constantTimeEquals("abc", "abc"));
  CHECK(!constantTimeEquals("abc", "abd"));
  CHECK(!constantTimeEquals("abc", "abcd"));
  CHECK(!constantTimeEquals("", "a"));
  CHECK(constantTimeEquals("", ""));
}

static void testBlocklistLines() {
  char out[128];
  auto ok = [&](const char *line, const char *want) {
    return extractBlocklistDomain(line, out, sizeof(out)) && strcmp(out, want) == 0;
  };
  CHECK(ok("||ads.example.com^", "ads.example.com"));
  CHECK(ok("||Ads.Example.com^$important", "ads.example.com"));
  CHECK(ok("||tracker.net^$third-party", "tracker.net"));
  CHECK(ok("0.0.0.0 bad.example.org", "bad.example.org"));
  CHECK(ok("127.0.0.1\tbad.example.org # comment", "bad.example.org"));
  CHECK(ok(":: v6.example.org", "v6.example.org"));
  CHECK(ok("plain.example.net", "plain.example.net"));
  CHECK(ok("  spaced.example.net  ", "spaced.example.net"));
  // not block rules
  CHECK(!extractBlocklistDomain("# comment", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("! comment", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("[Adblock Plus]", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("@@||allowed.example.com^", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("||example.com^$badfilter", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("||example.com^$dnsrewrite=1.2.3.4", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("||example.com^$denyallow=x.example.com", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("||example.com^$client=192.168.1.5", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("||example.com^$dnstype=AAAA", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("||ads*.example.com^", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("||example.com/path^", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("0.0.0.0 0.0.0.0", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("127.0.0.1 localhost", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("<html>", out, sizeof(out)));
  CHECK(!extractBlocklistDomain("", out, sizeof(out)));
  // a hex chunk-size line from an un-dechunked HTTP body must never become a domain
  CHECK(!extractBlocklistDomain("1f40", out, sizeof(out)));
}

static void testCrypto() {
  uint8_t d[32];
  sha256Compute((const uint8_t *)"abc", 3, d);
  CHECK(hexOf(d, 32) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  sha256Compute((const uint8_t *)"", 0, d);
  CHECK(hexOf(d, 32) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  sha256Compute((const uint8_t *)m, strlen(m), d);
  CHECK(hexOf(d, 32) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  // incremental == one-shot across block boundaries
  std::string big(1000, 'x');
  uint8_t one[32], inc[32];
  sha256Compute((const uint8_t *)big.data(), big.size(), one);
  Sha256Ctx c;
  sha256Init(c);
  for (size_t i = 0; i < big.size(); i += 37) sha256Update(c, (const uint8_t *)big.data() + i, std::min<size_t>(37, big.size() - i));
  sha256Final(c, inc);
  CHECK(memcmp(one, inc, 32) == 0);

  // PBKDF2-HMAC-SHA256 known answers (cross-checked with Python hashlib in run.sh)
  pbkdf2HmacSha256((const uint8_t *)"password", 8, (const uint8_t *)"salt", 4, 1, d);
  CHECK(hexOf(d, 32) == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
  pbkdf2HmacSha256((const uint8_t *)"password", 8, (const uint8_t *)"salt", 4, 2, d);
  CHECK(hexOf(d, 32) == "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
  pbkdf2HmacSha256((const uint8_t *)"password", 8, (const uint8_t *)"salt", 4, 4096, d);
  CHECK(hexOf(d, 32) == "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
}

static void testDnsHelpers() {
  auto q = makeQuery("www.example.com", 1, 0x1234);
  auto r = makeResponse(q);
  CHECK(dnsQuestionEnd(q.data(), (int)q.size()) == (int)q.size());
  CHECK(dnsResponseMatchesQuery(r.data(), (int)r.size(), q.data(), (int)q.size()));

  // case differences in the echoed name are fine
  auto r2 = r;
  r2[13] = 'W';
  CHECK(dnsResponseMatchesQuery(r2.data(), (int)r2.size(), q.data(), (int)q.size()));

  // a response for another name, type or class must be rejected
  auto other = makeResponse(makeQuery("www.evil-host.com", 1, 0x1234));
  CHECK(!dnsResponseMatchesQuery(other.data(), (int)other.size(), q.data(), (int)q.size()));
  auto otherType = makeResponse(makeQuery("www.example.com", 28, 0x1234));
  CHECK(!dnsResponseMatchesQuery(otherType.data(), (int)otherType.size(), q.data(), (int)q.size()));
  auto notResp = r;
  notResp[2] &= 0x7F;
  CHECK(!dnsResponseMatchesQuery(notResp.data(), (int)notResp.size(), q.data(), (int)q.size()));
  auto noQuestion = r;
  noQuestion[5] = 0;
  CHECK(!dnsResponseMatchesQuery(noQuestion.data(), (int)noQuestion.size(), q.data(), (int)q.size()));
  CHECK(!dnsResponseMatchesQuery(r.data(), 10, q.data(), (int)q.size()));
  CHECK(!dnsResponseMatchesQuery(r.data(), 20, q.data(), (int)q.size())); // shorter than the question

  // malformed names never read out of bounds
  uint8_t bad[14] = { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63, 'a' };
  CHECK(dnsQuestionEnd(bad, sizeof(bad)) == -1);
  uint8_t reserved[16] = { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0 };
  CHECK(dnsSkipName(reserved, sizeof(reserved), 12) == -1);

  // EDNS clamp
  auto e = makeQuery("cdn.example.org", 28, 7, 4096);
  CHECK(dnsClampEdnsPayload(e.data(), (int)e.size(), 1232));
  size_t optPos = e.size() - 11;
  CHECK((((uint16_t)e[optPos + 3] << 8) | e[optPos + 4]) == 1232);
  auto small = makeQuery("cdn.example.org", 28, 7, 512);
  CHECK(dnsClampEdnsPayload(small.data(), (int)small.size(), 1232));
  optPos = small.size() - 11;
  CHECK((((uint16_t)small[optPos + 3] << 8) | small[optPos + 4]) == 512); // never raised
  CHECK(!dnsClampEdnsPayload(q.data(), (int)q.size(), 1232));             // no OPT
  std::vector<uint8_t> cut(e.begin(), e.end() - 5);
  CHECK(!dnsClampEdnsPayload(cut.data(), (int)cut.size(), 1232));         // truncated OPT

  // client UDP limit
  CHECK(dnsClientMaxUdp(q.data(), (int)q.size(), 1232) == 512);          // no EDNS
  auto e4096 = makeQuery("cdn.example.org", 28, 7, 4096);
  CHECK(dnsClientMaxUdp(e4096.data(), (int)e4096.size(), 1232) == 1232); // capped
  auto e900 = makeQuery("cdn.example.org", 28, 7, 900);
  CHECK(dnsClientMaxUdp(e900.data(), (int)e900.size(), 1232) == 900);
  auto e100 = makeQuery("cdn.example.org", 28, 7, 100);
  CHECK(dnsClientMaxUdp(e100.data(), (int)e100.size(), 1232) == 512);    // never below 512

  // truncation
  auto bigResp = makeResponse(q, 700);
  int nl = dnsMakeTruncated(bigResp.data(), (int)bigResp.size());
  CHECK(nl == (int)q.size());
  CHECK(bigResp[2] & 0x02);
  CHECK(bigResp[7] == 0);
  CHECK(dnsResponseMatchesQuery(bigResp.data(), nl, q.data(), (int)q.size()));

  // fuzz: random bytes must never crash or read past the buffer
  std::mt19937 rng(42);
  for (int i = 0; i < 200000; i++) {
    uint8_t buf[80];
    int len = (int)(rng() % sizeof(buf));
    for (int k = 0; k < len; k++) buf[k] = (uint8_t)rng();
    std::vector<uint8_t> heap(buf, buf + len); // exact-size heap copy so ASan sees overreads
    (void)dnsQuestionEnd(heap.data(), len);
    (void)dnsClampEdnsPayload(heap.data(), len, 1232);
    (void)dnsResponseMatchesQuery(heap.data(), len, q.data(), (int)q.size());
    (void)dnsMakeTruncated(heap.data(), len);
    (void)dnsClientMaxUdp(heap.data(), len, 1232);
  }
  CHECK(true);
}

static void testHistogram() {
  CHECK(latencyBucketIndex(0) == 0);
  CHECK(latencyBucketIndex(1) == 0);
  CHECK(latencyBucketIndex(2) == 1);
  CHECK(latencyBucketIndex(20) == 2);
  CHECK(latencyBucketIndex(21) == 3);
  CHECK(latencyBucketIndex(1000) == 7);
  CHECK(latencyBucketIndex(1001) == 8);
  CHECK(latencyBucketIndex(60000) == 8);
  uint32_t h[LAT_BUCKETS] = { 0 };
  CHECK(latencyPercentileMs(h, 50, 2600) == 0);
  for (int i = 0; i < 90; i++) h[latencyBucketIndex(3)]++;
  for (int i = 0; i < 9; i++) h[latencyBucketIndex(80)]++;
  h[latencyBucketIndex(5000)]++;
  CHECK(latencyPercentileMs(h, 50, 2600) == 5);
  CHECK(latencyPercentileMs(h, 95, 2600) == 100);
  CHECK(latencyPercentileMs(h, 99, 2600) == 100);
  CHECK(latencyPercentileMs(h, 100, 2600) == 2600);
}

static void testHashStore() {
  std::mt19937_64 rng(7);
  const uint32_t buckets = 32;
  for (int scenario = 0; scenario < 4; scenario++) {
    std::vector<uint64_t> all;
    size_t n = (scenario == 0) ? 70400 : (scenario == 1) ? 3000 : (scenario == 2) ? 40 : 20000;
    for (size_t i = 0; i < n; i++) {
      uint64_t v = rng();
      if (scenario == 3) v = (v & 0xF800000000000000ULL) | (v >> 40); // heavily skewed inside each bucket
      all.push_back(v);
    }
    std::sort(all.begin(), all.end());
    all.erase(std::unique(all.begin(), all.end()), all.end());
    std::vector<uint32_t> off(buckets + 1, 0);
    for (uint32_t b = 0; b <= buckets; b++) {
      uint64_t edge = (b == buckets) ? 0 : ((uint64_t)b << 59);
      off[b] = (b == buckets) ? (uint32_t)all.size()
                              : (uint32_t)(std::lower_bound(all.begin(), all.end(), edge) - all.begin());
    }
    auto readAt = [&](uint32_t index, uint32_t count, uint64_t *out) -> uint32_t {
      if (index + count > all.size()) return 0;
      memcpy(out, all.data() + index, count * 8U);
      return count;
    };
    auto lookup = [&](uint64_t t, uint8_t *reads) {
      uint32_t b = (uint32_t)(t >> 59);
      uint64_t loB = (uint64_t)b << 59;
      uint64_t hiB = (b == 31) ? UINT64_MAX : (((uint64_t)(b + 1) << 59) - 1);
      return hashStoreContains(t, off[b], off[b + 1], loB, hiB, readAt, reads);
    };

    uint64_t totalReads = 0, lookups = 0;
    uint8_t maxReads = 0;
    bool allMatch = true;
    for (size_t i = 0; i < all.size(); i += (all.size() > 5000 ? 7 : 1)) { // present values
      uint8_t reads = 0;
      if (!lookup(all[i], &reads)) allMatch = false;
      totalReads += reads; lookups++;
      if (reads > maxReads) maxReads = reads;
    }
    for (int i = 0; i < 40000; i++) { // mostly absent values, compared with std::binary_search
      uint64_t t = rng();
      if (scenario == 3) t = (t & 0xF800000000000000ULL) | (t >> 40);
      uint8_t reads = 0;
      bool got = lookup(t, &reads);
      if (got != std::binary_search(all.begin(), all.end(), t)) allMatch = false;
      totalReads += reads; lookups++;
      if (reads > maxReads) maxReads = reads;
    }
    CHECK(allMatch);
    double avg = (double)totalReads / (double)lookups;
    printf("  hash store scenario %d: %zu hashes, avg %.3f flash reads/lookup, max %u\n",
           scenario, all.size(), avg, (unsigned)maxReads);
    if (scenario == 0) CHECK(avg < 1.2);  // uniform data: ~1 read
    CHECK(maxReads <= 24);                // bounded even on skewed data
  }
  // empty range
  auto none = [](uint32_t, uint32_t, uint64_t *) -> uint32_t { return 0; };
  CHECK(!hashStoreContains(5, 0, 0, 0, UINT64_MAX, none));
}

static void testStaticNetwork() {
  uint32_t v = 0;
  CHECK(parseIpv4Strict("192.168.1.53", v) && v == 0xC0A80135UL);
  CHECK(parseIpv4Strict("0.0.0.0", v) && v == 0);
  CHECK(parseIpv4Strict("255.255.255.255", v) && v == 0xFFFFFFFFUL);
  CHECK(!parseIpv4Strict(nullptr, v));
  CHECK(!parseIpv4Strict("", v));
  CHECK(!parseIpv4Strict("192.168.1", v));
  CHECK(!parseIpv4Strict("192.168.1.", v));
  CHECK(!parseIpv4Strict("192.168.1.53.1", v));
  CHECK(!parseIpv4Strict("192.168.1.256", v));
  CHECK(!parseIpv4Strict("192.168.01.5", v));     // leading zero (octal elsewhere)
  CHECK(!parseIpv4Strict("0x7f.0.0.1", v));
  CHECK(!parseIpv4Strict("192.168.1.5 ", v));
  CHECK(!parseIpv4Strict(" 192.168.1.5", v));
  CHECK(!parseIpv4Strict("192.168..5", v));
  CHECK(!parseIpv4Strict("192.168.1.-5", v));
  CHECK(!parseIpv4Strict("1921.68.1.5", v));
  CHECK(!parseIpv4Strict("3232235829", v));

  char buf[16];
  formatIpv4(0xC0A80135UL, buf, sizeof(buf)); CHECK(strcmp(buf, "192.168.1.53") == 0);
  formatIpv4(0, buf, sizeof(buf));            CHECK(strcmp(buf, "0.0.0.0") == 0);
  formatIpv4(0xFFFFFFFFUL, buf, sizeof(buf)); CHECK(strcmp(buf, "255.255.255.255") == 0);
  formatIpv4(0x0A006409UL, buf, sizeof(buf)); CHECK(strcmp(buf, "10.0.100.9") == 0);
  // every formatted address parses back to itself
  bool roundTrip = true;
  uint64_t seed = 42;
  for (int i = 0; i < 20000; i++) {
    uint32_t a = (uint32_t)splitmix64(seed), b = 0;
    seed += 0x9E3779B97F4A7C15ULL;
    formatIpv4(a, buf, sizeof(buf));
    if (!parseIpv4Strict(buf, b) || a != b) roundTrip = false;
  }
  CHECK(roundTrip);

  uint32_t ip, gw, mask;
  auto check = [&](const char *i, const char *g, const char *m) { return validateStaticNetwork(i, g, m, ip, gw, mask); };
  CHECK(check("192.168.1.53", "192.168.1.1", "255.255.255.0") == STATIC_NET_OK);
  CHECK(ip == 0xC0A80135UL && gw == 0xC0A80101UL && mask == 0xFFFFFF00UL);
  CHECK(check("10.0.0.2", "10.255.255.254", "255.0.0.0") == STATIC_NET_OK);
  CHECK(check("192.168.1.2", "192.168.1.1", "255.255.255.252") == STATIC_NET_OK);   // /30
  CHECK(check("172.16.5.9", "172.16.0.1", "255.255.240.0") == STATIC_NET_OK);

  CHECK(check("192.168.1.53", "192.168.1.1", "") == STATIC_NET_FORMAT);
  CHECK(check("192.168.1", "192.168.1.1", "255.255.255.0") == STATIC_NET_FORMAT);
  CHECK(check("192.168.1.53", "roteador", "255.255.255.0") == STATIC_NET_FORMAT);

  CHECK(check("192.168.1.53", "192.168.1.1", "0.0.0.0") == STATIC_NET_MASK);
  CHECK(check("192.168.1.53", "192.168.1.1", "255.255.255.255") == STATIC_NET_MASK);
  CHECK(check("192.168.1.53", "192.168.1.1", "255.255.255.254") == STATIC_NET_MASK);  // /31
  CHECK(check("192.168.1.53", "192.168.1.1", "255.0.255.0") == STATIC_NET_MASK);      // holes
  CHECK(check("192.168.1.53", "192.168.1.1", "0.255.255.255") == STATIC_NET_MASK);    // inverted
  CHECK(check("192.168.1.53", "192.168.1.1", "192.168.1.1") == STATIC_NET_MASK);      // gateway typed as mask

  CHECK(check("192.168.1.0", "192.168.1.1", "255.255.255.0") == STATIC_NET_RESERVED);    // network
  CHECK(check("192.168.1.255", "192.168.1.1", "255.255.255.0") == STATIC_NET_RESERVED);  // broadcast
  CHECK(check("192.168.1.53", "192.168.1.255", "255.255.255.0") == STATIC_NET_RESERVED);
  CHECK(check("127.0.0.5", "127.0.0.1", "255.0.0.0") == STATIC_NET_RESERVED);
  CHECK(check("0.0.0.5", "0.0.0.1", "255.255.255.0") == STATIC_NET_RESERVED);
  CHECK(check("224.0.0.5", "224.0.0.1", "255.255.255.0") == STATIC_NET_RESERVED);

  CHECK(check("192.168.1.1", "192.168.1.1", "255.255.255.0") == STATIC_NET_SAME);
  CHECK(check("192.168.1.53", "192.168.0.1", "255.255.255.0") == STATIC_NET_SUBNET);
  CHECK(check("192.168.1.53", "10.0.0.1", "255.255.255.0") == STATIC_NET_SUBNET);
  CHECK(check("192.168.1.53", "192.168.0.1", "255.255.254.0") == STATIC_NET_OK);  // same /23
}

int main() {
  testStaticNetwork();
  testUrls();
  testNormalizeAndSanitize();
  testBlocklistLines();
  testCrypto();
  testDnsHelpers();
  testHistogram();
  testHashStore();
  printf("%d checks, %d failed\n", gChecks, gFailed);
  return gFailed ? 1 : 0;
}
