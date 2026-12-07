<p align="center">
  <img src="docs/assets/logo-full.png" alt="DáUmBlock Logo" width="320" />
</p>

<h1 align="center">DáUmBlock — Whole-Home DNS AdBlocker on ESP32-C3</h1>

<p align="center">
  <strong>Turn a tiny ESP32-C3 Super Mini into a 24/7 whole-home AdBlocker, Encrypted DoH DNS Server &amp; Parental Control appliance — no Raspberry Pi, no coding required.</strong>
</p>

<p align="center">
  <a href="#one-click-web-installer-no-coding-required"><strong>One-Click Web Installer</strong></a> &bull;
  <a href="#features">Features</a> &bull;
  <a href="#first-time-setup">First-Time Setup</a> &bull;
  <a href="#building-from-source-arduino-ide">Build from Source</a>
</p>

---

## One-Click Web Installer (No Coding Required)

Anyone can install **DáUmBlock** directly from Google Chrome or Microsoft Edge in **under 30 seconds** — no Arduino IDE, no Python, no programming needed!

1. Enable **GitHub Pages** on your repository (*Settings → Pages → Source: `Deploy from a branch` → Branch `main`, folder `/docs`*).
2. Open your GitHub Pages installer link in **Chrome** or **Edge**.
3. Plug your **ESP32-C3 Super Mini** into your PC using a **USB data cable**.
4. Click **Install DáUmBlock**, choose the USB port, and wait ~15 seconds. Done!

> **Tip:** If your board does not appear or fails to connect, hold the **BOOT** button on the ESP32-C3, tap **RST**, release **RST**, and then release **BOOT**.

---

## Features

- **64-bit Hash Engine + 16 KB Bloom Filter**
  - Converts massive blocklists (Hosts, AdGuard `||domain^`, and domain lists) into compact 8-byte sorted hashes on LittleFS flash — saving ~70% storage and fitting **up to 96,000 unique blocked domains** on a 4 MB ESP32-C3 with room for incremental updates.
  - Sub-millisecond DNS lookups using an in-RAM 16 KB Bloom Filter + 32-bucket binary search with automatic incremental per-list background sync.
- **Official AdGuard Home Filter Catalog**
  - Preloaded with **AdGuard DNS Filter** and **URLHaus Malware** enabled by default, plus a built-in browser for **60+ official AdGuard Home lists** (1-click add!).
- **Encrypted DNS-over-HTTPS (DoH) Upstream**
  - Encrypts all upstream DNS queries over HTTPS (RFC 8484) so **your ISP cannot see the websites you visit**.
  - Works out of the box with AdGuard DNS DoH & Quad9 DoH, or enter any custom DoH URL (Cloudflare, Google, NextDNS, ControlD, etc.).
- **Parental Controls (Whole-Home)**
  - **YouTube Restricted Mode** (Moderate or Strict) forced at the DNS level across phones, tablets, PCs, and Smart TVs.
  - **Forced SafeSearch** on Google and Bing.
  - **Bedtime / Study Schedule** to automatically pause YouTube, Social Media, and Games during chosen hours.
  - **Content Categories** (Adult/Pornography, Gambling, Dating, Social Media) and **20 1-Click Apps & Games** (TikTok, Instagram, Roblox, Fortnite, Minecraft, Free Fire, etc.).
- **Native OS Tracker Blocking**
  - Built-in instant protection + official **HaGeZi** feeds for Xiaomi, Samsung, Apple, Windows/Office, Smart TVs (LG/Roku), Android, and Huawei/Oppo/Vivo.
- **Home Device Discovery & Custom Names**
  - Automatically discovers device names on your LAN via NetBIOS, Router Reverse PTR, and mDNS — plus easy custom names and device icons (*Phone, PC, Smart TV, Console, Tablet*).
- **Security & 24/7 Stability**
  - Salted SHA-256 admin login with brute-force rate limiting, CSRF protection, security headers, SSRF URL checks, and LAN-only port 53 access.
  - Anti-neighbor AP security (AP automatically turns off once connected to your router; optional WPA2 password, hidden SSID, or disabled recovery AP).
  - Non-blocking DNS proxy with 32-entry RAM LRU cache, hardware watchdog (30s), Wi-Fi auto-reconnect, and flash-friendly 30-minute stat persistence.

---

## First-Time Setup

1. After flashing, power on the **ESP32-C3 Super Mini**. Its blue LED blinks slowly.
2. Connect your phone or laptop to the temporary Wi-Fi network **`DáUmBlock-Setup`**.
3. Open **`http://192.168.4.1`** in your browser.
4. **Step 1:** Create your admin username and password.
5. **Step 2:** Select your **2.4 GHz** home Wi-Fi network (recommended: enable **Static IP**, e.g. `192.168.1.53`).
6. **Step 3:** Note your assigned LAN IP and click **Finish**. The temporary setup Wi-Fi shuts off automatically.
7. Reconnect to your home network and open **`http://<ESP32-IP>`** or **`http://daumblock.local`** from any device (including Ethernet-wired PCs!).
8. Set your **router's DHCP DNS Server** (or individual devices' DNS) to `<ESP32-IP>` (Port 53).

---

## LED & Physical Button (ESP32-C3 Super Mini)

- **Blue LED (GPIO 8)**:
  - Slow blink: Setup AP mode (`DáUmBlock-Setup`)
  - Fast blink: Downloading & hashing blocklists
  - Quick subtle pulse (35 ms): An ad or tracker was just blocked
- **BOOT Button (GPIO 9)**:
  - Hold for **5 seconds** to perform a **Factory Reset** (clears account, Wi-Fi, and settings).

---

## Building from Source (Arduino IDE)

Zero external libraries are required — only the official **esp32 by Espressif Systems** board package.

1. Open `AdBlock.ino` in **Arduino IDE**.
2. Under **Tools**, select:
   - **Board**: `ESP32C3 Dev Module`
   - **USB CDC On Boot**: `Enabled`
   - **CPU Frequency**: `160MHz (WiFi)`
   - **Flash Size**: `4MB (32Mb)`
   - **Partition Scheme**: **`No OTA (2MB APP/2MB SPIFFS)`** *(Required)*
3. Click **Upload**.

To rebuild the web installer binaries for GitHub Pages after modifying code, simply run `build-web-installer.bat` on Windows.
