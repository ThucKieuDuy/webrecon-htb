# Web Reconnaissance Report: `http://takeoff.htb`

> 🛡️ **Automated HTB Recon & Exploitation Notes**  
> **Date & Time:** 2026-12-20 17:07:05  
> **Target Workspace:** `takeoff.htb`

---

## 1. Executive Summary

| Category | Findings | Status / Details |
|---|:---:|---|
| **Target Scope** | `http://takeoff.htb` | Base assessment target |
| **Open Ports** | `2` open | Web ports: `80` |
| **Vulnerabilities** | **`6`** total | Active Nuclei: `6`, Potential CVEs: `0` |
| **HTTP Checks** | `0` metadata paths | CORS: `Safe` | Risky methods: `0` |
| **HTTP Endpoints** | `1` unique | 1 scanned, 0 duplicates filtered |
| **Tech Stack** | `7` detected | Debian Linux, Echo (Go), Go, HTMX, JWT Authentication, Nginx +1 more |
| **Virtual Hosts** | `0` discovered | Domain: `takeoff.htb` |
| **Directories & Files** | `85` discovered | Tool: `feroxbuster` (2 sensitive/backup) |
| **Crawled & JS Assets** | `66` crawled | 49 hidden APIs, 0 secrets in JS |
| **Hidden Parameters** | `0` found | Tested `20` endpoints (`auth_html_js_extractor`) |

## 2. Open Ports & Services (Nmap)

> Scanned host `takeoff.htb` (IP: `10.129.81.44`). Found **2** open ports.

| Port | Protocol | State | Service | Product / Version | Web Service |
|:---:|:---:|:---:|---|---|:---:|
| **`22`** | tcp | `open` | `ssh` | OpenSSH 10.0p2 Debian 7+deb13u4 (protocol 2.0) | - |
| **`80`** | tcp | `open` | `http` | nginx | ✅ Web |

### Discovered Web URLs for Assessment Pipeline

- [http://takeoff.htb](http://takeoff.htb)

## 3. Quick HTTP Checks

### 🌐 HTTP Methods & CORS Configuration

- **Allowed Methods:** `GET`, `OPTIONS`
- **CORS Assessment:** `ACAO: None` (Standard)

## 5. Directory & File Fuzzing Results

> Fuzzed `http://takeoff.htb` using `feroxbuster` (Discovered **85** paths, **68** logic endpoints, **17** static assets).

> ℹ️ **17** file tài nguyên media/tĩnh (.jpg, .png, .svg, .css, .woff...) đã được ẩn mặc định. Xem đầy đủ trong `directory.json`.

### 🚨 Sensitive & High-Value Findings (Immediate Inspection)

> [!IMPORTANT]
> These paths match high-value targets (backups, configs, git metadata, admin consoles) requiring prioritized inspection:

| Status | Path | Length | Category |
|:---:|---|:---:|---|
| **`200`** | [/dashboard](http://takeoff.htb/dashboard) | 20023 B | **`Sensitive / Backup`** |
| **`200`** | [/partials/dashboard](http://takeoff.htb/partials/dashboard) | 11722 B | **`Sensitive / Backup`** |

### Accessible Logic Endpoints (63)

| Status | Path | Length | Redirect |
|:---:|---|:---:|---|
| `200` | [/partials/trips](http://takeoff.htb/partials/trips) | 11313 B | - |
| `200` | [/static/js/profile-tabs.js](http://takeoff.htb/static/js/profile-tabs.js) | 686 B | - |
| `200` | [/partials/notifications/badge](http://takeoff.htb/partials/notifications/badge) | 299 B | - |
| `200` | [/static/js/seat-picker.js](http://takeoff.htb/static/js/seat-picker.js) | 898 B | - |
| `200` | [/partials/payment-cards](http://takeoff.htb/partials/payment-cards) | 8395 B | - |
| `200` | [/partials/profile](http://takeoff.htb/partials/profile) | 9396 B | - |
| `200` | [/check-in](http://takeoff.htb/check-in) | 14435 B | - |
| `200` | [/static/js/modal.js](http://takeoff.htb/static/js/modal.js) | 1380 B | - |
| `200` | [/static/js/htmx.min.js](http://takeoff.htb/static/js/htmx.min.js) | 48101 B | - |
| `200` | [/trips](http://takeoff.htb/trips) | 19610 B | - |
| `200` | [/partials/search](http://takeoff.htb/partials/search) | 12398 B | - |
| `200` | [/partials/check-in](http://takeoff.htb/partials/check-in) | 6135 B | - |
| `200` | [/profile](http://takeoff.htb/profile) | 17695 B | - |
| `200` | [/notifications](http://takeoff.htb/notifications) | 13802 B | - |
| `200` | [/search](http://takeoff.htb/search) | 20697 B | - |
| `200` | [/payment-cards](http://takeoff.htb/payment-cards) | 16700 B | - |
| `200` | [/partials/boards](http://takeoff.htb/partials/boards) | 29173 B | - |
| `200` | [/boards](http://takeoff.htb/boards) | 37477 B | - |
| `200` | [/profile/password-form](http://takeoff.htb/profile/password-form) | 667 B | - |
| `200` | [/trips/TZAEZ7](http://takeoff.htb/trips/TZAEZ7) | 18825 B | - |
| `200` | [/airports/CRN](http://takeoff.htb/airports/CRN) | 25230 B | - |
| `200` | [/airports/ATR](http://takeoff.htb/airports/ATR) | 25310 B | - |
| `200` | [/airports/VLR](http://takeoff.htb/airports/VLR) | 25351 B | - |
| `200` | [/airports/STM](http://takeoff.htb/airports/STM) | 25198 B | - |
| `200` | [/airports/GLW](http://takeoff.htb/airports/GLW) | 25288 B | - |
| `200` | [/airports/MRS](http://takeoff.htb/airports/MRS) | 25372 B | - |
| `200` | [/airports/NHV](http://takeoff.htb/airports/NHV) | 25214 B | - |
| `200` | [/airports/HTB](http://takeoff.htb/airports/HTB) | 25268 B | - |
| `200` | [/airports/GLD](http://takeoff.htb/airports/GLD) | 25293 B | - |
| `200` | [/airports/PCH](http://takeoff.htb/airports/PCH) | 25304 B | - |
| `200` | [/sign-up](http://takeoff.htb/sign-up) | 2577 B | - |
| `200` | [/sign-in](http://takeoff.htb/sign-in) | 2419 B | - |
| `200` | [/cities/PCH](http://takeoff.htb/cities/PCH) | 1608 B | - |
| `200` | [/cities/CRN](http://takeoff.htb/cities/CRN) | 1605 B | - |
| `200` | [/cities/ATR](http://takeoff.htb/cities/ATR) | 1610 B | - |
| `200` | [/cities/NHV](http://takeoff.htb/cities/NHV) | 1594 B | - |
| `200` | [/cities/VLR](http://takeoff.htb/cities/VLR) | 1613 B | - |
| `200` | [/cities/GLW](http://takeoff.htb/cities/GLW) | 1595 B | - |
| `200` | [/tickets/TZAEZ7/preview](http://takeoff.htb/tickets/TZAEZ7/preview) | 3426 B | - |
| `200` | [/profile/update](http://takeoff.htb/profile/update) | 0 B | - |
- _... and 23 more endpoints (view `directory.json`)_

## 6. Web Crawl & JavaScript Endpoints (Static Analysis)

### ⚡ API & High-Interest Endpoints (Forms, HTMX & JS)

| Method | Path / URL | Context | Parameters & Inputs | Source | Status |
|:---:|---|:---:|---|---|:---:|
| `POST` | [/newsletter/subscribe](http://takeoff.htb/newsletter/subscribe) | `htmx` | - | `http://takeoff.htb/dashboard` | `400` |
| `GET` | [/partials/notifications/badge](http://takeoff.htb/partials/notifications/badge) | `htmx` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/partials/profile](http://takeoff.htb/partials/profile) | `htmx` | - | `http://takeoff.htb/dashboard` | `200` |
| `POST` | [/profile/update](http://takeoff.htb/profile/update) | `htmx` | - | `http://takeoff.htb/partials/profile` | `200` |
| `POST` | [/profile/billing-address](http://takeoff.htb/profile/billing-address) | `htmx` | - | `http://takeoff.htb/partials/profile` | `200` |
| `GET` | [/profile/password-form](http://takeoff.htb/profile/password-form) | `htmx` | - | `http://takeoff.htb/partials/profile` | `200` |
| `POST` | [/profile/2fa/enable](http://takeoff.htb/profile/2fa/enable) | `htmx` | - | `http://takeoff.htb/partials/profile` | `200` |
| `POST` | [/profile/2fa/disable](http://takeoff.htb/profile/2fa/disable) | `htmx` | - | `http://takeoff.htb/partials/profile` | `200` |
| `GET` | [/partials/search](http://takeoff.htb/partials/search) | `htmx` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/search/results](http://takeoff.htb/search/results) | `form` | origin, destination, date, pax, class; [hidden: origin=HTB], [hidden: destination=PCH], [hidden: date=2026-12-21], [hidden: pax=1] | `http://takeoff.htb/partials/search` | `200` |
| `GET` | [/partials/payment-cards](http://takeoff.htb/partials/payment-cards) | `htmx` | - | `http://takeoff.htb/dashboard` | `200` |
| `POST` | [/payment-cards/1/delete](http://takeoff.htb/payment-cards/1/delete) | `form` | - | `http://takeoff.htb/partials/payment-cards` | - |
| `POST` | [/payment-cards](http://takeoff.htb/payment-cards) | `form` | pan, cardholder_name, exp_month, exp_year | `http://takeoff.htb/partials/payment-cards` | - |
| `GET` | [/partials/check-in](http://takeoff.htb/partials/check-in) | `htmx` | - | `http://takeoff.htb/dashboard` | `200` |
| `POST` | [/api/check-in](http://takeoff.htb/api/check-in) | `form` | [hidden: qr_data=ThAAHSpnb2IuVmVyaWZ5VGlja2V0QXV0aGVudGljaXR5fwMBARhWZXJpZnlUaWNrZXRBdXRoZW50aWNpdHkB/4AAAQEBBERhdGEBCgAAAP+k/4D/oAH/nHsiUE5SIjoiVFpBRVo3IiwiVG9rZW4iOiJhMmJkODJhMWM5YjcyNGU5MzcwNWQ2YzE4MzA5YjQwMyIsIlNlYXQiOiIxQSIsIlBhc3NlbmdlciI6InRodWMiLCJOb3RpZnlDbWQiOiJjaGVjay1pbi1ub3RpZnkgLS1wbnIgVFpBRVo3IC0tZW1haWwgdGh1Y0B0aHVjLnRodWMifQByeaNvbyz+l0x4ngg0rRzv71YpKmRdT2GF+SrJT5p9bQ==], [hidden: gate=WEB] | `http://takeoff.htb/partials/check-in` | - |
| `GET` | [/trips/TZAEZ7](http://takeoff.htb/trips/TZAEZ7) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/partials/dashboard](http://takeoff.htb/partials/dashboard) | `htmx` | - | `http://takeoff.htb/trips/TZAEZ7` | `200` |
| `GET` | [/partials/trips](http://takeoff.htb/partials/trips) | `htmx` | filter | `http://takeoff.htb/trips/TZAEZ7` | `200` |
| `GET` | [/partials/boards](http://takeoff.htb/partials/boards) | `htmx` | - | `http://takeoff.htb/trips/TZAEZ7` | `200` |
| `POST` | [/tickets/TZAEZ7/notes](http://takeoff.htb/tickets/TZAEZ7/notes) | `htmx` | - | `http://takeoff.htb/trips/TZAEZ7` | `200` |
| `POST` | [/bookings/TZAEZ7/refund](http://takeoff.htb/bookings/TZAEZ7/refund) | `form` | [hidden: reason=user_request] | `http://takeoff.htb/trips/TZAEZ7` | - |
| `GET` | [/notifications](http://takeoff.htb/notifications) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/tickets/TZAEZ7/preview](http://takeoff.htb/tickets/TZAEZ7/preview) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/ATR](http://takeoff.htb/cities/ATR) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/GLW](http://takeoff.htb/cities/GLW) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/VLR](http://takeoff.htb/cities/VLR) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/PCH](http://takeoff.htb/cities/PCH) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/NHV](http://takeoff.htb/cities/NHV) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/CRN](http://takeoff.htb/cities/CRN) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/trips](http://takeoff.htb/trips) | `crawl_request` | filter | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/profile](http://takeoff.htb/profile) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/check-in](http://takeoff.htb/check-in) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/search](http://takeoff.htb/search) | `crawl_request` | origin, destination | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/dashboard](http://takeoff.htb/dashboard) | `crawl_request` | - | `http://takeoff.htb` | - |
| `GET` | [/boards](http://takeoff.htb/boards) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/notifications/1/view](http://takeoff.htb/notifications/1/view) | `crawl_request` | - | `http://takeoff.htb/notifications` | - |
| `GET` | [/airports/GLD](http://takeoff.htb/airports/GLD) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/CRN](http://takeoff.htb/airports/CRN) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/HTB](http://takeoff.htb/airports/HTB) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/GLW](http://takeoff.htb/airports/GLW) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/VLR](http://takeoff.htb/airports/VLR) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/PCH](http://takeoff.htb/airports/PCH) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/STM](http://takeoff.htb/airports/STM) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/NHV](http://takeoff.htb/airports/NHV) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/MRS](http://takeoff.htb/airports/MRS) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/ATR](http://takeoff.htb/airports/ATR) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/tickets/TZAEZ7/download](http://takeoff.htb/tickets/TZAEZ7/download) | `crawl_request` | - | `http://takeoff.htb/trips/TZAEZ7` | `200` |
| `POST` | [/profile/password](http://takeoff.htb/profile/password) | `htmx` | - | `http://takeoff.htb/profile/password-form` | `400` |
| `GET` | [/profile/password-cancel](http://takeoff.htb/profile/password-cancel) | `htmx` | - | `http://takeoff.htb/profile/password-form` | `200` |
| `POST` | [/book/start](http://takeoff.htb/book/start) | `form` | seat_ids; [hidden: schedule_id=8238], [hidden: schedule_id=6910], [hidden: schedule_id=5978], [hidden: schedule_id=8239] | `http://takeoff.htb/schedules/8238` | - |

### 🔐 Encoded Strings & Serialized Payloads (Base64/Hex/JWT/Gob) (1)

| Type | Classification | Method | Masked Value | Entropy | Decoded Insight / Payload | Source |
|:---:|:---:|:---:|---|:---:|---|---|
| `base64` | **`Encoded Data`** | `attribute_scan` | `ThAA****bQ==` | 5.714 | `[Go gob object] *gob.VerifyTicketAuthenticity` | `check-in` |

### 🔍 Hidden Routes & API Endpoints in JavaScript (49)

| Method | Discovered Route | Parameters | Context | Source JS File |
|:---:|---|---|:---:|---|
| `GET` | `/dashboard` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/partials/dashboard` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/search` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/partials/search` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/trips` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/partials/trips` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/check-in` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/partials/check-in` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/boards` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/partials/boards` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/profile` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/partials/profile` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/payment-cards` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/partials/payment-cards` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/logout` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/notifications` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/partials/notifications/badge` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/search/results` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/trips/TZAEZ7` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/newsletter/subscribe` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/profile/update` | - | `js_string` | `http://takeoff.htb/partials/profile` |
| `GET` | `/profile/billing-address` | - | `js_string` | `http://takeoff.htb/partials/profile` |
| `GET` | `/profile/password-form` | - | `js_string` | `http://takeoff.htb/partials/profile` |
| `GET` | `/profile/2fa/enable` | - | `js_string` | `http://takeoff.htb/partials/profile` |
| `GET` | `/profile/2fa/disable` | - | `js_string` | `http://takeoff.htb/partials/profile` |
| `GET` | `/payment-cards/1/delete` | - | `js_string` | `http://takeoff.htb/partials/payment-cards` |
| `GET` | `/api/check-in` | - | `js_string` | `http://takeoff.htb/partials/check-in` |
| `GET` | `/tickets/TZAEZ7/notes` | - | `js_string` | `http://takeoff.htb/trips/TZAEZ7` |
| `GET` | `/tickets/TZAEZ7/download` | - | `js_string` | `http://takeoff.htb/trips/TZAEZ7` |
| `GET` | `/notifications/1/view` | - | `js_string` | `http://takeoff.htb/notifications` |
- _... and 19 more routes (view `js_analysis.json`)_

### 📜 Discovered JavaScript Files

| Script URL | Source Page | Status |
|---|---|:---:|
| [/static/js/seat-picker.js](http://takeoff.htb/static/js/seat-picker.js) | `http://takeoff.htb/dashboard` | `200` |
| [/static/js/airport-picker.js](http://takeoff.htb/static/js/airport-picker.js) | `http://takeoff.htb/dashboard` | `404` |
| [/static/js/modal.js](http://takeoff.htb/static/js/modal.js) | `http://takeoff.htb/dashboard` | `200` |
| [/static/js/profile-tabs.js](http://takeoff.htb/static/js/profile-tabs.js) | `http://takeoff.htb/dashboard` | `200` |
| [/static/js/htmx.min.js](http://takeoff.htb/static/js/htmx.min.js) | `http://takeoff.htb/dashboard` | `200` |

### 🌐 Standard Application URLs (11)

- `GET` [/payment-cards](http://takeoff.htb/payment-cards)
- `GET` [/schedules/8238](http://takeoff.htb/schedules/8238)
- `GET` [/schedules/6910](http://takeoff.htb/schedules/6910)
- `GET` [/schedules/5978](http://takeoff.htb/schedules/5978)
- `GET` [/schedules/8239](http://takeoff.htb/schedules/8239)
- `GET` [/schedules/6393](http://takeoff.htb/schedules/6393)
- `GET` [/schedules/6392](http://takeoff.htb/schedules/6392)
- `GET` [/schedules/5980](http://takeoff.htb/schedules/5980)
- `GET` [/schedules/6394](http://takeoff.htb/schedules/6394)
- `GET` [/schedules/5979](http://takeoff.htb/schedules/5979)
- `GET` [/schedules/8566](http://takeoff.htb/schedules/8566)

## 7. Vulnerability Assessment

### 🎯 Active Findings (Nuclei) — Security Vulnerabilities & Findings

| Severity | Vulnerability Name | Matched URL | CVE / CVSS | Template ID |
|:---:|---|---|:---:|---|
| **`INFO`** | HTTP Missing Security Headers | [http://takeoff.htb/dashboard](http://takeoff.htb/dashboard) | - | `http-missing-security-headers` |
| **`INFO`** | HTTP Missing Security Headers | [http://takeoff.htb](http://takeoff.htb) | - | `http-missing-security-headers` |
| **`INFO`** | OpenSSH Service - Detect | [takeoff.htb:22](takeoff.htb:22) | - | `openssh-detect` |
| **`INFO`** | SSH SHA-1 HMAC Algorithms Enabled | [takeoff.htb:22](takeoff.htb:22) | - | `ssh-sha1-hmac-algo` |
| **`INFO`** | Weak Content Security Policy - Detect | [http://takeoff.htb](http://takeoff.htb) | - | `weak-csp-detect` |
| **`INFO`** | XSS-Protection Header - Cross-Site Scripting | [http://takeoff.htb](http://takeoff.htb) | - | `xss-deprecated-header` |

### 🔍 Local Exploit-DB Matches (SearchSploit)

#### 📦 Extracted Software Components

| Component | Version | Source | CPE 2.3 | Details |
|---|:---:|:---:|---|---|
| `OpenSSH` | `10.0p2 Debian 7+deb13u4` | `nmap` | `cpe:2.3:a:openbsd:openssh:10.0p2:*:*:*:*:*:*:*` | Port 22/tcp (ssh) |
| `nginx` | - | `nmap` | `cpe:2.3:a:igor_sysoev:nginx:*:*:*:*:*:*:*:*` | Port 80/tcp (http) |

## 8. HTTP Fingerprint & Technology Stack

**Identified Technologies:** `Echo (Go)`, `Go`, `HTMX`, `Nginx`

### Discovered HTTP Endpoints (Deduplicated)

| Status | URL | Page Title | Web Server | Length | Tech | Dups |
|:---:|---|---|---|:---:|---|:---:|
| `200` | [http://takeoff.htb](http://takeoff.htb) | Dashboard - HTB Airways Booking | nginx | 20023 B | Echo (Go), Go, HTMX (+1) | 0 |

## 9. Artifacts & Evidence Files

Structured JSON datasets for automated workflows:
- **Parsed `nmap` Data:** [`nmap.json`](nmap.json)
- **Parsed `vuln` Data:** [`vuln.json`](vuln.json)
- **Parsed `cve` Data:** [`cve.json`](cve.json)
- **Parsed `http_checks` Data:** [`http_checks.json`](http_checks.json)
- **Parsed `fingerprint` Data:** [`fingerprint.json`](fingerprint.json)
- **Parsed `vhost` Data:** [`vhost.json`](vhost.json)
- **Parsed `directory` Data:** [`directory.json`](directory.json)
- **Parsed `crawl` Data:** [`crawl.json`](crawl.json)
- **Parsed `js_analysis` Data:** [`js_analysis.json`](js_analysis.json)
- **Parsed `params` Data:** [`params.json`](params.json)

Raw subprocess outputs:
- `raw/.nuclei_tier1.done`
- `raw/dir_search.json`
- `raw/ffuf_vhost.json`
- `raw/httpx_output.jsonl`
- `raw/katana_output.jsonl`
- `raw/nmap.xml`
- `raw/nuclei_endpoints.txt`
- `raw/nuclei_output.jsonl`

---
*Report generated automatically by Web Recon CLI.*