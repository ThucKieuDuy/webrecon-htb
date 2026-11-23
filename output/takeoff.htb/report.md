# Web Reconnaissance Report: `http://takeoff.htb`

> 🛡️ **Automated Recon & Security Assessment**  
> **Date & Time:** 2026-11-21 12:44:55  
> **Profile Applied:** `htb`  
> **Target Workspace:** `takeoff.htb`

---

## 1. Executive Summary

| Category | Findings | Status / Details |
|---|:---:|---|
| **Target Scope** | `http://takeoff.htb` | Base assessment target |
| **Open Ports** | `2` open | Web ports: `80` |
| **Vulnerabilities** | **`10`** total | Active Nuclei: `5`, Potential CVEs: `5` |
| **HTTP Config & Headers** | `4` present, `1` missing | CORS: `Safe` | `0` metadata paths |
| **HTTP Endpoints** | `1` unique | 1 scanned, 0 duplicates filtered |
| **Tech Stack** | `7` detected | Debian Linux, Echo (Go), Go, HTMX, JWT Authentication, Nginx +1 more |
| **Virtual Hosts** | `0` discovered | Domain: `takeoff.htb` |
| **Directories & Files** | `63` discovered | Tool: `feroxbuster` (2 sensitive/backup) |
| **Crawled & JS Assets** | `75` crawled | 52 hidden APIs, 0 secrets in JS |

## 2. Open Ports & Services (Nmap)

> Scanned host `takeoff.htb` (IP: `10.129.72.30`). Found **2** open ports.

| Port | Protocol | State | Service | Product / Version | Web Service |
|:---:|:---:|:---:|---|---|:---:|
| **`22`** | tcp | `open` | `ssh` | OpenSSH 10.0p2 Debian 7+deb13u4 (protocol 2.0) | - |
| **`80`** | tcp | `open` | `http` | nginx | ✅ Web |

### Discovered Web URLs for Assessment Pipeline

- [http://takeoff.htb](http://takeoff.htb)

## 3. Quick HTTP & Configuration Checks

### 🛡️ Security Headers Audit

| Header | Status | Current Value | Security Role |
|---|:---:|---|---|
| **`Content-Security-Policy`** | ⚠️ `WEAK` | `default-src 'self'; script-src 'self' 'unsafe-inli...` | Restricts resource loading to mitigate XSS and data injection. |
| **`X-Frame-Options`** | ✅ `PRESENT` | `DENY` | Mitigates Clickjacking attacks by controlling frame rendering. |
| **`X-Content-Type-Options`** | ✅ `PRESENT` | `nosniff` | Prevents MIME-type sniffing (should be 'nosniff'). |
| **`Referrer-Policy`** | ✅ `PRESENT` | `strict-origin-when-cross-origin` | Controls referrer information sent in HTTP requests. |
| **`Permissions-Policy`** | ❌ `MISSING` | - | Controls access to browser features and APIs (camera, geolocation, etc.). |

### 🌐 HTTP Methods & CORS Configuration

- **Allowed Methods:** `GET`, `OPTIONS`
- **CORS Assessment:** `ACAO: None` (Standard)

## 5. Directory & File Fuzzing Results

> Fuzzed `http://takeoff.htb` using `feroxbuster` (Discovered **63** paths, **46** logic endpoints, **17** static assets).

> ℹ️ **17** file tài nguyên media/tĩnh (.jpg, .png, .svg, .css, .woff...) đã được ẩn mặc định. Xem đầy đủ trong `directory.json`.

### 🚨 Sensitive & High-Value Findings (Immediate Inspection)

> [!IMPORTANT]
> These paths match high-value targets (backups, configs, git metadata, admin consoles) requiring prioritized inspection:

| Status | Path | Length | Category |
|:---:|---|:---:|---|
| **`200`** | [/dashboard](http://takeoff.htb/dashboard) | 18986 B | **`Sensitive / Backup`** |
| **`200`** | [/partials/dashboard](http://takeoff.htb/partials/dashboard) | 10685 B | **`Sensitive / Backup`** |

### Accessible Logic Endpoints (43)

| Status | Path | Length | Redirect |
|:---:|---|:---:|---|
| `200` | [/static/js/profile-tabs.js](http://takeoff.htb/static/js/profile-tabs.js) | 686 B | - |
| `200` | [/static/js/seat-picker.js](http://takeoff.htb/static/js/seat-picker.js) | 898 B | - |
| `200` | [/static/js/modal.js](http://takeoff.htb/static/js/modal.js) | 1380 B | - |
| `200` | [/partials/notifications/badge](http://takeoff.htb/partials/notifications/badge) | 259 B | - |
| `200` | [/partials/profile](http://takeoff.htb/partials/profile) | 9382 B | - |
| `200` | [/partials/trips](http://takeoff.htb/partials/trips) | 10455 B | - |
| `200` | [/partials/check-in](http://takeoff.htb/partials/check-in) | 4907 B | - |
| `200` | [/partials/payment-cards](http://takeoff.htb/partials/payment-cards) | 7735 B | - |
| `200` | [/notifications](http://takeoff.htb/notifications) | 13049 B | - |
| `200` | [/search](http://takeoff.htb/search) | 20693 B | - |
| `200` | [/static/js/htmx.min.js](http://takeoff.htb/static/js/htmx.min.js) | 48101 B | - |
| `200` | [/payment-cards](http://takeoff.htb/payment-cards) | 16040 B | - |
| `200` | [/profile](http://takeoff.htb/profile) | 17681 B | - |
| `200` | [/trips](http://takeoff.htb/trips) | 18752 B | - |
| `200` | [/partials/search](http://takeoff.htb/partials/search) | 12394 B | - |
| `200` | [/check-in](http://takeoff.htb/check-in) | 13207 B | - |
| `200` | [/partials/boards](http://takeoff.htb/partials/boards) | 29169 B | - |
| `200` | [/boards](http://takeoff.htb/boards) | 37473 B | - |
| `200` | [/profile/password-form](http://takeoff.htb/profile/password-form) | 667 B | - |
| `200` | [/airports/CRN](http://takeoff.htb/airports/CRN) | 25224 B | - |
| `200` | [/airports/ATR](http://takeoff.htb/airports/ATR) | 25306 B | - |
| `200` | [/airports/PCH](http://takeoff.htb/airports/PCH) | 25300 B | - |
| `200` | [/airports/NHV](http://takeoff.htb/airports/NHV) | 25211 B | - |
| `200` | [/airports/HTB](http://takeoff.htb/airports/HTB) | 25253 B | - |
| `200` | [/airports/VLR](http://takeoff.htb/airports/VLR) | 25347 B | - |
| `200` | [/airports/GLD](http://takeoff.htb/airports/GLD) | 25288 B | - |
| `200` | [/airports/STM](http://takeoff.htb/airports/STM) | 25194 B | - |
| `200` | [/airports/MRS](http://takeoff.htb/airports/MRS) | 25369 B | - |
| `200` | [/airports/GLW](http://takeoff.htb/airports/GLW) | 25279 B | - |
| `200` | [/sign-up](http://takeoff.htb/sign-up) | 2577 B | - |
| `200` | [/sign-in](http://takeoff.htb/sign-in) | 2419 B | - |
| `200` | [/cities/CRN](http://takeoff.htb/cities/CRN) | 1605 B | - |
| `200` | [/cities/VLR](http://takeoff.htb/cities/VLR) | 1613 B | - |
| `200` | [/cities/PCH](http://takeoff.htb/cities/PCH) | 1608 B | - |
| `200` | [/cities/ATR](http://takeoff.htb/cities/ATR) | 1610 B | - |
| `200` | [/cities/NHV](http://takeoff.htb/cities/NHV) | 1594 B | - |
| `200` | [/cities/GLW](http://takeoff.htb/cities/GLW) | 1595 B | - |
| `200` | [/trips/S3D7A3](http://takeoff.htb/trips/S3D7A3) | 15646 B | - |
| `200` | [/trips/3ZGSTQ](http://takeoff.htb/trips/3ZGSTQ) | 18783 B | - |
| `200` | [/tickets/3ZGSTQ/preview](http://takeoff.htb/tickets/3ZGSTQ/preview) | 3405 B | - |
- _... and 3 more endpoints (view `directory.json`)_

## 6. Web Crawl & JavaScript Endpoints (Static Analysis)

### ⚡ API & High-Interest Endpoints (Forms, HTMX & JS)

| Method | Path / URL | Context | Parameters & Inputs | Source | Status |
|:---:|---|:---:|---|---|:---:|
| `GET` | [/partials/notifications/badge](http://takeoff.htb/partials/notifications/badge) | `htmx` | - | `http://takeoff.htb/dashboard` | `200` |
| `POST` | [/newsletter/subscribe](http://takeoff.htb/newsletter/subscribe) | `htmx` | - | `http://takeoff.htb/dashboard` | `400` |
| `GET` | [/partials/payment-cards](http://takeoff.htb/partials/payment-cards) | `htmx` | - | `http://takeoff.htb/dashboard` | `200` |
| `POST` | [/payment-cards/1/delete](http://takeoff.htb/payment-cards/1/delete) | `form` | - | `http://takeoff.htb/partials/payment-cards` | - |
| `POST` | [/payment-cards](http://takeoff.htb/payment-cards) | `form` | pan, cardholder_name, exp_month, exp_year | `http://takeoff.htb/partials/payment-cards` | - |
| `GET` | [/partials/search](http://takeoff.htb/partials/search) | `htmx` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/search/results](http://takeoff.htb/search/results) | `form` | origin, destination, date, pax, class; [hidden: origin=HTB], [hidden: destination=PCH], [hidden: date=2026-11-22], [hidden: pax=1] | `http://takeoff.htb/partials/search` | `200` |
| `GET` | [/partials/profile](http://takeoff.htb/partials/profile) | `htmx` | - | `http://takeoff.htb/dashboard` | `200` |
| `POST` | [/profile/update](http://takeoff.htb/profile/update) | `htmx` | - | `http://takeoff.htb/partials/profile` | - |
| `POST` | [/profile/billing-address](http://takeoff.htb/profile/billing-address) | `htmx` | - | `http://takeoff.htb/partials/profile` | `200` |
| `GET` | [/profile/password-form](http://takeoff.htb/profile/password-form) | `htmx` | - | `http://takeoff.htb/partials/profile` | `200` |
| `POST` | [/profile/2fa/enable](http://takeoff.htb/profile/2fa/enable) | `htmx` | - | `http://takeoff.htb/partials/profile` | `200` |
| `POST` | [/profile/2fa/disable](http://takeoff.htb/profile/2fa/disable) | `htmx` | - | `http://takeoff.htb/partials/profile` | `200` |
| `GET` | [/partials/trips](http://takeoff.htb/partials/trips) | `htmx` | filter | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/tickets/VFGPB2/preview](http://takeoff.htb/tickets/VFGPB2/preview) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/ATR](http://takeoff.htb/cities/ATR) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/GLW](http://takeoff.htb/cities/GLW) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/VLR](http://takeoff.htb/cities/VLR) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/PCH](http://takeoff.htb/cities/PCH) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/NHV](http://takeoff.htb/cities/NHV) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/cities/CRN](http://takeoff.htb/cities/CRN) | `htmx` | - | `http://takeoff.htb/partials/trips` | `200` |
| `GET` | [/trips/BWVZ5F](http://takeoff.htb/trips/BWVZ5F) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/partials/dashboard](http://takeoff.htb/partials/dashboard) | `htmx` | - | `http://takeoff.htb/trips/BWVZ5F` | `200` |
| `GET` | [/partials/check-in](http://takeoff.htb/partials/check-in) | `htmx` | - | `http://takeoff.htb/trips/BWVZ5F` | `200` |
| `GET` | [/partials/boards](http://takeoff.htb/partials/boards) | `htmx` | - | `http://takeoff.htb/trips/BWVZ5F` | `200` |
| `GET` | [/trips](http://takeoff.htb/trips) | `crawl_request` | filter | `http://takeoff.htb/dashboard` | `200` |
| `POST` | [/api/check-in](http://takeoff.htb/api/check-in) | `form` | [hidden: qr_data=ThAAHSpnb2IuVmVyaWZ5VGlja2V0QXV0aGVudGljaXR5fwMBARhWZXJpZnlUaWNrZXRBdXRoZW50aWNpdHkB/4AAAQEBBERhdGEBCgAAAP+k/4D/oAH/nHsiUE5SIjoiVkZHUEIyIiwiVG9rZW4iOiIxYjFmYzI3MWIzZjJlMDFjYzAwMWEzMTRiZjE2OWMyYSIsIlNlYXQiOiIxQSIsIlBhc3NlbmdlciI6InRodWMiLCJOb3RpZnlDbWQiOiJjaGVjay1pbi1ub3RpZnkgLS1wbnIgVkZHUEIyIC0tZW1haWwgdGh1Y0B0aHVjLnRodWMifQCNd0iuSwxY1VNli116GjBfM2v10UfLQ6/WL7PE9OcvHA==], [hidden: gate=WEB] | `http://takeoff.htb/partials/check-in` | - |
| `GET` | [/notifications](http://takeoff.htb/notifications) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/profile](http://takeoff.htb/profile) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/trips/VFGPB2](http://takeoff.htb/trips/VFGPB2) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `POST` | [/tickets/VFGPB2/notes](http://takeoff.htb/tickets/VFGPB2/notes) | `htmx` | - | `http://takeoff.htb/trips/VFGPB2` | `200` |
| `POST` | [/bookings/VFGPB2/refund](http://takeoff.htb/bookings/VFGPB2/refund) | `form` | [hidden: reason=user_request] | `http://takeoff.htb/trips/VFGPB2` | - |
| `GET` | [/check-in](http://takeoff.htb/check-in) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/search](http://takeoff.htb/search) | `crawl_request` | origin, destination | `http://takeoff.htb/dashboard` | `200` |
| `GET` | [/logout](http://takeoff.htb/logout) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `POST` | [/sign-in](http://takeoff.htb/sign-in) | `form` | email, password, remember | `http://takeoff.htb/logout` | - |
| `GET` | [/book/BWVZ5F/payment](http://takeoff.htb/book/BWVZ5F/payment) | `crawl_request` | next | `http://takeoff.htb/trips/BWVZ5F` | `200` |
| `POST` | [/book/BWVZ5F/payment](http://takeoff.htb/book/BWVZ5F/payment) | `form` | payment_card_id; [hidden: next=/trips/BWVZ5F] | `http://takeoff.htb/book/BWVZ5F/payment?next=/trips/BWVZ5F` | - |
| `GET` | [/boards](http://takeoff.htb/boards) | `crawl_request` | - | `http://takeoff.htb/dashboard` | `200` |
| `POST` | [/sign-up](http://takeoff.htb/sign-up) | `form` | name, email, password, terms | `http://takeoff.htb/sign-up` | - |
| `GET` | [/tickets/BWVZ5F/preview](http://takeoff.htb/tickets/BWVZ5F/preview) | `htmx` | - | `http://takeoff.htb/partials/trips?filter=all` | `200` |
| `GET` | [/tickets/VFGPB2/download](http://takeoff.htb/tickets/VFGPB2/download) | `crawl_request` | - | `http://takeoff.htb/trips/VFGPB2` | `200` |
| `POST` | [/profile/password](http://takeoff.htb/profile/password) | `htmx` | - | `http://takeoff.htb/profile/password-form` | `400` |
| `GET` | [/profile/password-cancel](http://takeoff.htb/profile/password-cancel) | `htmx` | - | `http://takeoff.htb/profile/password-form` | `200` |
| `GET` | [/notifications/1/view](http://takeoff.htb/notifications/1/view) | `crawl_request` | - | `http://takeoff.htb/notifications` | - |
| `GET` | [/airports/NHV](http://takeoff.htb/airports/NHV) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/STM](http://takeoff.htb/airports/STM) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/VLR](http://takeoff.htb/airports/VLR) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/PCH](http://takeoff.htb/airports/PCH) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/HTB](http://takeoff.htb/airports/HTB) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/MRS](http://takeoff.htb/airports/MRS) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/CRN](http://takeoff.htb/airports/CRN) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/GLW](http://takeoff.htb/airports/GLW) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/ATR](http://takeoff.htb/airports/ATR) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `GET` | [/airports/GLD](http://takeoff.htb/airports/GLD) | `crawl_request` | - | `http://takeoff.htb/partials/boards` | `200` |
| `POST` | [/book/start](http://takeoff.htb/book/start) | `form` | seat_ids; [hidden: schedule_id=8537], [hidden: schedule_id=5893], [hidden: schedule_id=6307], [hidden: schedule_id=6306] | `http://takeoff.htb/schedules/8537` | - |
| `GET` | [/dashboard](http://takeoff.htb/dashboard) | `crawl_request` | - | `http://takeoff.htb` | - |

### 🔐 Encoded Strings & Serialized Payloads (Base64/Hex/JWT/Gob) (1)

| Type | Classification | Method | Masked Value | Entropy | Decoded Insight / Payload | Source |
|:---:|:---:|:---:|---|:---:|---|---|
| `base64` | **`Encoded Data`** | `attribute_scan` | `ThAA****HA==` | 5.664 | `[Go gob object] *gob.VerifyTicketAuthenticity` | `check-in` |

### 🔍 Hidden Routes & API Endpoints in JavaScript (52)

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
| `GET` | `/trips/VFGPB2` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/trips/BWVZ5F` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/newsletter/subscribe` | - | `js_string` | `http://takeoff.htb` |
| `GET` | `/payment-cards/1/delete` | - | `js_string` | `http://takeoff.htb/partials/payment-cards` |
| `GET` | `/profile/update` | - | `js_string` | `http://takeoff.htb/partials/profile` |
| `GET` | `/profile/billing-address` | - | `js_string` | `http://takeoff.htb/partials/profile` |
| `GET` | `/profile/password-form` | - | `js_string` | `http://takeoff.htb/partials/profile` |
| `GET` | `/profile/2fa/enable` | - | `js_string` | `http://takeoff.htb/partials/profile` |
| `GET` | `/profile/2fa/disable` | - | `js_string` | `http://takeoff.htb/partials/profile` |
| `GET` | `/tickets/VFGPB2/preview` | - | `js_string` | `http://takeoff.htb/partials/trips` |
| `GET` | `/cities/ATR` | - | `js_string` | `http://takeoff.htb/partials/trips` |
| `GET` | `/cities/GLW` | - | `js_string` | `http://takeoff.htb/partials/trips` |
- _... and 22 more routes (view `js_analysis.json`)_

### 📜 Discovered JavaScript Files

| Script URL | Source Page | Status |
|---|---|:---:|
| [/static/js/modal.js](http://takeoff.htb/static/js/modal.js) | `http://takeoff.htb/dashboard` | `200` |
| [/static/js/profile-tabs.js](http://takeoff.htb/static/js/profile-tabs.js) | `http://takeoff.htb/dashboard` | `200` |
| [/static/js/airport-picker.js](http://takeoff.htb/static/js/airport-picker.js) | `http://takeoff.htb/dashboard` | `404` |
| [/static/js/seat-picker.js](http://takeoff.htb/static/js/seat-picker.js) | `http://takeoff.htb/dashboard` | `200` |
| [/static/js/htmx.min.js](http://takeoff.htb/static/js/htmx.min.js) | `http://takeoff.htb/dashboard` | `200` |

### 🌐 Standard Application URLs (13)

- `GET` [/payment-cards](http://takeoff.htb/payment-cards)
- `GET` [/sign-in](http://takeoff.htb/sign-in)
- `GET` [/sign-up](http://takeoff.htb/sign-up)
- `GET` [/org%5C.htm](http://takeoff.htb/org%5C.htm)
- `GET` [/schedules/8537](http://takeoff.htb/schedules/8537)
- `GET` [/schedules/5893](http://takeoff.htb/schedules/5893)
- `GET` [/schedules/6307](http://takeoff.htb/schedules/6307)
- `GET` [/schedules/6306](http://takeoff.htb/schedules/6306)
- `GET` [/schedules/6305](http://takeoff.htb/schedules/6305)
- `GET` [/schedules/5891](http://takeoff.htb/schedules/5891)
- `GET` [/schedules/5892](http://takeoff.htb/schedules/5892)
- `GET` [/schedules/8180](http://takeoff.htb/schedules/8180)
- `GET` [/schedules/8181](http://takeoff.htb/schedules/8181)

## 7. Vulnerability Assessment

### 🎯 Active Findings (Nuclei) — Security Vulnerabilities & Findings

| Severity | Vulnerability Name | Matched URL | CVE / CVSS | Template ID |
|:---:|---|---|:---:|---|
| **`INFO`** | HTTP Missing Security Headers | [http://takeoff.htb/dashboard](http://takeoff.htb/dashboard) | - | `http-missing-security-headers` |
| **`INFO`** | HTTP Missing Security Headers | [http://takeoff.htb](http://takeoff.htb) | - | `http-missing-security-headers` |
| **`INFO`** | SSH SHA-1 HMAC Algorithms Enabled | [takeoff.htb:22](takeoff.htb:22) | - | `ssh-sha1-hmac-algo` |
| **`INFO`** | Weak Content Security Policy - Detect | [http://takeoff.htb](http://takeoff.htb) | - | `weak-csp-detect` |
| **`INFO`** | XSS-Protection Header - Cross-Site Scripting | [http://takeoff.htb](http://takeoff.htb) | - | `xss-deprecated-header` |

### 🔍 7. Potential CVEs (Version-Based — Cần xác minh thủ công)

> [!NOTE]
> **Rủi ro Backporting (Debian / Ubuntu / RHEL):** Các bản phân phối Linux thường backport bản vá bảo mật vào phiên bản hiện tại mà không nâng số version gốc. Cần kiểm tra kỹ `dpkg -l`, `rpm -qa` hoặc changelog của hệ điều hành trước khi kết luận hệ thống có lỗ hổng thực tế.

| Severity | CVE ID | Component | Version | CVSS | Summary | Source API |
|:---:|---|---|:---:|:---:|---|:---:|
| **`HIGH`** | `CVE-2008-3844` | `OpenSSH` | `10.0p2 Debian 7+deb13u4` | `9.3` | Certain Red Hat Enterprise Linux (RHEL) 4 and 5 packages for OpenSSH, as signed in August 2008 using a legitimate Red... | `NVD` |
| **`HIGH`** | `CVE-2023-51767` | `OpenSSH` | `10.0p2 Debian 7+deb13u4` | `7.0` | OpenSSH through 10.0, when common types of DRAM are used, might allow row hammer attacks (for authentication bypass) ... | `NVD` |
| **`HIGH`** | `CVE-2026-35385` | `OpenSSH` | `10.0p2 Debian 7+deb13u4` | `7.5` | In OpenSSH before 10.3, a file downloaded by scp may be installed setuid or setgid, an outcome contrary to some users... | `NVD` |
| **`HIGH`** | `CVE-2026-60002` | `OpenSSH` | `10.0p2 Debian 7+deb13u4` | `7.7` | ssh in OpenSSH before 10.4 can have a use-after-free when a server changes its host key during a key re-exchange. (Th... | `NVD` |
| **`HIGH`** | `CVE-2026-123158` | `OpenSSH` | `10.0p2 Debian 7+deb13u4` | `8.1` | sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authent... | `NVD` |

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
| `200` | [http://takeoff.htb](http://takeoff.htb) | Dashboard - HTB Airways Booking | nginx | 20358 B | Echo (Go), Go, HTMX (+1) | 0 |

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

Raw subprocess outputs:
- `raw/dir_search.json`
- `raw/ffuf_vhost.json`
- `raw/httpx_output.jsonl`
- `raw/katana_output.jsonl`
- `raw/nmap.xml`
- `raw/nuclei_output.jsonl`

---
*Report generated automatically by Web Recon CLI.*