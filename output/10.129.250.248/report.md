# Web Reconnaissance Report: `http://10.129.250.248`

> 🛡️ **Automated Recon & Security Assessment**  
> **Date & Time:** 2026-11-21 11:04:09  
> **Profile Applied:** `htb`  
> **Target Workspace:** `10.129.250.248`

---

## 1. Executive Summary

| Category | Findings | Status / Details |
|---|:---:|---|
| **Target Scope** | `http://10.129.250.248` | Base assessment target |
| **Open Ports** | `2` open | Web ports: `80` |
| **Vulnerabilities** | **`10`** total | Active Nuclei: `5`, Potential CVEs: `5` |
| **HTTP Config & Headers** | `4` present, `1` missing | CORS: `Safe` | `0` metadata paths |
| **HTTP Endpoints** | `1` unique | 1 scanned, 0 duplicates filtered |
| **Tech Stacks** | `1` detected | Nginx |
| **Virtual Hosts** | `Pending` | VHost fuzzing module not executed yet |
| **Directories & Files** | `59` discovered | Tool: `feroxbuster` (2 sensitive/backup) |
| **Crawled & JS Assets** | `127` crawled | 0 hidden APIs, 0 secrets in JS |

## 2. Open Ports & Services (Nmap)

> Scanned host `10.129.250.248` (IP: `10.129.250.248`). Found **2** open ports.

| Port | Protocol | State | Service | Product / Version | Web Service |
|:---:|:---:|:---:|---|---|:---:|
| **`22`** | tcp | `open` | `ssh` | OpenSSH 10.0p2 Debian 7+deb13u4 (protocol 2.0) | - |
| **`80`** | tcp | `open` | `http` | nginx | ✅ Web |

### Discovered Web URLs for Assessment Pipeline

- [http://10.129.250.248](http://10.129.250.248)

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

> Fuzzed `http://10.129.250.248` using `feroxbuster` (Discovered **59** paths).

### 🚨 Sensitive & High-Value Findings (Immediate Inspection)

> [!IMPORTANT]
> These paths match high-value targets (backups, configs, git metadata, admin consoles) requiring prioritized inspection:

| Status | Path | Length | Category |
|:---:|---|:---:|---|
| **`200`** | [/partials/dashboard](http://10.129.250.248/partials/dashboard) | 10693 B | **`Sensitive / Backup`** |
| **`200`** | [/dashboard](http://10.129.250.248/dashboard) | 18994 B | **`Sensitive / Backup`** |

### Accessible Pages & Endpoints (58)

| Status | Path | Length | Redirect |
|:---:|---|:---:|---|
| `200` | [/static/js/modal.js](http://10.129.250.248/static/js/modal.js) | 1380 B | - |
| `200` | [/static/js/seat-picker.js](http://10.129.250.248/static/js/seat-picker.js) | 898 B | - |
| `200` | [/static/js/profile-tabs.js](http://10.129.250.248/static/js/profile-tabs.js) | 686 B | - |
| `200` | [/sign-up](http://10.129.250.248/sign-up) | 2577 B | - |
| `200` | [/sign-in](http://10.129.250.248/sign-in) | 2419 B | - |
| `200` | [/static/js/htmx.min.js](http://10.129.250.248/static/js/htmx.min.js) | 48101 B | - |
| `200` | [/static/images/landing/hero.jpg](http://10.129.250.248/static/images/landing/hero.jpg) | 206269 B | - |
| `200` | [/static/images/sidenav/logo_resized.png](http://10.129.250.248/static/images/sidenav/logo_resized.png) | 149414 B | - |
| `200` | [/static/css/main.css](http://10.129.250.248/static/css/main.css) | 118720 B | - |
| `200` | [/](http://10.129.250.248/) | 9356 B | - |
| `200` | [/static/images/cards/auth-panel.jpg](http://10.129.250.248/static/images/cards/auth-panel.jpg) | 245474 B | - |
| `200` | [/static/images/body-background.png](http://10.129.250.248/static/images/body-background.png) | 690474 B | - |
| `200` | [/profile](http://10.129.250.248/profile) | 17693 B | - |
| `200` | [/partials/profile](http://10.129.250.248/partials/profile) | 9394 B | - |
| `200` | [/partials/check-in](http://10.129.250.248/partials/check-in) | 4911 B | - |
| `200` | [/partials/search](http://10.129.250.248/partials/search) | 12398 B | - |
| `200` | [/partials/notifications/badge](http://10.129.250.248/partials/notifications/badge) | 259 B | - |
| `200` | [/partials/payment-cards](http://10.129.250.248/partials/payment-cards) | 7739 B | - |
| `200` | [/static/images/destinations/north-haven-boardwalk.jpg](http://10.129.250.248/static/images/destinations/north-haven-boardwalk.jpg) | 115052 B | - |
| `200` | [/static/images/destinations/goldwater-sunset-west.jpg](http://10.129.250.248/static/images/destinations/goldwater-sunset-west.jpg) | 159015 B | - |
| `200` | [/payment-cards](http://10.129.250.248/payment-cards) | 16044 B | - |
| `200` | [/check-in](http://10.129.250.248/check-in) | 13211 B | - |
| `200` | [/notifications](http://10.129.250.248/notifications) | 13053 B | - |
| `200` | [/trips](http://10.129.250.248/trips) | 18756 B | - |
| `200` | [/partials/dashboard](http://10.129.250.248/partials/dashboard) | 10693 B | - |
| `200` | [/partials/trips](http://10.129.250.248/partials/trips) | 10459 B | - |
| `200` | [/dashboard](http://10.129.250.248/dashboard) | 18994 B | - |
| `200` | [/static/images/destinations/coronado-desert-adobe.jpg](http://10.129.250.248/static/images/destinations/coronado-desert-adobe.jpg) | 201699 B | - |
| `200` | [/static/images/destinations/pinecrest-cove-fog.jpg](http://10.129.250.248/static/images/destinations/pinecrest-cove-fog.jpg) | 126153 B | - |
| `200` | [/static/images/destinations/valor-alpine-summit.jpg](http://10.129.250.248/static/images/destinations/valor-alpine-summit.jpg) | 211431 B | - |
- _... and 28 more endpoints (view `directory.json`)_

## 6. Web Crawl & JavaScript Endpoints (Static Analysis)

### ⚡ API & High-Interest Endpoints (Forms, HTMX & JS)

| Method | Path / URL | Context | Parameters & Inputs | Source | Status |
|:---:|---|:---:|---|---|:---:|
| `GET` | [/partials/notifications/badge](http://10.129.250.248/partials/notifications/badge) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `POST` | [/newsletter/subscribe](http://10.129.250.248/newsletter/subscribe) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `400` |
| `GET` | [/partials/search](http://10.129.250.248/partials/search) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `GET` | [/search/results](http://10.129.250.248/search/results) | `form` | origin, destination, date, pax, class; [hidden: origin=HTB], [hidden: destination=GLW], [hidden: date=2026-11-21], [hidden: pax=1] | `http://10.129.250.248/partials/search` | - |
| `GET` | [/partials/payment-cards](http://10.129.250.248/partials/payment-cards) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `POST` | [/payment-cards](http://10.129.250.248/payment-cards) | `form` | pan, cardholder_name, exp_month, exp_year | `http://10.129.250.248/partials/payment-cards` | - |
| `GET` | [/partials/profile](http://10.129.250.248/partials/profile) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `POST` | [/profile/update](http://10.129.250.248/profile/update) | `htmx` | - | `http://10.129.250.248/partials/profile` | `200` |
| `POST` | [/profile/billing-address](http://10.129.250.248/profile/billing-address) | `htmx` | - | `http://10.129.250.248/partials/profile` | `200` |
| `GET` | [/profile/password-form](http://10.129.250.248/profile/password-form) | `htmx` | - | `http://10.129.250.248/partials/profile` | `200` |
| `POST` | [/profile/2fa/enable](http://10.129.250.248/profile/2fa/enable) | `htmx` | - | `http://10.129.250.248/partials/profile` | `200` |
| `POST` | [/profile/2fa/disable](http://10.129.250.248/profile/2fa/disable) | `htmx` | - | `http://10.129.250.248/partials/profile` | `200` |
| `GET` | [/partials/dashboard](http://10.129.250.248/partials/dashboard) | `htmx` | - | `http://10.129.250.248/payment-cards` | `200` |
| `GET` | [/partials/trips](http://10.129.250.248/partials/trips) | `htmx` | - | `http://10.129.250.248/payment-cards` | `200` |
| `GET` | [/partials/check-in](http://10.129.250.248/partials/check-in) | `htmx` | - | `http://10.129.250.248/payment-cards` | `200` |
| `GET` | [/partials/boards](http://10.129.250.248/partials/boards) | `htmx` | - | `http://10.129.250.248/payment-cards` | `200` |
| `GET` | [/trips?filter=past](http://10.129.250.248/trips?filter=past) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `GET` | [/partials/trips?filter=upcoming](http://10.129.250.248/partials/trips?filter=upcoming) | `htmx` | - | `http://10.129.250.248/trips?filter=past` | - |
| `GET` | [/partials/trips?filter=past](http://10.129.250.248/partials/trips?filter=past) | `htmx` | - | `http://10.129.250.248/trips?filter=past` | `200` |
| `GET` | [/partials/trips?filter=all](http://10.129.250.248/partials/trips?filter=all) | `htmx` | - | `http://10.129.250.248/trips?filter=past` | `200` |
| `GET` | [/cities/ATR](http://10.129.250.248/cities/ATR) | `htmx` | - | `http://10.129.250.248/trips?filter=past` | `200` |
| `GET` | [/cities/GLW](http://10.129.250.248/cities/GLW) | `htmx` | - | `http://10.129.250.248/trips?filter=past` | `200` |
| `GET` | [/cities/VLR](http://10.129.250.248/cities/VLR) | `htmx` | - | `http://10.129.250.248/trips?filter=past` | `200` |
| `GET` | [/cities/PCH](http://10.129.250.248/cities/PCH) | `htmx` | - | `http://10.129.250.248/trips?filter=past` | `200` |
| `GET` | [/cities/NHV](http://10.129.250.248/cities/NHV) | `htmx` | - | `http://10.129.250.248/trips?filter=past` | `200` |
| `GET` | [/cities/CRN](http://10.129.250.248/cities/CRN) | `htmx` | - | `http://10.129.250.248/trips?filter=past` | `200` |
| `GET` | [/notifications](http://10.129.250.248/notifications) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `GET` | [/trips?filter=upcoming](http://10.129.250.248/trips?filter=upcoming) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `GET` | [/logout](http://10.129.250.248/logout) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `POST` | [/sign-in](http://10.129.250.248/sign-in) | `form` | email, password, remember | `http://10.129.250.248/logout` | - |
| `GET` | [/check-in](http://10.129.250.248/check-in) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `GET` | [/profile](http://10.129.250.248/profile) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `GET` | [/trips](http://10.129.250.248/trips) | `crawl_request` | - | `http://10.129.250.248/dashboard` | - |
| `GET` | [/search](http://10.129.250.248/search) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `POST` | [/profile/password](http://10.129.250.248/profile/password) | `htmx` | - | `http://10.129.250.248/profile/password-form` | `400` |
| `GET` | [/profile/password-cancel](http://10.129.250.248/profile/password-cancel) | `htmx` | - | `http://10.129.250.248/profile/password-form` | `200` |
| `GET` | [/dashboard](http://10.129.250.248/dashboard) | `crawl_request` | - | `http://10.129.250.248` | - |
| `POST` | [/sign-up](http://10.129.250.248/sign-up) | `form` | name, email, password, terms | `http://10.129.250.248/sign-up` | - |
| `GET` | [/boards](http://10.129.250.248/boards) | `crawl_request` | - | `http://10.129.250.248/dashboard` | `200` |
| `GET` | [/airports/PCH](http://10.129.250.248/airports/PCH) | `crawl_request` | - | `http://10.129.250.248/partials/boards` | `200` |
| `GET` | [/airports/VLR](http://10.129.250.248/airports/VLR) | `crawl_request` | - | `http://10.129.250.248/partials/boards` | `200` |
| `GET` | [/airports/STM](http://10.129.250.248/airports/STM) | `crawl_request` | - | `http://10.129.250.248/partials/boards` | `200` |
| `GET` | [/airports/NHV](http://10.129.250.248/airports/NHV) | `crawl_request` | - | `http://10.129.250.248/partials/boards` | `200` |
| `GET` | [/airports/MRS](http://10.129.250.248/airports/MRS) | `crawl_request` | - | `http://10.129.250.248/partials/boards` | `200` |
| `GET` | [/airports/HTB](http://10.129.250.248/airports/HTB) | `crawl_request` | - | `http://10.129.250.248/partials/boards` | `200` |
| `GET` | [/search?origin=PCH](http://10.129.250.248/search?origin=PCH) | `crawl_request` | - | `http://10.129.250.248/airports/PCH` | `200` |
| `GET` | [/search?origin=VLR](http://10.129.250.248/search?origin=VLR) | `crawl_request` | - | `http://10.129.250.248/airports/VLR` | `200` |
| `GET` | [/airports/GLW](http://10.129.250.248/airports/GLW) | `crawl_request` | - | `http://10.129.250.248/partials/boards` | `200` |
| `GET` | [/search?origin=STM](http://10.129.250.248/search?origin=STM) | `crawl_request` | - | `http://10.129.250.248/airports/STM` | `200` |
| `GET` | [/search?destination=VLR](http://10.129.250.248/search?destination=VLR) | `crawl_request` | - | `http://10.129.250.248/airports/VLR` | `200` |
| `GET` | [/airports/GLD](http://10.129.250.248/airports/GLD) | `crawl_request` | - | `http://10.129.250.248/partials/boards` | `200` |
| `GET` | [/search?origin=NHV](http://10.129.250.248/search?origin=NHV) | `crawl_request` | - | `http://10.129.250.248/airports/NHV` | `200` |
| `GET` | [/search?origin=MRS](http://10.129.250.248/search?origin=MRS) | `crawl_request` | - | `http://10.129.250.248/airports/MRS` | `200` |
| `GET` | [/search?origin=HTB](http://10.129.250.248/search?origin=HTB) | `crawl_request` | - | `http://10.129.250.248/airports/HTB` | `200` |
| `GET` | [/trips?filter=all](http://10.129.250.248/trips?filter=all) | `crawl_request` | - | `http://10.129.250.248/trips?filter=past` | `200` |
| `GET` | [/search?destination=HTB](http://10.129.250.248/search?destination=HTB) | `crawl_request` | - | `http://10.129.250.248/airports/HTB` | `200` |
| `GET` | [/search?destination=MRS](http://10.129.250.248/search?destination=MRS) | `crawl_request` | - | `http://10.129.250.248/airports/MRS` | `200` |
| `GET` | [/search?destination=NHV](http://10.129.250.248/search?destination=NHV) | `crawl_request` | - | `http://10.129.250.248/airports/NHV` | `200` |
| `GET` | [/search?destination=GLW](http://10.129.250.248/search?destination=GLW) | `crawl_request` | - | `http://10.129.250.248/airports/GLW` | `200` |
| `GET` | [/search?origin=GLW](http://10.129.250.248/search?origin=GLW) | `crawl_request` | - | `http://10.129.250.248/airports/GLW` | `200` |
| `GET` | [/search?destination=PCH](http://10.129.250.248/search?destination=PCH) | `crawl_request` | - | `http://10.129.250.248/airports/PCH` | `200` |
| `GET` | [/search?destination=STM](http://10.129.250.248/search?destination=STM) | `crawl_request` | - | `http://10.129.250.248/airports/STM` | `200` |
| `GET` | [/search?origin=GLD](http://10.129.250.248/search?origin=GLD) | `crawl_request` | - | `http://10.129.250.248/airports/GLD` | `200` |
| `GET` | [/airports/CRN](http://10.129.250.248/airports/CRN) | `crawl_request` | - | `http://10.129.250.248/partials/boards` | `200` |
| `GET` | [/search?destination=GLD](http://10.129.250.248/search?destination=GLD) | `crawl_request` | - | `http://10.129.250.248/airports/GLD` | `200` |
| `GET` | [/airports/ATR](http://10.129.250.248/airports/ATR) | `crawl_request` | - | `http://10.129.250.248/partials/boards` | `200` |
| `GET` | [/search/results?origin=HTB&destination=CRN&date=2026-11-21](http://10.129.250.248/search/results?origin=HTB&destination=CRN&date=2026-11-21) | `crawl_request` | - | `http://10.129.250.248/partials/search` | `200` |
| `GET` | [/search/results?date=2026-11-18&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-18&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?origin=HTB&destination=CRN&date=2026-11-21` | `200` |
| `GET` | [/search/results?date=2026-11-20&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-20&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?origin=HTB&destination=CRN&date=2026-11-21` | `200` |
| `GET` | [/search/results?date=2026-11-22&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-22&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?origin=HTB&destination=CRN&date=2026-11-21` | `200` |
| `GET` | [/search/results?date=2026-11-24&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-24&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?origin=HTB&destination=CRN&date=2026-11-21` | `200` |
| `GET` | [/search/results?date=2026-11-21&destination=NHV&origin=HTB](http://10.129.250.248/search/results?date=2026-11-21&destination=NHV&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?origin=HTB&destination=CRN&date=2026-11-21` | - |
| `GET` | [/search/results?date=2026-11-21&destination=GLD&origin=HTB](http://10.129.250.248/search/results?date=2026-11-21&destination=GLD&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?origin=HTB&destination=CRN&date=2026-11-21` | `200` |
| `GET` | [/search/results?date=2026-11-21&destination=VLR&origin=HTB](http://10.129.250.248/search/results?date=2026-11-21&destination=VLR&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?origin=HTB&destination=CRN&date=2026-11-21` | - |
| `GET` | [/search/results?date=2026-11-21&destination=ATR&origin=HTB](http://10.129.250.248/search/results?date=2026-11-21&destination=ATR&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?origin=HTB&destination=CRN&date=2026-11-21` | - |
| `GET` | [/search/results?origin=HTB&destination=GLW&date=2026-11-21](http://10.129.250.248/search/results?origin=HTB&destination=GLW&date=2026-11-21) | `crawl_request` | - | `http://10.129.250.248/partials/search` | `200` |
| `GET` | [/search/results?origin=HTB&destination=ATR&date=2026-11-21](http://10.129.250.248/search/results?origin=HTB&destination=ATR&date=2026-11-21) | `crawl_request` | - | `http://10.129.250.248/partials/search` | `200` |
| `GET` | [/search/results?origin=HTB&destination=NHV&date=2026-11-21](http://10.129.250.248/search/results?origin=HTB&destination=NHV&date=2026-11-21) | `crawl_request` | - | `http://10.129.250.248/partials/search` | `200` |
| `GET` | [/search/results?origin=HTB&destination=PCH&date=2026-11-21](http://10.129.250.248/search/results?origin=HTB&destination=PCH&date=2026-11-21) | `crawl_request` | - | `http://10.129.250.248/partials/search` | `200` |
| `GET` | [/search/results?origin=HTB&destination=VLR&date=2026-11-21](http://10.129.250.248/search/results?origin=HTB&destination=VLR&date=2026-11-21) | `crawl_request` | - | `http://10.129.250.248/partials/search` | `200` |
| `POST` | [/book/start](http://10.129.250.248/book/start) | `form` | seat_ids; [hidden: schedule_id=8178], [hidden: schedule_id=6880], [hidden: schedule_id=6303], [hidden: schedule_id=8536] | `http://10.129.250.248/schedules/8178` | - |
| `GET` | [/search/results?date=2026-11-17&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-17&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-20&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-19&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-19&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-20&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-21&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-21&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-20&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-23&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-23&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-20&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-20&destination=NHV&origin=HTB](http://10.129.250.248/search/results?date=2026-11-20&destination=NHV&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-20&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-20&destination=GLD&origin=HTB](http://10.129.250.248/search/results?date=2026-11-20&destination=GLD&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-20&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-20&destination=VLR&origin=HTB](http://10.129.250.248/search/results?date=2026-11-20&destination=VLR&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-20&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-20&destination=ATR&origin=HTB](http://10.129.250.248/search/results?date=2026-11-20&destination=ATR&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-20&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-25&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-25&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-24&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-27&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-27&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-24&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-24&destination=NHV&origin=HTB](http://10.129.250.248/search/results?date=2026-11-24&destination=NHV&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-24&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-24&destination=GLD&origin=HTB](http://10.129.250.248/search/results?date=2026-11-24&destination=GLD&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-24&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-24&destination=VLR&origin=HTB](http://10.129.250.248/search/results?date=2026-11-24&destination=VLR&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-24&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-24&destination=ATR&origin=HTB](http://10.129.250.248/search/results?date=2026-11-24&destination=ATR&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-24&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-22&destination=NHV&origin=HTB](http://10.129.250.248/search/results?date=2026-11-22&destination=NHV&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-22&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-22&destination=GLD&origin=HTB](http://10.129.250.248/search/results?date=2026-11-22&destination=GLD&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-22&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-22&destination=VLR&origin=HTB](http://10.129.250.248/search/results?date=2026-11-22&destination=VLR&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-22&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-22&destination=ATR&origin=HTB](http://10.129.250.248/search/results?date=2026-11-22&destination=ATR&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-22&destination=CRN&origin=HTB` | - |
| `GET` | [/search?destination=CRN](http://10.129.250.248/search?destination=CRN) | `crawl_request` | - | `http://10.129.250.248/airports/CRN` | `200` |
| `GET` | [/search/results?date=2026-11-15&destination=CRN&origin=HTB](http://10.129.250.248/search/results?date=2026-11-15&destination=CRN&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-18&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-18&destination=NHV&origin=HTB](http://10.129.250.248/search/results?date=2026-11-18&destination=NHV&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-18&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-18&destination=GLD&origin=HTB](http://10.129.250.248/search/results?date=2026-11-18&destination=GLD&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-18&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-18&destination=VLR&origin=HTB](http://10.129.250.248/search/results?date=2026-11-18&destination=VLR&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-18&destination=CRN&origin=HTB` | - |
| `GET` | [/search/results?date=2026-11-18&destination=ATR&origin=HTB](http://10.129.250.248/search/results?date=2026-11-18&destination=ATR&origin=HTB) | `htmx` | - | `http://10.129.250.248/search/results?date=2026-11-18&destination=CRN&origin=HTB` | - |
| `GET` | [/search?origin=ATR](http://10.129.250.248/search?origin=ATR) | `crawl_request` | - | `http://10.129.250.248/airports/ATR` | `200` |
| `GET` | [/search?destination=ATR](http://10.129.250.248/search?destination=ATR) | `crawl_request` | - | `http://10.129.250.248/airports/ATR` | `200` |
| `GET` | [/search?origin=CRN](http://10.129.250.248/search?origin=CRN) | `crawl_request` | - | `http://10.129.250.248/airports/CRN` | `200` |

### 📜 Discovered JavaScript Files

| Script URL | Source Page | Status |
|---|---|:---:|
| [/static/js/seat-picker.js](http://10.129.250.248/static/js/seat-picker.js) | `http://10.129.250.248/dashboard` | `200` |
| [/static/js/modal.js](http://10.129.250.248/static/js/modal.js) | `http://10.129.250.248/dashboard` | `200` |
| [/static/js/airport-picker.js](http://10.129.250.248/static/js/airport-picker.js) | `http://10.129.250.248/dashboard` | `404` |
| [/static/js/profile-tabs.js](http://10.129.250.248/static/js/profile-tabs.js) | `http://10.129.250.248/dashboard` | `200` |
| [/static/js/htmx.min.js](http://10.129.250.248/static/js/htmx.min.js) | `http://10.129.250.248/dashboard` | `200` |

### 🌐 Standard Application URLs (14)

- `GET` [/payment-cards](http://10.129.250.248/payment-cards)
- `GET` [/sign-in](http://10.129.250.248/sign-in)
- `GET` [/sign-up](http://10.129.250.248/sign-up)
- `GET` [/org%5C.htm](http://10.129.250.248/org%5C.htm)
- `GET` [/schedules/8178](http://10.129.250.248/schedules/8178)
- `GET` [/schedules/6880](http://10.129.250.248/schedules/6880)
- `GET` [/schedules/6303](http://10.129.250.248/schedules/6303)
- `GET` [/schedules/8536](http://10.129.250.248/schedules/8536)
- `GET` [/schedules/8179](http://10.129.250.248/schedules/8179)
- `GET` [/schedules/6304](http://10.129.250.248/schedules/6304)
- `GET` [/schedules/5888](http://10.129.250.248/schedules/5888)
- `GET` [/schedules/5890](http://10.129.250.248/schedules/5890)
- `GET` [/schedules/5889](http://10.129.250.248/schedules/5889)
- `GET` [/schedules/6302](http://10.129.250.248/schedules/6302)

## 7. Vulnerability Assessment

### 🎯 Active Findings (Nuclei) — Security Vulnerabilities & Findings

| Severity | Vulnerability Name | Matched URL | CVE / CVSS | Template ID |
|:---:|---|---|:---:|---|
| **`INFO`** | HTTP Missing Security Headers | [http://10.129.250.248/dashboard](http://10.129.250.248/dashboard) | - | `http-missing-security-headers` |
| **`INFO`** | HTTP Missing Security Headers | [http://10.129.250.248](http://10.129.250.248) | - | `http-missing-security-headers` |
| **`INFO`** | SSH SHA-1 HMAC Algorithms Enabled | [10.129.250.248:22](10.129.250.248:22) | - | `ssh-sha1-hmac-algo` |
| **`INFO`** | Weak Content Security Policy - Detect | [http://10.129.250.248](http://10.129.250.248) | - | `weak-csp-detect` |
| **`INFO`** | XSS-Protection Header - Cross-Site Scripting | [http://10.129.250.248](http://10.129.250.248) | - | `xss-deprecated-header` |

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

**Identified Technologies:** `Nginx`

### Discovered HTTP Endpoints (Deduplicated)

| Status | URL | Page Title | Web Server | Length | Tech | Dups |
|:---:|---|---|---|:---:|---|:---:|
| `200` | [http://10.129.250.248](http://10.129.250.248) | Dashboard - HTB Airways Booking | nginx | 18994 B | Nginx | 0 |

## 9. Artifacts & Evidence Files

Structured JSON datasets for automated workflows:
- **Parsed `nmap` Data:** [`nmap.json`](nmap.json)
- **Parsed `vuln` Data:** [`vuln.json`](vuln.json)
- **Parsed `cve` Data:** [`cve.json`](cve.json)
- **Parsed `http_checks` Data:** [`http_checks.json`](http_checks.json)
- **Parsed `fingerprint` Data:** [`fingerprint.json`](fingerprint.json)
- **Parsed `directory` Data:** [`directory.json`](directory.json)
- **Parsed `crawl` Data:** [`crawl.json`](crawl.json)
- **Parsed `js_analysis` Data:** [`js_analysis.json`](js_analysis.json)

Raw subprocess outputs:
- `raw/dir_search.json`
- `raw/httpx_output.jsonl`
- `raw/katana_output.jsonl`
- `raw/nmap.xml`
- `raw/nuclei_output.jsonl`

---
*Report generated automatically by Web Recon CLI.*