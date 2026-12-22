# Web Reconnaissance Report: `10.129.250.248`

> 🛡️ **Automated HTB Recon & Exploitation Notes**  
> **Date & Time:** 2026-12-20 14:50:05  
> **Target Workspace:** `10.129.250.248`

---

## 1. Executive Summary

| Category | Findings | Status / Details |
|---|:---:|---|
| **Target Scope** | `10.129.250.248` | Base assessment target |
| **Open Ports** | `0` open | Web ports: `None` |
| **Vulnerabilities** | **`6`** total | Active Nuclei: `6`, Potential CVEs: `0` |
| **HTTP Checks** | `0` metadata paths | CORS: `Safe` | Risky methods: `0` |
| **HTTP Endpoints** | `1` unique | 1 scanned, 0 duplicates filtered |
| **Tech Stack** | `4` detected | Echo (Go), Go, HTMX, Nginx |
| **Virtual Hosts** | `Pending` | VHost fuzzing module not executed yet |
| **Directories & Files** | `13` discovered | Tool: `feroxbuster` |
| **Crawled & JS Assets** | `9` crawled | 0 hidden APIs, 0 secrets in JS |

## 3. Quick HTTP Checks

### 🌐 HTTP Methods & CORS Configuration

- **Allowed Methods:** `GET`, `OPTIONS`
- **CORS Assessment:** `ACAO: None` (Standard)

## 5. Directory & File Fuzzing Results

> Fuzzed `http://10.129.250.248` using `feroxbuster` (Discovered **13** paths, **8** logic endpoints, **5** static assets).

> ℹ️ **5** file tài nguyên media/tĩnh (.jpg, .png, .svg, .css, .woff...) đã được ẩn mặc định. Xem đầy đủ trong `directory.json`.

### Accessible Logic Endpoints (7)

| Status | Path | Length | Redirect |
|:---:|---|:---:|---|
| `200` | [/static/js/modal.js](http://10.129.250.248/static/js/modal.js) | 1380 B | - |
| `200` | [/sign-in](http://10.129.250.248/sign-in) | 2419 B | - |
| `200` | [/static/js/profile-tabs.js](http://10.129.250.248/static/js/profile-tabs.js) | 686 B | - |
| `200` | [/static/js/seat-picker.js](http://10.129.250.248/static/js/seat-picker.js) | 898 B | - |
| `200` | [/sign-up](http://10.129.250.248/sign-up) | 2577 B | - |
| `200` | [/static/js/htmx.min.js](http://10.129.250.248/static/js/htmx.min.js) | 48101 B | - |
| `200` | [/](http://10.129.250.248/) | 9356 B | - |

## 6. Web Crawl & JavaScript Endpoints (Static Analysis)

### ⚡ API & High-Interest Endpoints (Forms, HTMX & JS)

| Method | Path / URL | Context | Parameters & Inputs | Source | Status |
|:---:|---|:---:|---|---|:---:|
| `POST` | [/sign-in](http://10.129.250.248/sign-in) | `form` | email, password, remember | `http://10.129.250.248/sign-in` | - |
| `POST` | [/sign-up](http://10.129.250.248/sign-up) | `form` | name, email, password, terms | `http://10.129.250.248/sign-up` | - |

### 📜 Discovered JavaScript Files

| Script URL | Source Page | Status |
|---|---|:---:|
| [/static/js/profile-tabs.js](http://10.129.250.248/static/js/profile-tabs.js) | `http://10.129.250.248` | `200` |
| [/static/js/modal.js](http://10.129.250.248/static/js/modal.js) | `http://10.129.250.248` | `200` |
| [/static/js/airport-picker.js](http://10.129.250.248/static/js/airport-picker.js) | `http://10.129.250.248` | `404` |
| [/static/js/seat-picker.js](http://10.129.250.248/static/js/seat-picker.js) | `http://10.129.250.248` | `200` |
| [/static/js/htmx.min.js](http://10.129.250.248/static/js/htmx.min.js) | `http://10.129.250.248` | `200` |

### 🌐 Standard Application URLs (2)

- `GET` [/sign-in](http://10.129.250.248/sign-in)
- `GET` [/sign-up](http://10.129.250.248/sign-up)

## 7. Vulnerability Assessment

### 🎯 Active Findings (Nuclei) — Security Vulnerabilities & Findings

| Severity | Vulnerability Name | Matched URL | CVE / CVSS | Template ID |
|:---:|---|---|:---:|---|
| **`INFO`** | HTTP Missing Security Headers | [http://10.129.250.248/dashboard](http://10.129.250.248/dashboard) | - | `http-missing-security-headers` |
| **`INFO`** | HTTP Missing Security Headers | [http://10.129.250.248](http://10.129.250.248) | - | `http-missing-security-headers` |
| **`INFO`** | OpenSSH Service - Detect | [10.129.250.248:22](10.129.250.248:22) | - | `openssh-detect` |
| **`INFO`** | SSH SHA-1 HMAC Algorithms Enabled | [10.129.250.248:22](10.129.250.248:22) | - | `ssh-sha1-hmac-algo` |
| **`INFO`** | Weak Content Security Policy - Detect | [http://10.129.250.248](http://10.129.250.248) | - | `weak-csp-detect` |
| **`INFO`** | XSS-Protection Header - Cross-Site Scripting | [http://10.129.250.248](http://10.129.250.248) | - | `xss-deprecated-header` |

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
| `200` | [http://10.129.250.248](http://10.129.250.248) | Book a Seat, See the World - HTB Airways Booking | nginx | 9356 B | Echo (Go), Go, HTMX (+1) | 0 |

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
- `raw/.nuclei_tier1.done`
- `raw/dir_search.json`
- `raw/httpx_output.jsonl`
- `raw/katana_output.jsonl`
- `raw/nmap.xml`
- `raw/nuclei_output.jsonl`

---
*Report generated automatically by Web Recon CLI.*