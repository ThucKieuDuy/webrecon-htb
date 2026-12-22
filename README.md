# WebRecon (`webrecon` / `recon`)

> **Phiên bản:** `1.1.0` | **Yêu cầu:** Python `>= 3.9`
Công cụ CLI tự động hóa toàn diện quy trình trinh sát web (Web Reconnaissance) và hỗ trợ đánh giá lỗ hổng, được thiết kế tối ưu **100% cho môi trường Hack The Box (HTB) & Private Labs**.

---

[![Video demo & trình bày trên YouTube](https://img.shields.io/badge/YouTube-Video%20demo%20%26%20tr%C3%ACnh%20b%C3%A0y-red?logo=youtube)](https://www.youtube.com/watch?v=K8L9noqXVec)

## Mục lục

1. [Tính năng nổi bật](#1-tính-năng-nổi-bật)
2. [Kiến trúc dự án](#2-kiến-trúc-dự-án)
3. [Luồng hoạt động Pipeline](#3-luồng-hoạt-động-pipeline)
4. [Cài đặt & Kiểm tra môi trường](#4-cài-đặt--kiểm-tra-môi-trường)
5. [Tích hợp Burp Suite Pro & Burp Cookie Bridge](#5-tích-hợp-burp-suite-pro--burp-cookie-bridge)
6. [Tham chiếu lệnh CLI đầy đủ](#6-tham-chiếu-lệnh-cli-đầy-đủ)
7. [Cấu hình `config.yaml`](#7-cấu-hình-configyaml)
8. [Cấu trúc Workspace & Báo cáo Output](#8-cấu-trúc-workspace--báo-cáo-output)
9. [Kiểm thử (Unit Tests)](#9-kiểm-thử-unit-tests)
10. [Xử lý sự cố thường gặp (Troubleshooting)](#10-xử-lý-sự-cố-thường-gặp-troubleshooting)

---

## 1. Tính năng nổi bật

- **Điều phối Pipeline Modular (`PipelineOrchestrator` & `TargetQueue`):**
  - Tách biệt hoàn toàn logic điều phối (`recon/core/orchestrator.py`) khỏi tầng CLI (`recon/cli.py`).
  - Hàng đợi mục tiêu động (`TargetQueue`) tự động chống trùng lặp, hỗ trợ quét đa cổng web và mặc định **tự động quét nối tiếp các Virtual Host mới phát hiện** (giới hạn an toàn qua `--max-vhosts`, tắt bằng `--no-scan-vhosts`).
  - **Tự động phát hiện Domain từ IP thuần:** Khi quét trực tiếp IP mà không truyền `--domain`, công cụ tự dò tên miền từ HTTP `Location` redirect hoặc chứng chỉ TLS/SSL (`discover_domain_from_ip`) và hỗ trợ tự cập nhật `/etc/hosts` (`--update-hosts`).
  - **Tối ưu chống quét thừa & chống đè Workspace:**
    - *HTTP Fallback Probe:* Tự dùng `httpx -l` dò các cổng `open` lạ từ `nmap.json` (chưa gắn cờ `is_web` và không thuộc danh sách dịch vụ phi-HTTP như SSH/FTP/DB) để không bỏ sót dịch vụ web chạy trên cổng không chuẩn.
    - *Dead-Target Short-Circuit:* Tự động bỏ qua Bước 2–7a nếu Bước 1 (`fingerprint`) không ghi nhận endpoint HTTP sống nào.
    - *Same-Host HTTP/HTTPS Dedup:* Tự nhận diện khi `http://` và `https://` trên cùng một host phục vụ cùng một ứng dụng (cùng status, cùng title, chênh lệch content-length `< 5%`) để bỏ qua Bước 2–7 trùng lặp (tắt bằng `--no-dedup-scheme`).
    - *Multi-Scheme Workspace Isolation & Nmap Sync:* Tự tách thư mục workspace kèm `scheme_port` khi cùng host có nhiều scheme/cổng xung đột, đồng thời đồng bộ `nmap.json` vào từng workspace con để tránh lỗi Split-Workspace.
- **Tích hợp Burp Suite Pro Proxy (`--proxy`):**
  - Kiểm tra kết nối TCP **fail-fast** trước khi chạy bất kỳ module nào (thoát ngay với exit code `1` nếu Burp chưa mở).
  - Định tuyến thông minh theo đặc thù từng công cụ: `httpx`, `katana`, `http_checks`, tải JS đi qua proxy (tự bỏ qua lỗi chứng chỉ TLS MITM); `ffuf` / `feroxbuster` luôn dùng **Replay Hits** (`-replay-proxy` / `--replay-proxy`) để chỉ đẩy các đường dẫn hợp lệ vào Burp Site Map mà không làm treo Burp vì rác 404; `nuclei` luôn chạy trực tiếp.
- **Burp Cookie Bridge & Quét nhanh sau đăng nhập (`--auth-fast`):**
  - Extension Java Montoya (`webrecon-cookie-bridge.jar`) mở HTTP bridge nội bộ tại `http://127.0.0.1:8899`, giúp `webrecon` tự lấy cookie và `Authorization` token mới nhất từ Burp khi người dùng không truyền `--cookie`/`--auth-header`.
  - Chế độ `--auth-fast` bỏ qua các bước recon công khai nặng, kiểm tra phiên xác thực bằng `verify_auth_session()` theo cơ chế **fail-fast** (dừng ngay nếu gặp `401` hoặc redirect `/login`), sau đó chạy mới `crawl` → `js-analyze` → tổng hợp tham số `params.json` → cập nhật `report.md`.
- **Checkpoint & Native Intra-Module Resume (`--resume`, `--force`):**
  - Xác thực các file `<module>.json` bằng Pydantic (`extra="ignore"` chống vỡ schema khi nâng cấp phiên bản) để bỏ qua các bước đã hoàn thành.
  - Hỗ trợ **Native Resume** ngay bên trong `feroxbuster` (file `.state` lưu trong `output/<target>/raw/`, tự gộp sạch JSONL chống dính `}{`) và `nuclei` (`nuclei_tier1.resume`, `nuclei_tier2.resume` kèm `.done` marker), chuyển tiếp tín hiệu `SIGINT` (5s) khi nhấn `Ctrl+C`.
- **Nhận diện công nghệ đa tầng & Fuzzing thông minh:**
  - `TechDetector` kết hợp `recon/rules/tech_signatures.yaml` nhận diện công nghệ từ HTTP Headers, DOM/HTML, Cookies, Favicon MurmurHash3 và Nmap service banners.
  - **Smart Extensions:** Tự suy luận đuôi file fuzzing (`.php`, `.aspx`, `.asp`, `.jsp`, `.py`, `.html`, `.rb`, `.js`, `.json`) từ tech stack phát hiện được trong `fingerprint.json` nếu `extensions` trong `config.yaml` để trống.
  - **Smart 401 Filtering:** Tự động loại bỏ mã `401` khỏi bộ lọc directory fuzzing nếu mục tiêu trả về `401 Unauthorized` mà chưa truyền thông tin xác thực.
- **Smart Headless SPA Crawling:**
  - `katana` hỗ trợ `--headless` (`-hl -nos -xhr`) và **tự động kích hoạt chế độ headless** nếu crawl HTTP thông thường thu về `< 3` URL trên mục tiêu có dấu hiệu SPA (`React`, `Vue`, `Angular`, `Next.js`, `Nuxt`, `Svelte`, `Vite`).
- **Phân tích sâu HTML/JS & Giải mã chuỗi nâng cao:**
  - Bóc tách `<form>` (bao gồm `hidden_params`), thuộc tính HTMX (`hx-*`), lời gọi `fetch`/`axios`/`xhr`, phát hiện hardcoded secrets và file Source Map (`.map`).
  - `encoded_detector.py` tính entropy và giải mã chuỗi Base64, Base64URL, URL-encoded Base64, Hex, JWT (nhận diện payload Go `gob`, JSON, PHP/Java serialized), đồng thời lọc nhiễu SRI hash, Webpack chunk hash và magic bytes ảnh/font.
- **Nuclei 2 Tầng (`--dast` opt-in) & SearchSploit cục bộ chống False Positive:**
  - **Nuclei Tầng 1 (`-u`, mặc định):** Quét template cấp host/root dựa trên tech stack gộp từ `fingerprint.json` + `crawl.json` + `nmap.json` + `base_tags`. Khi chỉ thấy reverse proxy (`nginx`, `apache`, `haproxy`, `traefik`, `varnish`, `envoy`, `iis`), tự động bổ sung `cve, panel, token, takeover` để tránh bỏ sót lỗ hổng backend.
  - **Nuclei Tầng 2 (`-l -dast`, opt-in qua `--dast`):** Mặc định **tắt** để tối ưu tốc độ; khi bật, gom và chống trùng lặp theo cấu trúc đường dẫn RESTful (`{id}`, `{uuid}`, `{code}`) các URL có query params (`?k=v`) từ `params.json`, `crawl.json`, `js_analysis.json`, `directory.json` (tối đa `max_dast_urls`).
  - **Local SearchSploit (`searchsploit`):** Tra cứu Exploit-DB hoàn toàn **offline** (không gọi API mạng), có bộ lọc loại bỏ dương tính giả (`/webapps/` và sản phẩm khác họ) cho các runtime lõi như Apache HTTP Server, PHP, Nginx, OpenSSL, OpenSSH.
- **Báo cáo Markdown cộng dồn (`report.md`):** Tự động hợp nhất kết quả từ mọi module chạy lẻ hoặc chạy toàn pipeline vào một tài liệu chuẩn hóa, tương thích trực tiếp với Obsidian và Notion.

---

## 2. Kiến trúc dự án

```text
.
├── config.yaml                           # Cấu hình phẳng tối ưu cho HTB Lab
├── pyproject.toml                        # Khai báo package (webrecon / recon) & dependencies
├── requirements.txt                      # Danh sách thư viện Python cốt lõi
├── scripts/
│   └── check_env.py                      # Script kiểm tra môi trường độc lập (chỉ dùng stdlib)
├── burp_extension/
│   ├── build.sh                          # Script biên dịch extension bằng JDK 17+ & Montoya API
│   ├── dist/
│   │   └── webrecon-cookie-bridge.jar    # File JAR build sẵn để nạp trực tiếp vào Burp Suite
│   └── src/webrecon/burp/
│       └── CookieBridgeExtension.java    # Mã nguồn Burp Extension (HTTP Bridge 127.0.0.1:8899)
├── recon/
│   ├── __init__.py                       # Khai báo __version__
│   ├── cli.py                            # Entry point CLI (Typer) — 11 lệnh con & global options
│   ├── config.py                         # Schema Pydantic phẳng (extra="ignore") cho config.yaml
│   ├── core/
│   │   ├── orchestrator.py               # PipelineOrchestrator, TargetQueue, Checkpoint/Resume, --auth-fast
│   │   ├── burp_bridge.py                # Client hỏi session cookie/token từ Burp Cookie Bridge
│   │   ├── proxy.py                      # Fail-fast TCP proxy check & helper proxy/TLS
│   │   ├── runner.py                     # CommandRunner (shell=False, timeout, SIGINT 5s)
│   │   ├── checker.py                    # Kiểm tra binary trong $PATH (phát hiện xung đột Python httpx)
│   │   ├── target.py                     # Chuẩn hóa tên target & quản lý workspace output/<target>/
│   │   ├── hosts.py                      # Kiểm tra, tự động phát hiện domain & cập nhật /etc/hosts
│   │   ├── tech_detector.py              # Nhận diện công nghệ đa tầng (Header/DOM/Cookie/Favicon/Banner)
│   │   ├── extractor.py                  # Parser HTML (Form, hidden_params, HTMX) & JS endpoint extractor
│   │   └── encoded_detector.py           # Phân tích entropy & giải mã JWT/Hex/Base64/Gob kèm lọc nhiễu
│   ├── modules/
│   │   ├── portscan.py                   # Bước 0: Nmap (-sV -oX)
│   │   ├── fingerprint.py                # Bước 1: ProjectDiscovery httpx (-u / -l)
│   │   ├── http_checks.py                # Bước 2: OPTIONS, CORS, Anti Soft-404, verify_auth_session()
│   │   ├── vhost.py                      # Bước 3: ffuf VHost fuzzing (-ac, Replay Proxy)
│   │   ├── directory.py                  # Bước 4: feroxbuster / ffuf, Smart Extensions & Native .state Resume
│   │   ├── crawl.py                      # Bước 5: ProjectDiscovery katana (HTTP & Headless SPA)
│   │   ├── js_analysis.py                # Bước 6: Phân tích tĩnh JS bundles, inline HTML/JS & secrets
│   │   ├── vuln.py                       # Bước 7a: Nuclei (Tầng 1 mặc định, Tầng 2 DAST qua --dast)
│   │   └── cve_lookup.py                 # Bước 7b: Local SearchSploit offline lookup & lọc FP
│   ├── parsers/                          # Chuẩn hóa & lọc output ra Pydantic models (*.json)
│   │   ├── portscan.py                   # Parse nmap.xml -> nmap.json
│   │   ├── dedup.py                      # Parse httpx_output.jsonl & gom trùng lặp -> fingerprint.json
│   │   ├── http_checks.py                # Schema http_checks.json
│   │   ├── vhost.py                      # Parse ffuf_vhost.json -> vhost.json
│   │   ├── directory.py                  # Parse feroxbuster/ffuf, phân tách logic/media/sensitive -> directory.json
│   │   ├── crawl.py                      # Parse katana_output.jsonl -> crawl.json
│   │   ├── js_analysis.py                # Schema js_analysis.json
│   │   ├── params.py                     # Schema params.json
│   │   ├── vuln.py                       # Parse nuclei_output.jsonl -> vuln.json
│   │   ├── cve.py                        # Trích xuất software components & schema cve.json
│   │   └── jsonl_utils.py                # Tiện ích đọc JSONL an toàn khi bị cắt cụt
│   ├── reporting/
│   │   └── generator.py                  # ReportGenerator — tổng hợp cộng dồn các *.json ra report.md
│   └── rules/
│       └── tech_signatures.yaml          # Tập luật nhận diện công nghệ & HTB web apps
└── tests/                                # Bộ kiểm thử pytest (19 file test)
```

---

## 3. Luồng hoạt động Pipeline

### Chế độ tiêu chuẩn (`webrecon scan`)

```mermaid
flowchart TD
    S0["Bước 0: Nmap Port Scan"] --> FB["HTTP Fallback Probe (httpx -l trên cổng lạ)"]
    FB --> DISC["Tự phát hiện Domain từ Redirect / TLS Cert (nếu quét IP)"]
    DISC --> Q["TargetQueue (Đa cổng Web + Auto VHost)"]
    Q --> AUTH["Verify Auth Session (nếu có Cookie/Auth Header)"]
    AUTH --> S1["Bước 1: Fingerprint (httpx + TechDetector)"]
    S1 -- "0 endpoint sống" --> SKIP1["Bỏ qua mục tiêu chết"]
    S1 -- "Trùng app HTTP/HTTPS" --> SKIP2["Bỏ qua Bước 2-7 (tắt bằng --no-dedup-scheme)"]
    S1 --> S2["Bước 2: Quick HTTP Checks (OPTIONS, CORS, Anti Soft-404)"]
    S2 --> S3["Bước 3: VHost Fuzzing (ffuf -ac, Replay Proxy)"]
    S3 -- "VHost mới (mặc định bật)" --> Q
    S3 --> S4["Bước 4: Directory Fuzzing (feroxbuster/ffuf, Smart Ext, Replay Proxy)"]
    S4 --> S5["Bước 5: Web Crawl (katana + Smart Headless SPA)"]
    S5 --> SYNC1["Sync Crawl -> directory.json"]
    SYNC1 --> S6["Bước 6: JS Static Analysis & Encoded Detector"]
    S6 --> SYNC2["Sync JS Endpoints -> directory.json"]
    SYNC2 --> S7A["Bước 7a: Nuclei (Tầng 1 mặc định | Tầng 2 nếu --dast)"]
    S7A --> S7B["Bước 7b: Local SearchSploit Lookup (Offline)"]
    S7B --> REP["Cập nhật cộng dồn output/<target>/report.md"]
```

### Chế độ quét nhanh sau đăng nhập (`webrecon scan --auth-fast`)

```mermaid
flowchart LR
    B["Lấy session từ --cookie / --auth-header / Burp Bridge"] --> V["verify_auth_session() (Fail-fast nếu 401 hoặc /login)"]
    V -- "Hợp lệ" --> C["Bước 5: Katana Crawl (+ Smart SPA)"]
    C --> J["Bước 6: JS Analysis & Encoded Detector"]
    J --> P["Tổng hợp params.json (Form / Hidden / Query / JS)"]
    P --> R["Cập nhật cộng dồn report.md"]
```

---

## 4. Cài đặt & Kiểm tra môi trường

### 4.1. Cài đặt Python package

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

Sau khi cài `pip install -e .`, cả hai lệnh `webrecon` và `recon` đều khả dụng trong môi trường ảo.

### 4.2. Công cụ CLI bảo mật cần có trong `$PATH`

| Công cụ | Vai trò trong pipeline | Cài đặt nhanh (macOS / Linux) |
|---|---|---|
| `nmap` | Quét cổng & nhận diện dịch vụ (Bước 0) | `brew install nmap` / `sudo apt install -y nmap` |
| `httpx` | HTTP Fingerprinting & Fallback Probe (ProjectDiscovery) | `brew install httpx` / `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `ffuf` | VHost & Directory Fuzzing | `brew install ffuf` / `sudo apt install -y ffuf` |
| `feroxbuster` | Directory & File Discovery (hỗ trợ Native `.state` Resume) | `brew install feroxbuster` / `sudo apt install -y feroxbuster` |
| `katana` | Web Crawling & Headless SPA Extraction | `brew install katana` / `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| `nuclei` | Targeted Vulnerability Scanner (Tầng 1 & DAST Tầng 2) | `brew install nuclei` / `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| `searchsploit` *(tùy chọn)* | Tra cứu PoC cục bộ từ Exploit-DB (Bước 7b) | `brew install exploitdb` / `sudo apt install -y exploitdb` |

> **Lưu ý về `httpx`:** Công cụ yêu cầu binary `httpx` của **ProjectDiscovery** (Go), không phải CLI `httpx` của thư viện Python. Lệnh kiểm tra môi trường sẽ tự cảnh báo nếu phát hiện xung đột.

### 4.3. Kiểm tra môi trường

```bash
# Kiểm tra nhanh không cần cài dependencies (chỉ dùng Python stdlib)
python3 scripts/check_env.py

# Kiểm tra đầy đủ kèm xác thực config.yaml
webrecon check-tools
```

### 4.4. Chuẩn bị Wordlist

Mở `config.yaml` và cập nhật đường dẫn wordlist phù hợp với máy của bạn (ví dụ từ bộ `SecLists`):
- `vhost.wordlist`: Wordlist subdomain/vhost (ví dụ `n0kovo_subdomains_tiny.txt` hoặc `subdomains-top1million-5000.txt`).
- `directory.wordlist`: Wordlist thư mục (ví dụ `raft-medium-directories.txt`).

---

## 5. Tích hợp Burp Suite Pro & Burp Cookie Bridge

### 5.1. Hành vi định tuyến khi bật `--proxy`

Khi truyền `--proxy http://127.0.0.1:8080` (hoặc cấu hình `general.proxy` trong `config.yaml`), công cụ kiểm tra cổng TCP của proxy trước khi chạy và áp dụng chiến lược cố định:

| Module / Công cụ | Cách đi qua Proxy | Ghi chú |
|---|---|---|
| `httpx`, `TechDetector` | Đi trực tiếp qua `--proxy` | Tự bỏ qua kiểm tra TLS MITM |
| `http-checks` | Đi trực tiếp qua `--proxy` | Tự bỏ qua kiểm tra TLS MITM |
| `katana` (`crawl`) | Đi trực tiếp qua `--proxy` | Đẩy toàn bộ cây đường dẫn crawl vào Burp Site Map |
| `js-analyze` | Đi trực tiếp qua `--proxy` | Tải file JS/HTML qua proxy |
| `ffuf` (`vhost`, `dir`) | **Replay Hits** (`-replay-proxy`) | Chỉ gửi lại các kết quả hợp lệ vào Burp, tránh rác 404 |
| `feroxbuster` (`dir`) | **Replay Hits** (`--replay-proxy -k`) | Chỉ gửi lại các kết quả hợp lệ vào Burp |
| `nuclei` (`vuln`) | **Chạy trực tiếp** (không qua proxy) | Tránh làm quá tải/treo Burp khi quét hàng trăm template |

### 5.2. Cài đặt & Build Burp Cookie Bridge

1. **Nạp file JAR build sẵn (1 lần duy nhất):**
   - Mở Burp Suite Pro → **Extensions** → **Installed** → **Add** → chọn Extension type `Java` → chọn file `burp_extension/dist/webrecon-cookie-bridge.jar`.
   - Kiểm tra tab Output của extension thấy dòng: `[WebRecon Cookie Bridge] Listening on http://127.0.0.1:8899`.
2. **Build lại từ mã nguồn (nếu cần chỉnh sửa):**
   - Yêu cầu **JDK 17+** (`javac`, `jar`) và file JAR của Burp Suite Pro (hoặc `montoya-api.jar`).
   ```bash
   BURP_JAR=/path/to/burpsuite_pro.jar ./burp_extension/build.sh
   ```
3. **API nội bộ & cơ chế hoạt động:**
   - Chỉ lắng nghe trên `127.0.0.1` (mặc định cổng `8899`, có thể đổi qua biến môi trường `BURP_BRIDGE_PORT`).
   - `GET /health`: Trả về `{"status":"ok","service":"webrecon-burp-bridge"}`.
   - `GET /session?host=<hostname>`: Quét ngược Burp Proxy HTTP History từ mới nhất đến cũ nhất kết hợp Burp Cookie Jar, tự loại bỏ cookie hết hạn/đã xóa (`deleted`, `Max-Age<=0`, `Expires` quá khứ), gộp theo thứ tự ưu tiên: **`Set-Cookie` (mới nhất) → Burp `CookieJar` → Request `Cookie` fallback**, đồng thời trích xuất header `Authorization` mới nhất.

### 5.3. Quy trình 2 pha chuẩn cho HTB

```bash
# Pha 1: Public Recon (tắt tự lấy cookie từ Burp Bridge để quét sạch góc nhìn ẩn danh)
webrecon scan -u http://takeoff.htb --proxy http://127.0.0.1:8080 --no-burp-cookie

# -> Đăng nhập tài khoản trên trình duyệt qua Burp Proxy (127.0.0.1:8080)

# Pha 2: Quét nhanh sau đăng nhập (tự lấy cookie mới nhất từ Burp Bridge, fail-fast nếu phiên hết hạn)
webrecon scan -u http://takeoff.htb --proxy http://127.0.0.1:8080 --auth-fast
```

---

## 6. Tham chiếu lệnh CLI đầy đủ

### 6.1. Global Options

Áp dụng trước tên lệnh con (thứ tự ưu tiên cấu hình: **cờ của lệnh con > cờ global > `config.yaml`**):

```bash
webrecon [--version | -v] [--proxy URL] [--burp-bridge URL] [--no-burp-cookie] [--threads N | -T N] [--timeout SEC] [--rate-limit N] <COMMAND> [OPTIONS]
```

| Tùy chọn | Mô tả |
|---|---|
| `--version`, `-v` | Hiển thị phiên bản hiện tại của WebRecon CLI. |
| `--proxy TEXT` | HTTP/SOCKS5 Proxy URL (ví dụ: `http://127.0.0.1:8080`). |
| `--burp-bridge TEXT` | URL của Burp Cookie Bridge (mặc định: `http://127.0.0.1:8899`). |
| `--no-burp-cookie` | Tắt tự động hỏi Burp Cookie Bridge để lấy cookie phiên mới nhất. |
| `--threads`, `-T INTEGER` | Ghi đè số luồng đồng thời cho các module (mặc định lấy từ `config.yaml`). |
| `--timeout INTEGER` | Ghi đè timeout mạng (giây) cho các module (mặc định lấy từ `config.yaml`). |
| `--rate-limit INTEGER` | Ghi đè giới hạn request/giây cho `httpx` & `nuclei` (`0` = không giới hạn). |

---

### 6.2. Chạy toàn bộ Pipeline (`webrecon scan`)

```bash
webrecon scan -u <TARGET> [OPTIONS]
```

| Tùy chọn | Mặc định | Mô tả |
|---|---|---|
| `-u`, `--target TEXT` *(bắt buộc)* | — | URL, Hostname hoặc IP mục tiêu (VD: `10.129.250.248`, `http://takeoff.htb`). |
| `-d`, `--domain TEXT` | `None` | Base domain cho VHost fuzzing và ánh xạ `/etc/hosts`. |
| `-H`, `--header TEXT` *(lặp được)* | `None` | Custom HTTP header (VD: `-H 'X-Forwarded-For: 127.0.0.1'`). |
| `--cookie TEXT` | `None` | Chuỗi Cookie xác thực (VD: `--cookie 'session=abc; role=admin'`). |
| `--auth-header TEXT` | `None` | Header xác thực (VD: `--auth-header 'Bearer <token>'` hoặc `'X-API-Key: <key>'`). |
| `--auth-fast` | `False` | Quét nhanh sau đăng nhập: verify session (fail-fast) → `crawl` → `js-analyze` → `params.json` → `report.md`. |
| `--headless` | `False` | Bật ngay chế độ Headless Browser cho Katana (không cần chờ auto-trigger SPA). |
| `--update-hosts` | `False` | Tự động thêm domain chính và VHost mới phát hiện vào `/etc/hosts`. |
| `--scan-vhosts` / `--no-scan-vhosts` | `--scan-vhosts` | Bật/tắt tự động đưa VHost mới phát hiện vào hàng đợi quét nối tiếp. |
| `--max-vhosts INTEGER` | `10` | Giới hạn số VHost tự động quét tối đa. |
| `--dast` | `False` | Bật thêm Nuclei Tầng 2 (DAST trên endpoints có query params). |
| `--no-cve` | `False` | Bỏ qua bước tra cứu SearchSploit cục bộ (Bước 7b). |
| `--passive-only` | `False` | Chỉ chạy tra cứu SearchSploit cục bộ ở Bước 7 (bỏ qua Nuclei active scan). |
| `--resume` | `False` | Bỏ qua các bước đã có `<module>.json` hợp lệ và tiếp tục phiên `feroxbuster`/`nuclei` bị ngắt. |
| `--force` | `False` | Xóa state/resume cũ và chạy lại toàn bộ các bước kể cả khi bật `--resume`. |
| `--no-dedup-scheme` | `False` | Tắt tự động bỏ qua khi `http://` và `https://` cùng host phục vụ cùng một ứng dụng. |
| `--proxy TEXT` | `None` | Proxy URL ghi đè cấu hình global / `config.yaml`. |
| `--burp-bridge TEXT` | `None` | URL của Burp Cookie Bridge. |
| `--no-burp-cookie` | `False` | Tắt tự động lấy cookie từ Burp Cookie Bridge. |
| `--threads`, `-T INTEGER` | `None` | Ghi đè số luồng đồng thời cho các module (ưu tiên hơn global/`config.yaml`). |
| `--timeout INTEGER` | `None` | Ghi đè timeout mạng (giây) cho các module. |
| `--rate-limit INTEGER` | `None` | Ghi đè giới hạn request/giây cho `httpx` & `nuclei`. |
| `-c`, `--config PATH` | `config.yaml` | Đường dẫn tới file cấu hình YAML. |
| `-v`, `--verbose` | `False` | Hiển thị chi tiết câu lệnh con và log thực thi. |

**Ví dụ sử dụng `scan`:**
```bash
# 1. Public recon từ IP thuần HTB (tự dò domain/VHost, cập nhật /etc/hosts)
webrecon scan -u 10.129.250.248 -d takeoff.htb --update-hosts

# 2. Đẩy kết quả sang Burp Suite Pro và bật thêm Nuclei Tầng 2 DAST
webrecon scan -u http://takeoff.htb --proxy http://127.0.0.1:8080 --dast

# 3. Quét có xác thực thủ công bằng Cookie hoặc Bearer Token
webrecon scan -u http://app.htb --cookie "session=abc" --auth-header "Bearer <token>"

# 4. Tiếp tục phiên quét bị gián đoạn (Checkpoint + Native feroxbuster/nuclei Resume)
webrecon scan -u http://takeoff.htb --resume

# 5. Chạy lại sạch từ đầu trên ứng dụng SPA với Headless Browser
webrecon scan -u http://spa.htb --headless --force

# 6. Tắt tự động quét VHost hoặc giới hạn tối đa 5 VHost
webrecon scan -u http://box.htb --no-scan-vhosts
webrecon scan -u http://box.htb --max-vhosts 5
```

---

### 6.3. Chạy lẻ từng Module

Mọi lệnh lẻ đều lưu `<module>.json` tương ứng và **tự động cập nhật cộng dồn** vào `output/<target>/report.md`:

| Lệnh | Mô tả & Tùy chọn đặc trưng | Ví dụ |
|---|---|---|
| `check-tools` | Kiểm tra binary trong `$PATH` và validate `config.yaml` (`-c`). | `webrecon check-tools` |
| `nmap` | Bước 0: Quét cổng Nmap (`-u`, `-c`, `-v`). | `webrecon nmap -u 10.129.250.248` |
| `fingerprint` | Bước 1: HTTP Fingerprinting (`httpx` + `TechDetector`). Hỗ trợ `-H`, `--cookie`, `--auth-header`, `--update-hosts`, `--proxy`, `--burp-bridge`, `--no-burp-cookie`. | `webrecon fingerprint -u http://takeoff.htb --cookie "sid=123"` |
| `http-checks` | Bước 2: Kiểm tra `OPTIONS`, CORS, đường dẫn nhạy cảm chống Soft-404. Hỗ trợ `-H`, `--cookie`, `--auth-header`, `--proxy`, `--burp-bridge`, `--no-burp-cookie`. | `webrecon http-checks -u http://takeoff.htb` |
| `vhost` | Bước 3: VHost Fuzzing (`ffuf -ac`). Hỗ trợ `-d/--domain`, `-H`, `--update-hosts`, `--proxy`. | `webrecon vhost -u http://10.129.250.248 -d takeoff.htb --update-hosts` |
| `dir` | Bước 4: Directory Fuzzing (`feroxbuster` / `ffuf`). Hỗ trợ `-t/--tool`, `-H`, `--cookie`, `--auth-header`, `--proxy`, `--resume`, `--force`, `--burp-bridge`, `--no-burp-cookie`. | `webrecon dir -u http://takeoff.htb -t feroxbuster --resume` |
| `crawl` | Bước 5: Web Crawl & JS Extraction (`katana`). Hỗ trợ `--headless`, `-H`, `--cookie`, `--auth-header`, `--proxy`, `--burp-bridge`, `--no-burp-cookie`. | `webrecon crawl -u http://takeoff.htb --headless` |
| `js-analyze` | Bước 6: Phân tích tĩnh JS, HTML inline, secrets, chuỗi mã hóa & source maps. Hỗ trợ `-H`, `--cookie`, `--auth-header`, `--proxy`, `--burp-bridge`, `--no-burp-cookie`. | `webrecon js-analyze -u http://takeoff.htb` |
| `vuln` | Bước 7: Nuclei (trực tiếp) + SearchSploit cục bộ. Hỗ trợ `-t/--tags`, `-s/--severity`, `--dast`, `--no-cve`, `--passive-only`, `--resume`, `--force`, `-H`, `--cookie`, `--auth-header`, `--burp-bridge`, `--no-burp-cookie`. | `webrecon vuln -u http://takeoff.htb --tags misconfig,nginx --dast` |
| `cve` | Bước 7b: Chỉ chạy tra cứu offline SearchSploit từ `nmap.json`, `fingerprint.json`, `crawl.json` (`-u`, `-c`, `-v`). | `webrecon cve -u http://takeoff.htb` |

---

## 7. Cấu hình `config.yaml`

`config.yaml` sử dụng cấu trúc phẳng tối ưu cho HTB Lab và được kiểm tra bằng Pydantic (`recon/config.py`):

| Khối cấu hình | Tham số chính & Giá trị mặc định | Giải thích |
|---|---|---|
| `general` | `threads: 40`, `timeout: 10`, `rate_limit: 0`, `retries: 2`, `proxy: null`, `burp_bridge_url: "http://127.0.0.1:8899"`, `auto_burp_cookie: true`, `custom_headers` | Thiết lập chung cho toàn bộ module, User-Agent mặc định và thông số Burp Proxy / Bridge. |
| `nmap` | `top_ports: 1000`, `ports: null`, `service_detection: true`, `timing: 4`, `timeout: 300`, `extra_flags: ["-Pn", "-n"]` | Cấu hình quét cổng Bước 0 (`ports` có thể chỉ định thủ công như `"80,443,8080"`). |
| `fingerprint` | `threads: 40`, `timeout: 10`, `follow_redirects: true`, `tech_detect: true`, `status_code: true`, `title: true`, `web_server: true` | Cấu hình `httpx` Bước 1. |
| `vhost` | `wordlist`, `threads: 40`, `timeout: 8`, `auto_calibrate: true`, `match_status: [200,204,301,302,307,401,403,500]` | Cấu hình `ffuf` VHost fuzzing (cần cập nhật đường dẫn `wordlist` trên máy của bạn). |
| `directory` | `tool: "feroxbuster"`, `wordlist`, `threads: 30`, `depth: 1`, `no_recursion: true`, `timeout: 600`, `insecure: true`, `extensions: []`, `time_limit: "3m"` | Để `extensions: []` để kích hoạt Smart Extensions tự động theo tech stack; `time_limit` chặn trần thời gian chạy feroxbuster trên lab. |
| `crawl` | `depth: 3`, `threads: 20`, `timeout: 300`, `crawl_duration: "90s"`, `headless_crawl_duration: "60s"`, `headless_threads: 4`, `headless_depth: 2`, `js_crawl: true` | Cấu hình `katana` cho cả chế độ HTTP thường và Headless SPA. |
| `http_checks` | `enabled: true`, `timeout: 10`, `insecure: true`, `interesting_paths` | Kiểm tra OPTIONS, CORS và danh sách đường dẫn nhạy cảm (`/robots.txt`, `/.git/HEAD`, `/.env`, `/swagger.json`, `/graphql`, ...). |
| `js_analysis` | `enabled: true`, `max_file_size_bytes: 2097152` (2MB), `timeout: 15`, `insecure: true` | Giới hạn kích thước file JS tải về để tránh chậm khi gặp bundle quá lớn. |
| `vuln` | `rate_limit: 35`, `concurrency: 10`, `timeout: 600`, `request_timeout: 6`, `retries: 1`, `max_host_error: 30`, `max_dast_urls: 30`, `tags_only: true`, `base_tags`, `fallback_tags`, `extra_flags: ["-silent", "-no-interactsh"]` | Cấu hình Nuclei an toàn cho lab nội bộ (`-no-interactsh`), đặt `tags_only: false` nếu muốn quét rộng theo severity. |
| `cve` | `enabled: true`, `timeout: 15` | Cấu hình tra cứu `searchsploit` cục bộ. |
| `output` | `base_dir: "output"`, `dedup_fields: ["content_length", "title"]` | Thư mục lưu kết quả và trường gom trùng lặp cho Fingerprint. |

---

## 8. Cấu trúc Workspace & Báo cáo Output

Mỗi mục tiêu có một thư mục workspace riêng tại `output/<sanitized_target>/` (khi cùng một host có nhiều cổng/scheme xung đột như `http://box.htb:80` và `https://box.htb:443`, hệ thống tự động tách thư mục kèm scheme và port để không ghi đè dữ liệu):

```text
output/<sanitized_target>/
├── raw/
│   ├── nmap.xml                    # Kết quả XML gốc của Nmap
│   ├── fallback_http_ports.txt     # Danh sách cổng lạ đem dò HTTP fallback
│   ├── httpx_fallback_ports.jsonl  # Kết quả HTTP fallback probe
│   ├── httpx_output.jsonl          # Output thô của httpx
│   ├── ffuf_vhost.json             # Output thô của ffuf VHost
│   ├── dir_search.json             # Output thô của feroxbuster / ffuf
│   ├── *.state                     # File state resume tự động của feroxbuster (tự xóa khi hoàn tất)
│   ├── katana_output.jsonl         # Output thô của katana
│   ├── nuclei_output.jsonl         # Output thô của Nuclei Tầng 1 (+ gộp Tầng 2)
│   ├── nuclei_endpoints.txt        # Danh sách URL query params cho Tầng 2 DAST
│   ├── nuclei_endpoints_output.jsonl
│   └── nuclei_tier*.resume         # File checkpoint resume nội bộ của Nuclei
├── nmap.json                       # Cổng mở, service banners & web URLs
├── fingerprint.json                # HTTP endpoints đã lọc trùng, tech stack & unresolved redirects
├── http_checks.json                # HTTP Methods, CORS & sensitive paths chống Soft-404
├── vhost.json                      # Virtual Hosts phát hiện được & snippet /etc/hosts
├── directory.json                  # Đường dẫn phân loại (sensitive / logic / 401-403 / media) + sync từ crawl/JS
├── crawl.json                      # APIs, forms, hidden_params, JS files & standard URLs
├── js_analysis.json                # Hardcoded secrets, encoded payloads (Base64/Hex/JWT/Gob), routes & source maps
├── params.json                     # Tham số tổng hợp từ form/hidden input/query/JS (chế độ --auth-fast)
├── vuln.json                       # Lỗ hổng Nuclei đã chuẩn hóa (severity, CVE, CVSS, curl repro)
├── cve.json                        # Thành phần phần mềm trích xuất & kết quả SearchSploit cục bộ
└── report.md                       # Báo cáo Markdown cộng dồn (Obsidian / Notion friendly)
```

### Cấu trúc 9 phần của `report.md`
1. **Executive Summary** (+ cảnh báo Unresolved Redirects `/etc/hosts` nếu có).
2. **Open Ports & Services (Nmap)** & danh sách Web URLs ứng viên.
3. **Quick HTTP Checks** (Allowed/Risky Methods, CORS, Metadata/Sensitive Paths).
4. **Discovered Virtual Hosts** & đoạn cấu hình `/etc/hosts` sẵn sàng copy.
5. **Directory & File Fuzzing Results** (tách riêng Sensitive/High-Value, Accessible Logic Endpoints, Protected `401/403` để kiểm tra bypass, ẩn mặc định file media/tĩnh).
6. **Web Crawl & JavaScript Endpoints** (API/Form/HTMX endpoints, Hardcoded Secrets, Encoded Strings/JWT/Gob, Hidden JS Routes, Source Maps, JS Files) & **6.5. Discovered Hidden Parameters**.
7. **Vulnerability Assessment** (Active Nuclei Findings kèm lệnh `curl` tái hiện cho Critical/High + Local Exploit-DB SearchSploit Matches + Extracted Software Components).
8. **HTTP Fingerprint & Technology Stack**.
9. **Artifacts & Evidence Files** (liên kết trực tiếp tới mọi file `*.json` và `raw/*`).

---

## 9. Kiểm thử (Unit Tests)

Chạy toàn bộ bộ kiểm thử (gồm 19 test suite bao phủ orchestrator, proxy, resume, Burp Cookie Bridge, `--auth-fast`, HTML/JS extractor, encoded string detector, tech fingerprinting, SearchSploit FP filtering và các real-world HTB bugfixes):

```bash
# Chạy nhanh toàn bộ test suite
pytest -q

# Chạy chi tiết một nhóm test cụ thể
pytest -v tests/test_burp_cookie_bridge.py
pytest -v tests/test_proxy_resume_schema.py
pytest -v tests/test_htb_realworld_bugfixes.py
```

---

## 10. Xử lý sự cố thường gặp (Troubleshooting)

- **Xung đột `httpx` (Python vs ProjectDiscovery):**
  - Nếu `check-tools` báo `Phát hiện Python httpx`, hãy gỡ CLI Python httpx hoặc đặt `$HOME/go/bin` / Homebrew bin lên trước trong `$PATH`, rồi kiểm tra lại bằng `httpx -version`.
- **Lỗi `WordlistNotFoundError`:**
  - Đường dẫn mặc định trong `config.yaml` trỏ tới máy phát triển (`/home/thuc/Downloads/...`). Hãy cài `seclists` hoặc cập nhật lại `vhost.wordlist` và `directory.wordlist` trong `config.yaml`.
- **Không tự cập nhật được `/etc/hosts` với `--update-hosts`:**
  - Lệnh cần quyền ghi `/etc/hosts` mà không bị treo chờ nhập mật khẩu. Hãy chạy `sudo -v` trước khi chạy `webrecon scan ... --update-hosts`, hoặc copy trực tiếp câu lệnh gợi ý in trên màn hình.
- **Lỗi `ProxyConnectionError` khi dùng `--proxy`:**
  - Đảm bảo Burp Suite Proxy đang lắng nghe đúng địa chỉ/cổng (mặc định `127.0.0.1:8080`). Nếu không truyền `--cookie`/`--auth-header` và không chạy Burp Cookie Bridge, lưu ý rằng Burp mặc định không tự gắn cookie từ Cookie Jar cho tool ngoài trừ khi bật Scope `Proxy` trong Burp Session Handling Rules.
- **Mục tiêu trả về `401 Unauthorized` khi fuzzing thư mục:**
  - `webrecon dir` tự động loại mã `401` khỏi bộ lọc nếu bạn chưa truyền header xác thực để tránh rác. Khi đã có thông tin đăng nhập, truyền `-H 'Authorization: Basic ...'` hoặc `--cookie` / `--auth-header`.
- **Ngắt giữa chừng bằng `Ctrl+C`:**
  - `CommandRunner` chuyển tiếp `SIGINT` trong tối đa 5 giây để `feroxbuster` / `nuclei` kịp ghi file `.state` / `.resume` vào `output/<target>/raw/` và thoát sạch với mã `130`. Chạy lại cùng lệnh kèm `--resume` để tiếp tục, hoặc `--force` để chạy mới hoàn toàn.
