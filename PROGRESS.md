# Project Progress & Architecture Blueprint: Web Recon CLI

> **Tài liệu bàn giao & Kế hoạch triển khai (Handoff Document)**  
> **Phiên bản:** v1.1.0 (Bản phát hành chính thức: Quick HTTP Checks, JS Static Analysis & Unified Vulnerability Assessment)  
> **Mục tiêu:** Công cụ dòng lệnh (CLI) bằng Python phục vụ **Web Reconnaissance & Security Assessment**, tối ưu hóa cho cả **Hack The Box (HTB)** và **Real-world Pentest / Bug Bounty**.

---

## 1. Tổng quan Tiến độ Triển khai

### 1.1. Cấu trúc thư mục dự án (`tree`)
Dự án được hoàn thiện ở mức hoàn hảo, chuẩn cấu trúc phân phối gói Python (PEP 517/621):

```text
tool/
├── pyproject.toml            # Cấu hình đóng gói chuẩn Python (entrypoint 'webrecon' và 'recon')
├── setup.py                  # Setup script phụ trợ build
├── README.md                 # Tài liệu hướng dẫn sử dụng nhanh cho người dùng
├── config.yaml               # Cấu hình chuẩn hóa 2 profiles ('htb' & 'realworld')
├── requirements.txt          # Thư viện Python phụ thuộc (typer, rich, pydantic, pyyaml)
├── CONTEXT.md                # Tài liệu yêu cầu nghiệp vụ ban đầu
├── PROGRESS.md               # Tài liệu bàn giao & tiến độ này
├── scripts/
│   └── check_env.py          # Script kiểm tra môi trường độc lập (Standard Library, hỗ trợ nmap)
├── recon/                    # Python package chính
│   ├── __init__.py           # Package version definition (v1.0.0)
│   ├── cli.py                # Điểm vào Typer CLI hỗ trợ cờ -H, --update-hosts, và chuỗi 6 bước
│   ├── config.py             # Pydantic v2 Models (DirectoryConfig bổ sung no_recursion, NmapConfig)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── checker.py        # Logic kiểm tra PATH & phiên bản binary bảo mật
│   │   ├── hosts.py          # Quản lý /etc/hosts an toàn, chống duplicate, sinh lệnh sudo tee
│   │   ├── runner.py         # Subprocess runner an toàn (Ctrl+C, timeout, process group, validate_wordlist)
│   │   └── target.py         # Chuẩn hóa tên mục tiêu & quản lý cây thư mục output
│   ├── modules/              # Chứa các lớp bọc subprocess cho các công cụ bảo mật
│   │   ├── __init__.py
│   │   ├── portscan.py       # Bước 0: Nmap Port Scanning & Service Enumeration (-oX XML, -sV, -Pn, -n)
│   │   ├── fingerprint.py    # Bước 1: ProjectDiscovery httpx (cờ -location, -rl, custom headers, jsonl)
│   │   ├── vhost.py          # Bước 2: ffuf cho Virtual Host Discovery (kiểm tra ipaddress, skip nếu thiếu --domain)
│   │   ├── directory.py      # Bước 3: feroxbuster & ffuf (tự suy luận đuôi file thông minh, --no-recursion)
│   │   ├── crawl.py          # Bước 4: ProjectDiscovery katana v1.1.2 (-jc, -d, -ef, -rl)
│   │   ├── vuln.py           # Bước 5: ProjectDiscovery nuclei v3.8.0 (Smart Tagged Scan)
│   │   └── cve_lookup.py     # Bước 6: Passive CVE Lookup qua NVD API v2 & OSV.dev (Zero traffic to target)
│   ├── parsers/              # Logic parse XML/JSON, lọc nhiễu và khử trùng lặp
│   │   ├── __init__.py
│   │   ├── portscan.py       # Parser XML nmap chuẩn (xml.etree.ElementTree), bóc tách ports & auto-detect web URLs
│   │   ├── dedup.py          # Parser JSONL httpx, trích xuất redirect location, cảnh báo /etc/hosts khi chưa resolve được
│   │   ├── vhost.py          # Parser ffuf JSON, deduplication vhost, sinh cấu hình /etc/hosts
│   │   ├── directory.py      # Parser feroxbuster/ffuf, lọc wildcard, phân loại file nhạy cảm & mã phản hồi
│   │   ├── crawl.py          # Parser katana JSONL, lọc file tĩnh, phân loại JS, APIs & Standard URLs
│   │   ├── vuln.py           # Parser nuclei JSONL, deduplication, xếp hạng Critical -> High -> Med -> Low -> Info
│   │   └── cve.py            # Parser CPE 2.2 -> 2.3, trích xuất software components từ artifacts, models CVE
│   └── reporting/            # Logic xuất báo cáo Markdown Obsidian/Notion
│       ├── __init__.py
│       └── generator.py      # Bộ sinh báo cáo Markdown cumulative & lưu trữ JSON riêng từng module (bao gồm CVE & Nmap)
├── tests/
│   ├── test_phase2.py        # 5 unit tests cho Target sanitization & Deduplication
│   ├── test_phase3.py        # 11 unit tests cho Wordlist validation, VHost, Dir & Cumulative reporting
│   ├── test_phase4.py        # 7 unit tests cho Katana crawler, static filter, phân loại JS/API
│   ├── test_phase5.py        # 7 unit tests cho Nuclei targeted scanning, Smart Tagging, Severity sorting
│   ├── test_phase6_fixes_and_nmap.py # 7 unit tests cho IP vhost check, DNS redirect alert, Nmap XML & report
│   ├── test_phase7_hosts_and_optimizations.py # 9 unit tests cho /etc/hosts, cờ -H, và smart extensions
│   └── test_phase8_cve_lookup.py # 10 unit tests cho CPE 2.3, NVD v2 delay/rate-limit, OSV.dev & reporting
└── output/                   # Cây thư mục kết quả theo target
    └── <target>/
        ├── raw/              # Subprocess raw outputs (nmap.xml, httpx, ffuf, ferox, katana, nuclei)
        ├── nmap.json         # Bước 0: Dữ liệu port scanning & web services
        ├── fingerprint.json  # Bước 1: Dữ liệu fingerprint có cấu trúc
        ├── vhost.json        # Bước 2: Dữ liệu virtual hosts
        ├── directory.json    # Bước 4: Dữ liệu directories & sensitive files
        ├── crawl.json        # Bước 5: Dữ liệu endpoints & JS files
        ├── http_checks.json  # Bước 2: Dữ liệu kiểm tra cấu hình HTTP, Security Headers & CORS
        ├── js_analysis.json  # Bước 6: Dữ liệu phân tích tĩnh JS, API routes & masked secrets
        ├── vuln.json         # Bước 7.1: Dữ liệu lỗ hổng Nuclei đã lọc trùng & xếp độ ưu tiên
        ├── cve.json          # Bước 7.2: Dữ liệu CVE thụ động đã lọc theo severity
        └── report.md         # Báo cáo Markdown TỔNG HỢP TOÀN DIỆN CẢ PIPELINE (9 Modules)
```

---

### 1.2. Lịch sử Hoàn thành các Giai đoạn

#### Giai đoạn 6: Sửa 3 Lỗi Thực Tế Khi Chạy Lab & Bổ sung Module Nmap (Bước 0)
- Sửa lỗi IP thuần trong `vhost.py`, cảnh báo redirect DNS trong `dedup.py`, bổ sung module `nmap` và cấu hình timeout riêng từng module.

#### Giai đoạn 7: Bản Phát Hành v1.0.0 (Tối ưu Hiệu Năng, Custom Headers & Quản Lý /etc/hosts)
- Tối ưu Feroxbuster (`no_recursion: true`, smart extensions), hỗ trợ cờ `-H`, quản lý `/etc/hosts` an toàn với `--update-hosts`, đóng gói `pyproject.toml` và `README.md`. 46 tests pass.

#### Giai đoạn 8: Bước 6 - Passive CVE Lookup (NVD API v2 & OSV.dev)
- Hoàn toàn thụ động (Zero traffic to target), không tải exploit (no auto-exploit).
- Chuyển đổi CPE 2.2 -> 2.3 WFN 11 trường, chuẩn delay NVD API (0.6s có key / 6.0s không key).
- Tra cứu OSV.dev, cảnh báo rủi ro Linux Backporting trong báo cáo. 57 tests pass.

#### Giai đoạn 9: Bản Phát Hành v1.1.0 (Quick HTTP Checks, JS Static Analysis & Unified Vulnerability Assessment)
1. **Quick HTTP & Configuration Checks (`recon/modules/http_checks.py`):**
   - **Audit Security Headers:** Kiểm tra sự hiện diện và mức độ an toàn của các header chuẩn (`X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`, `Content-Security-Policy`, `X-XSS-Protection`). Phát hiện cấu hình yếu (weak configurations) và trích xuất `Server` / `X-Powered-By`.
   - **HTTP Methods & CORS:** Thăm dò phương thức `OPTIONS`, phát hiện các phương thức nguy hiểm (`PUT`, `DELETE`, `TRACE`). Thử nghiệm CORS với Origin tùy biến (`Origin: https://example.com`), cảnh báo cấu hình nguy hiểm khi cho phép phản xạ Origin kèm `Access-Control-Allow-Credentials: true` hoặc Wildcard `*` có credentials.
   - **Sensitive Metadata Probing & Anti Soft-404:** Thăm dò các đường dẫn nhạy cảm chuẩn (`/robots.txt`, `/.git/HEAD`, `/.env`, v.v.). Tự động thiết lập baseline 404 ngẫu nhiên, so sánh độ dài nội dung và mã trạng thái để lọc triệt để hiện tượng Soft-404 false positive.
   - Xuất dữ liệu có cấu trúc ra `output/<target>/http_checks.json`.
2. **JavaScript Static Analysis (`recon/modules/js_analysis.py`):**
   - **Vendor Library Exclusion:** Tự động bỏ qua các thư viện bên thứ 3 nổi tiếng (`jquery`, `bootstrap`, `react-dom`, `vue`, `angular`, `lodash`, v.v.) để tập trung vào mã nguồn ứng dụng tự viết.
   - **Size Limit (<= 2MB):** Giới hạn dung lượng tải về tránh tràn bộ nhớ khi gặp vendor bundle quá lớn.
   - **Regex Endpoint Discovery:** Trích xuất các đường dẫn ẩn và API routes (`/api/v...`, `/admin/...`, `/internal/...`).
   - **Credential & Secret Extraction:** Nhận diện AWS Access Keys (`AKIA...`), JSON Web Tokens (`eyJ...`), và các khóa bí mật (`api_key`, `secret`, `token`). Tự động che giấu (mask) giá trị (`mask_secret()`) trong terminal và báo cáo Markdown để chống lộ lọt thông tin nhạy cảm.
   - **Source Map Detection:** Bắt các ghi chú `//# sourceMappingURL=...map` phục vụ decompile mã nguồn.
   - Xuất dữ liệu có cấu trúc ra `output/<target>/js_analysis.json`.
3. **Thống nhất Pha Đánh giá Lỗ hổng (`Vulnerability Assessment`):**
   - Kết hợp `base_tags` (`misconfig`, `exposure`, `default-login`) cùng `tech_tags` từ fingerprint để tối ưu hóa phạm vi quét Nuclei.
   - Tích hợp liền mạch Nuclei Active Scan và Passive CVE Lookup trong lệnh `webrecon vuln` và chuỗi `webrecon scan`.
   - Hỗ trợ các cờ điều khiển linh hoạt: `--no-cve` (bỏ qua CVE thụ động) và `--passive-only` (chỉ chạy tra cứu thụ động, không gửi gói tin Nuclei).
   - Báo cáo Markdown gom chung dưới `## 7. Vulnerability Assessment` với 2 bảng phân định rõ ràng: `🎯 Active Findings (Nuclei)` và `🔍 Potential CVEs (Version-Based)`.
4. **Kiểm thử Toàn diện & Nâng cấp Phiên bản:**
   - Bộ unit tests [`tests/test_phase9_v11_enhancements.py`](file:///home/thuc/tool/tests/test_phase9_v11_enhancements.py) bao phủ 100% các tính năng mới với mock responses (không gọi mạng).
   - Toàn bộ test suite: **65/65 unit tests passed 100%**.
   - Nâng phiên bản lên `v1.1.0` trong `recon/__init__.py` và `pyproject.toml`.

---

## 2. Bảng kiểm tra Nghiệm thu Bản v1.1.0

| Mục tiêu Phát triển | Tiêu chí đạt (Acceptance Criteria) | Trạng thái |
|---|---|:---:|
| **Quick HTTP Checks** | Module `http_checks.py`: Audit security headers, HTTP methods, CORS reflection, Anti Soft-404 metadata probing | **✓ Đã hoàn thành** |
| **JS Static Analysis** | Module `js_analysis.py`: Lọc vendor, giới hạn 2MB, regex API routes, phát hiện secrets với `mask_secret`, source maps | **✓ Đã hoàn thành** |
| **Unified Vuln Assessment** | `base_tags` + `tech_tags` trong Nuclei; gộp Nuclei & Passive CVE; hỗ trợ `--no-cve` và `--passive-only` | **✓ Đã hoàn thành** |
| **Báo cáo 9 Modules** | Cập nhật `generator.py`: Bổ sung section HTTP checks, JS analysis, unified vuln assessment, checklist 9 files | **✓ Đã hoàn thành** |
| **CLI & Commands** | Lệnh `webrecon http-checks`, `webrecon js-analyze`, cập nhật `webrecon vuln` & `webrecon scan` 8 bước (0-7) | **✓ Đã hoàn thành** |
| **Kiểm thử Toàn diện** | 65/65 unit tests toàn dự án đạt `PASSED` 100% | **✓ Đã hoàn thành** |

---

## 3. Hướng dẫn Sử dụng CLI Web Recon v1.1.0

```bash
# 1. Cài đặt / cập nhật vào môi trường
pip install -e .

# 2. Kiểm tra môi trường công cụ & phiên bản
webrecon --version
webrecon check-tools

# 3. Chạy kiểm tra nhanh cấu hình HTTP & Security Headers
webrecon http-checks -u http://board.htb --profile htb

# 4. Phân tích tĩnh JavaScript tìm API ẩn và Secrets (đã che giấu)
webrecon js-analyze -u http://board.htb --profile htb

# 5. Đánh giá lỗ hổng thống nhất (Nuclei + Passive CVE)
webrecon vuln -u http://board.htb --profile htb

# 6. Đánh giá lỗ hổng hoàn toàn thụ động (không gửi gói tin tới target)
webrecon vuln -u http://board.htb --passive-only --profile htb

# 7. Chạy chuỗi trinh sát toàn diện 8 bước liên hoàn (Bước 0 đến 7)
webrecon scan -u 10.129.71.113 -d board.htb --update-hosts --profile htb

# 8. Chạy chuỗi trinh sát bỏ qua bước CVE
webrecon scan -u http://board.htb --no-cve --profile htb
```

