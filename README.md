# Web Recon & Security Assessment CLI Tool (`webrecon`)

> **Phiên bản:** `v1.1.0`  
> **Kiến trúc:** Python 3.9+ Modular CLI (Typer, Rich, Pydantic v2)  
> **Mục tiêu:** Tự động hóa chuỗi trinh sát và đánh giá bảo mật Web toàn diện (từ Port Scanning đến Vulnerability Assessment), tối ưu cho cả **Hack The Box (HTB)** và **Real-world Pentest / Bug Bounty**.

---

## 🌟 Tính năng Nổi bật

1. **Pipeline Trinh sát Tự động Liên hoàn (Bước 0 - 7):**
   - **Bước 0 (Port Scanning):** Sử dụng `nmap` quét cổng (`-sV`, `-T4`, `--top-ports`), parse XML và tự động nhận diện các dịch vụ Web (`is_web`).
   - **Bước 1 (HTTP Fingerprinting):** Sử dụng `httpx` nhận diện công nghệ, page title, web server; tự động bắt header `Location` chuyển hướng sang tên miền chưa có trong `/etc/hosts`.
   - **Bước 2 (Quick HTTP & Configuration Checks):** Kiểm tra bảo mật cấu hình thuần Python: audit Security Headers (`CSP`, `HSTS`, `X-Frame-Options`), phát hiện phương thức rủi ro (`PUT`, `DELETE`, `TRACE`), kiểm tra cấu hình CORS nguy hiểm, và thăm dò metadata/file nhạy cảm (`/robots.txt`, `/.git/HEAD`, `/.env`) với cơ chế lọc **Anti Soft-404**.
   - **Bước 3 (Virtual Host Discovery):** Sử dụng `ffuf` fuzz `Host: FUZZ.<domain>`; tự động kiểm tra `ipaddress` và skip an toàn nếu là IP thuần chưa có `--domain`.
   - **Bước 4 (Directory & File Fuzzing):** Sử dụng `feroxbuster` hoặc `ffuf`; phát hiện sớm **HTTP 401 Unauthorized** để lọc tránh tràn rác log; tự động suy luận đuôi file thông minh (ví dụ: phát hiện PHP mới thêm `.php`).
   - **Bước 5 (Web Crawling):** Sử dụng `katana` trích xuất các đường dẫn ứng dụng, form và file JavaScript.
   - **Bước 6 (JavaScript Static Analysis):** Tự động phân tích tĩnh các file JS (loại bỏ thư viện vendor 3rd-party, giới hạn 2MB): trích xuất API routes ẩn, phát hiện secrets/credentials (`AWS Key`, `JWT`, generic tokens) với cơ chế che giấu (`mask_secret()`) và tìm kiếm source maps (`.map`).
   - **Bước 7 (Unified Vulnerability Assessment):** Đánh giá lỗ hổng thống nhất kết hợp **Nuclei Active Scan** (Smart Tagging kết hợp `base_tags` và `tech_tags`) cùng **Passive CVE Lookup** (đối chiếu phiên bản với NVD API v2 & OSV.dev). Hỗ trợ cờ `--no-cve` và `--passive-only`.

2. **Quản lý /etc/hosts & Tên miền Thông minh:**
   - Khi chạy `scan -u <ip> --domain <domain>`, tool tự động kiểm tra ánh xạ trong `/etc/hosts` và chuyển hướng toàn bộ các bước sau sang tên miền thay vì IP thuần (đảm bảo request đúng vhost/subdomain).
   - Hỗ trợ cờ `--update-hosts` tự động cập nhật `/etc/hosts` cho các subdomain mới phát hiện.

3. **Tùy biến Custom Headers (`-H` / `--header`):**
   - Cho phép truyền cookie session hoặc token xác thực qua CLI (ví dụ: `-H "Authorization: Basic ..."`).

4. **Báo cáo Tích lũy Toàn diện (Cumulative Markdown Reporting):**
   - Từng module lưu trữ kết quả ra file JSON riêng (`nmap.json`, `fingerprint.json`, `http_checks.json`, `vhost.json`, `directory.json`, `crawl.json`, `js_analysis.json`, `vuln.json`, `cve.json`).
   - Tự động gộp thành báo cáo duy nhất `output/<target>/report.md` thân thiện với Obsidian / Notion.

---

## 🚀 Cài đặt & Chuẩn bị Môi trường

```bash
# 1. Di chuyển vào thư mục dự án
cd /path/to/tool

# 2. Cài đặt các gói phụ thuộc Python
pip install -r requirements.txt

# 3. Cài đặt lệnh CLI hệ thống (webrecon / recon)
pip install -e .

# 4. Kiểm tra các công cụ bảo mật trong PATH
webrecon check-tools
```

---

## 📖 Hướng dẫn Sử dụng Nhanh

### 1. Chạy Toàn bộ Pipeline Liên hoàn (`scan`)
```bash
# Quét mục tiêu IP kèm tên miền lab và tự động cập nhật /etc/hosts:
webrecon scan -u 10.129.71.113 -d board.htb --update-hosts --profile htb

# Truyền thêm Session Cookie hoặc Header xác thực:
webrecon scan -u http://target.htb -H "Cookie: session=xyz123" -H "Authorization: Bearer token"

# Chạy pipeline bỏ qua tra cứu CVE (chỉ quét Nuclei):
webrecon scan -u http://target.htb --no-cve

# Chạy đánh giá lỗ hổng hoàn toàn thụ động (không gửi gói tin Nuclei):
webrecon scan -u http://target.htb --passive-only
```

### 2. Chạy Từng Module Độc Lập

```bash
# Bước 0: Quét cổng Nmap
webrecon nmap -u 10.129.71.113 --profile htb

# Bước 1: HTTP Fingerprinting
webrecon fingerprint -u http://board.htb --profile htb

# Bước 2: Quick HTTP & Configuration Checks
webrecon http-checks -u http://board.htb --profile htb

# Bước 3: Virtual Host Discovery
webrecon vhost -u http://board.htb -d board.htb --update-hosts --profile htb

# Bước 4: Directory Fuzzing (Tự tối ưu không đệ quy và lọc 401 nếu thiếu auth)
webrecon dir -u http://board.htb --profile htb

# Bước 5: Web Crawling
webrecon crawl -u http://board.htb --profile htb

# Bước 6: JavaScript Static Analysis
webrecon js-analyze -u http://board.htb --profile htb

# Bước 7: Vulnerability Assessment (Active Nuclei + Passive CVE)
webrecon vuln -u http://board.htb --profile htb

# Bước 7 (Passive Only): Chỉ tra cứu CVE thụ động qua NVD & OSV
webrecon vuln -u http://board.htb --passive-only --profile htb
```

---

## 🧪 Kiểm thử Tự động (Unit Tests)

```bash
python3 -m unittest discover tests -v
# 65/65 tests passed 100%
```
