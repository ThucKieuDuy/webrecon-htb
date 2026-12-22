# Kịch Bản Thuyết Trình Học Thuật: Dự Án WebRecon

> **Đề tài:** Tự động hóa quy trình Trinh sát Web (Web Reconnaissance) theo kiến trúc đường ống mô-đun và thực nghiệm phân tích bề mặt ứng dụng trên môi trường lab *HTB Takeoff*  
> **Hình thức:** Bài tập lớn trên lớp (Thuyết trình + Demo có kiểm soát băng thông)  
> **Thời lượng dự kiến:** **15 phút** *(có thể rút gọn còn 10 phút bằng cách bỏ qua phần đọc chi tiết bảng thống kê, hoặc mở rộng 20 phút kèm Q&A)*  
> **Cách dùng tài liệu này:** Khi lên thuyết trình, **bỏ qua Phần 0** (chuẩn bị ở nhà) và **đọc tuần tự từ Phần 1 đến Phần 5** trên duy nhất tài liệu này — không cần mở chuyển qua lại nhiều tab.

---

## PHẦN 0: CHUẨN BỊ & CHẠY THỬ TRƯỚC BUỔI THUYẾT TRÌNH (DRY-RUN)

> **[GHI CHÚ — CHỈ THỰC HIỆN Ở NHÀ TRƯỚC KHI LÊN LỚP, KHÔNG ĐỌC KHI THUYẾT TRÌNH]**
> Vì phòng học không có Wi-Fi và dữ liệu di động 4G có hạn, toàn bộ bước quét nặng (Nmap, Fuzzing thư mục, Nuclei) cần được chạy thử và lưu sẵn kết quả ở nhà. Trên lớp chỉ chạy các lệnh kiểm tra cực nhẹ (gần như không tốn lưu lượng) và trình bày dựa trên quy trình chuẩn + dữ liệu đã thu thập.

### 0.1. Checklist kiểm tra môi trường trước khi chạy thử
Mở terminal tại thư mục gốc dự án (`/Users/thuckieu/Documents/scripts/tool`) và chạy:

```bash
# 1. Kích hoạt môi trường ảo Python
source .venv/bin/activate

# 2. Kiểm tra đầy đủ binary bảo mật và xác thực file config.yaml
python3 scripts/check_env.py
webrecon check-tools
```
- **Tiêu chí đạt:** Tất cả công cụ lõi (`nmap`, `httpx`, `ffuf`, `feroxbuster`, `katana`, `nuclei`, `searchsploit`) báo `OK`; không bị xung đột binary `httpx` của Python; `config.yaml` hợp lệ.

### 0.2. Kiểm tra Burp Suite Pro & Burp Cookie Bridge
1. Mở Burp Suite Pro → vào **Extensions → Installed**, đảm bảo đã nạp file `burp_extension/dist/webrecon-cookie-bridge.jar`.
2. Kiểm tra tab **Output** của extension có dòng: `[WebRecon Cookie Bridge] Listening on http://127.0.0.1:8899`.
3. Kiểm tra nhanh bằng `curl` (chạy nội bộ `127.0.0.1`, không tốn 4G):
```bash
curl -s http://127.0.0.1:8899/health
# Kết quả mong đợi: {"status":"ok","service":"webrecon-burp-bridge"}
```

### 0.3. Chạy thử đầy đủ (Dry-run) ở nhà khi có mạng ổn định
1. Khởi động máy lab **HackTheBox Takeoff**, kết nối VPN và cập nhật `/etc/hosts` ánh xạ `<IP_LAB> takeoff.htb`.
2. **Pha 1 — Public Recon (góc nhìn ẩn danh):**
```bash
webrecon scan -u http://takeoff.htb --proxy http://127.0.0.1:8080 --no-burp-cookie
```
3. Mở trình duyệt gắn Burp Proxy (`127.0.0.1:8080`), truy cập `http://takeoff.htb`, đăng ký/đăng nhập một tài khoản thử nghiệm và đặt 1 vé máy bay để ứng dụng sinh dữ liệu chuyến đi/check-in.
4. **Pha 2 — Authenticated Fast Recon (`--auth-fast`):**
```bash
webrecon scan -u http://takeoff.htb --proxy http://127.0.0.1:8080 --auth-fast
```
5. Kiểm tra kết quả đầu ra đã được tạo đầy đủ trong `output/takeoff.htb/`:
   - `output/takeoff.htb/report.md` (báo cáo Markdown tổng hợp cộng dồn)
   - Các file dữ liệu chuẩn hóa: `nmap.json`, `fingerprint.json`, `crawl.json`, `js_analysis.json`, `params.json`, `vuln.json`.
6. **Sao lưu cố định bản báo cáo dry-run** (tránh lỡ tay ghi đè khi lên lớp):
```bash
cp -r output/takeoff.htb output/takeoff.htb.backup
```

### 0.4. Kịch bản dự phòng trên lớp (Plan A / Plan B / Plan C)
- **Plan A (4G ổn định + lab đang mở):** Chạy live các lệnh nhẹ: `webrecon check-tools`, `curl -s http://127.0.0.1:8899/health`, và tùy chọn chạy live `--auth-fast` (chỉ gửi lượng request nhỏ để crawl + phân tích tĩnh, **tuyệt đối không chạy lại fuzzing thư mục**).
- **Plan B (4G yếu / lab phản hồi chậm):** Chỉ chạy live 2 lệnh hoàn toàn cục bộ (`webrecon check-tools` và `curl http://127.0.0.1:8899/health`), sau đó mở trực tiếp `output/takeoff.htb/report.md` đã chuẩn bị từ bước dry-run để giải thích kết quả.
- **Plan C (Mất mạng hoàn toàn):** Toàn bộ bài thuyết trình vẫn chạy trơn tru 100% nhờ bản sao lưu `output/takeoff.htb/report.md` và kịch bản đọc tuần tự ngay dưới đây.

---

# BẮT ĐẦU THUYẾT TRÌNH (ĐỌC TUẦN TỰ TỪ ĐÂY)

---

## PHẦN 1: LỜI DẪN NHẬP & ĐẶT VẤN ĐỀ (~2.5 phút)

### 1.1. Lời mở đầu
> *“Thưa thầy/cô và các bạn, hôm nay em xin trình bày bài tập lớn với đề tài: **Xây dựng công cụ WebRecon — tự động hóa quy trình trinh sát ứng dụng web theo kiến trúc đường ống mô-đun**, và trình bày thực nghiệm phân tích bề mặt ứng dụng trên một môi trường lab cô lập là **HTB Takeoff**.”*

### 1.2. Đặt vấn đề & Chú giải khái niệm cơ bản
Trong kiểm thử xâm nhập ứng dụng web (Web Penetration Testing), giai đoạn đầu tiên và quan trọng nhất là **Trinh sát (Reconnaissance)** — tức là thu thập thông tin về cổng dịch vụ, công nghệ sử dụng, cấu trúc đường dẫn và các điểm nhập liệu của hệ thống mục tiêu để hình dung đầy đủ **bề mặt tấn công (attack surface)**.

Trên thực tế, khi thực hiện trinh sát thủ công, kiểm thử viên thường gặp **3 vấn đề lớn**:
1. **Phân mảnh công cụ:** Phải chạy rời rạc nhiều công cụ dòng lệnh khác nhau (`nmap`, `httpx`, `feroxbuster`, `katana`, `nuclei`...), tự copy kết quả từ bước này sang bước kia nên dễ bỏ sót dữ liệu.
2. **Nhiễu thông tin và lãng phí lưu lượng mạng:** Các công cụ dò quét dễ sinh ra hàng trăm kết quả trùng lặp, tài nguyên tĩnh (ảnh, CSS) hoặc phản hồi giả (Soft-404), gây tốn băng thông và khó phân tích.
3. **Đứt gãy giữa trạng thái ẩn danh và sau đăng nhập:** Phần lớn chức năng cốt lõi của ứng dụng web nằm phía sau màn hình đăng nhập. Việc copy thủ công cookie phiên (session cookie) từ trình duyệt vào từng công cụ CLI vừa mất thời gian, vừa dễ lỗi khi phiên hết hạn.

*(Giải thích ngắn thuật ngữ cho người nghe: **Hack The Box – HTB** là nền tảng cung cấp các máy chủ thực hành bảo mật được cô lập hoàn toàn, cho phép thực nghiệm hợp pháp và có kiểm soát mà không ảnh hưởng đến hệ thống thật.)*

### 1.3. Mục tiêu học thuật của đề tài
Dự án **WebRecon** được thiết kế nhằm giải quyết 3 mục tiêu cụ thể:
1. **Chuẩn hóa quy trình trinh sát thành một đường ống mô-đun (Modular Pipeline):** Tự động nối kết các bước từ quét cổng đến phân tích tĩnh HTML/JavaScript và tổng hợp thành một báo cáo thống nhất.
2. **Giải quyết bài toán đồng bộ phiên đăng nhập có kiểm soát:** Tích hợp cầu nối với **Burp Suite** *(công cụ proxy trung gian dùng để quan sát và kiểm tra lưu lượng HTTP giữa trình duyệt và máy chủ)* thông qua một extension tự viết (**Burp Cookie Bridge**) và chế độ quét nhanh sau đăng nhập (`--auth-fast`).
3. **Nâng cao chất lượng phân tích manh mối thay vì brute-force ồ ạt:** Tập trung lọc nhiễu, trích xuất form ẩn, tham số và nhận diện các chuỗi dữ liệu mã hóa/tuần tự hóa bất thường để cung cấp đầu vào chất lượng cho chuyên gia đánh giá.

> **[Chuyển ý sang Phần 2]:** *“Để đạt được 3 mục tiêu trên, em đã thiết kế kiến trúc của WebRecon theo hướng phân tầng và tách biệt rõ trách nhiệm từng thành phần. Sau đây em xin trình bày phương pháp và kiến trúc tổng thể của hệ thống.”*

---

## PHẦN 2: PHƯƠNG PHÁP THIẾT KẾ & KIẾN TRÚC WEBRECON (~3 phút)

### 2.1. Kiến trúc tổng thể (Modular Pipeline)
Hệ thống WebRecon (viết bằng Python, kết hợp một extension Java cho Burp Suite) được tổ chức thành 4 tầng chính:
- **Tầng giao diện CLI (`recon/cli.py`):** Cung cấp lệnh tổng hợp `webrecon scan` cùng 10 lệnh chạy lẻ từng mô-đun, cho phép kiểm soát linh hoạt luồng, timeout và proxy.
- **Tầng điều phối (`PipelineOrchestrator` & `TargetQueue`):** Quản lý hàng đợi mục tiêu, hỗ trợ chống trùng lặp giao thức HTTP/HTTPS, cơ chế **Checkpoint/Resume** (lưu tiến trình để chạy tiếp nếu mạng bị gián đoạn) và cơ chế dừng sớm (**fail-fast**) khi mục tiêu không phản hồi hoặc phiên đăng nhập hết hạn.
- **Tầng thực thi 8 mô-đun trinh sát (Bước 0 → Bước 7b):**
  - *Bước 0 (`nmap`):* Quét cổng mở và dịch vụ nền.
  - *Bước 1 (`httpx` + `TechDetector`):* Nhận diện công nghệ đa tầng từ HTTP Header, mã HTML, Cookie và banner dịch vụ.
  - *Bước 2 (`http_checks`):* Kiểm tra phương thức HTTP (`OPTIONS`), cấu hình `CORS` và đường dẫn nhạy cảm có chống Soft-404.
  - *Bước 3 & 4 (`ffuf` / `feroxbuster`):* Dò tìm Virtual Host và thư mục/tệp tin.
  - *Bước 5 (`katana`):* Thu thập liên kết (crawling), hỗ trợ tự động chuyển sang trình duyệt không giao diện (Headless) nếu gặp ứng dụng SPA.
  - *Bước 6 (`js_analysis` + `encoded_detector`):* Phân tích tĩnh tệp JavaScript, bóc tách thẻ `<form>`, trường ẩn (`hidden_params`), thuộc tính `HTMX` và phát hiện chuỗi mã hóa dựa trên độ hỗn loạn thông tin (Shannon entropy).
  - *Bước 7a & 7b (`nuclei` + `searchsploit`):* Quét dấu hiệu cấu hình/lỗ hổng theo tag công nghệ và tra cứu cơ sở dữ liệu Exploit-DB hoàn toàn ngoại tuyến (offline).
- **Tầng chuẩn hóa & Báo cáo (`parsers/*.py` & `ReportGenerator`):** Mọi đầu ra thô được xác thực qua schema **Pydantic** thành tệp JSON cấu trúc và tự động hợp nhất cộng dồn vào một tệp báo cáo duy nhất `output/<target>/report.md`.

### 2.2. Ba điểm nhấn kỹ thuật phục vụ thực chiến có kỷ luật
1. **Quy trình 2 pha tách bạch (Public Recon → Authenticated Fast Recon):**
   - *Pha 1:* Quét ở góc nhìn ẩn danh (`--no-burp-cookie`) để thấy chính xác những gì người dùng bên ngoài tiếp cận được.
   - *Pha 2:* Sau khi người dùng đăng nhập thủ công trên trình duyệt, chạy `--auth-fast` để **bỏ qua toàn bộ các bước quét nặng đã làm** (như Nmap, VHost, Fuzzing) và chỉ chạy tập trung `verify_auth_session` → `crawl` → `js-analyze` → tổng hợp tham số `params.json` → cập nhật `report.md`.
2. **Burp Cookie Bridge (`127.0.0.1:8899`):**
   - Extension Java (`webrecon-cookie-bridge.jar`) lắng nghe nội bộ trên máy cục bộ. Khi WebRecon chạy Pha 2, công cụ tự hỏi bridge để lấy cookie phiên mới nhất từ lịch sử HTTP của Burp Proxy (ưu tiên `Set-Cookie` mới nhất và tự loại bỏ cookie đã hết hạn), đồng thời kiểm tra hợp lệ phiên trước khi chạy.
3. **Kiểm soát lưu lượng và bảo vệ Proxy:**
   - Khi đi qua Burp Proxy (`--proxy`), các bước nhẹ (`httpx`, `katana`, `js-analyze`) đi trực tiếp để dựng sơ đồ ứng dụng (Site Map); riêng bước fuzzing chỉ gửi lại các đường dẫn hợp lệ (**Replay Hits**) để không làm ngập Burp bằng rác 404; còn `nuclei` chạy trực tiếp không qua proxy.

> **[Chuyển ý sang Phần 3]:** *“Đó là thiết kế ở mức lý thuyết và kiến trúc. Tiếp theo, em xin chuyển sang phần thực nghiệm quy trình này trên môi trường lab **HTB Takeoff** — một ứng dụng đặt vé máy bay có tên HTB Airways Booking.”*

---

## PHẦN 3: THỰC NGHIỆM & DEMO CÓ KỶ LUẬT TRÊN LAB `TAKEOFF` (~6 phút)

### 3.1. Lưu ý về phạm vi và điều kiện thực nghiệm
> *“Trước khi thao tác, em xin nêu rõ hai nguyên tắc của phần demo hôm nay:*
> 1. ***Về phạm vi học thuật:*** *Phần demo chỉ dừng ở giai đoạn **trinh sát và phân tích manh mối** — tức là thu thập cấu trúc ứng dụng và chỉ ra các điểm kỹ thuật đáng chú ý làm đầu vào cho đánh giá an toàn, không thực hiện bước khai thác.*
> 2. ***Về điều kiện mạng:*** *Do lớp học không có Wi-Fi và dữ liệu di động hạn chế, em tuân thủ đúng nguyên tắc kiểm thử có kỷ luật: không bắn fuzzing hay gửi lượng lớn request trực tiếp tại lớp. Thay vào đó, các bước nặng đã được chạy thử (dry-run) trước và lưu thành báo cáo chuẩn; tại lớp em sẽ kiểm tra trực tiếp trạng thái công cụ cục bộ, minh họa quy trình 2 pha và đi thẳng vào phân tích kết quả thu được.”*

### 3.2. Bước 1 — Kiểm tra sẵn sàng công cụ & Burp Cookie Bridge *(Chạy live, không tốn 4G)*
**Thao tác trên Terminal:**
```bash
webrecon check-tools
curl -s http://127.0.0.1:8899/health
```
**Lời giải thích kết quả quan sát được:**
- Lệnh `webrecon check-tools` xác nhận toàn bộ các binary bảo mật đã sẵn sàng trong `$PATH` và tệp cấu hình `config.yaml` vượt qua bước kiểm tra schema Pydantic.
- Lệnh `curl` tới `127.0.0.1:8899/health` trả về `{"status":"ok","service":"webrecon-burp-bridge"}`, chứng minh cầu nối giữa Burp Suite và WebRecon đang hoạt động cục bộ, sẵn sàng đồng bộ phiên đăng nhập.

### 3.3. Bước 2 — Pha 1: Public Recon (Góc nhìn ẩn danh)
**Lệnh chuẩn trong quy trình (đã thực thi ở bước dry-run):**
```bash
webrecon scan -u http://takeoff.htb --proxy http://127.0.0.1:8080 --no-burp-cookie
```
**Lời giải thích quy trình:**
- Cờ `--no-burp-cookie` cố ý tắt việc lấy cookie từ Burp Bridge để đảm bảo Pha 1 phản ánh đúng góc nhìn của người dùng chưa đăng nhập.
- Ở pha này, WebRecon lần lượt thực thi quét cổng (`nmap`), nhận diện công nghệ (`httpx` + `TechDetector`), kiểm tra header/CORS (`http_checks`), dò tìm đường dẫn và ghi kết quả ban đầu vào `output/takeoff.htb/report.md`.
- Trên lab `takeoff.htb`, Pha 1 cho thấy máy chủ mở 2 cổng (`22/tcp` SSH và `80/tcp` HTTP Nginx) và ứng dụng cung cấp trang đăng ký/đăng nhập (`/sign-up`, `/sign-in`).

### 3.4. Bước 3 — Chuyển pha: Đăng nhập thủ công & Đồng bộ phiên qua Burp Cookie Bridge
**Mô tả thao tác:**
- Kiểm thử viên mở trình duyệt đi qua Burp Proxy (`127.0.0.1:8080`), đăng nhập tài khoản thử nghiệm trên `http://takeoff.htb/sign-in` và sử dụng chức năng cơ bản (đặt một vé máy bay để ứng dụng tạo dữ liệu chuyến đi).
- Ngay khi máy chủ trả về cookie phiên (`session_token`, dạng **JWT** — *JSON Web Token, một chuỗi mã hóa dùng để xác thực phiên người dùng*), **Burp Cookie Bridge** tự động ghi nhận cookie mới nhất này mà kiểm thử viên không cần copy thủ công.

### 3.5. Bước 4 — Pha 2: Authenticated Fast Recon (`--auth-fast`)
**Lệnh trình bày:**
```bash
webrecon scan -u http://takeoff.htb --proxy http://127.0.0.1:8080 --auth-fast
```
*(Ghi chú thao tác cho người thuyết trình: Nếu 4G ổn định và lab đang mở, có thể chạy trực tiếp lệnh này vì `--auth-fast` chỉ crawl nhẹ và phân tích tĩnh, tốn rất ít lưu lượng. Nếu mạng yếu/mất mạng, giữ nguyên terminal và chuyển thẳng sang mở tệp `output/takeoff.htb/report.md` đã chuẩn bị sẵn.)*

**Lời giải thích cơ chế bên trong `--auth-fast`:**
1. WebRecon gọi `GET http://127.0.0.1:8899/session?host=takeoff.htb` để tự động nhận `session_token` mới nhất.
2. Hàm `verify_auth_session()` kiểm tra trước xem phiên có còn hiệu lực hay không — nếu gặp `401 Unauthorized` hoặc bị chuyển hướng về `/login`, công cụ **dừng ngay (fail-fast)** để tránh quét sai trạng thái và tốn băng thông vô ích.
3. Khi phiên hợp lệ, công cụ bỏ qua các bước quét nặng và chỉ chạy mới `crawl` (`katana`) → `js-analyze` (kèm `encoded_detector`) → tổng hợp tham số `params.json` → cập nhật cộng dồn vào `output/takeoff.htb/report.md`.

> **[Chuyển ý sang Phần 4]:** *“Sau khi hoàn tất cả hai pha, toàn bộ dữ liệu từ các công cụ rời rạc đã được chuẩn hóa và hợp nhất vào một báo cáo duy nhất là `output/takeoff.htb/report.md`. Bây giờ em xin đọc và phân tích 4 lớp kết quả quan sát được trên báo cáo này.”*

---

## PHẦN 4: PHÂN TÍCH KẾT QUẢ QUAN SÁT ĐƯỢC TRÊN `TAKEOFF` (~3.5 phút)

*(Mở sẵn tệp `output/takeoff.htb/report.md` — hoặc trình bày trực tiếp theo 4 mục tóm tắt dưới đây vì toàn bộ số liệu thật đã được trích nguyên văn.)*

### 4.1. Lớp 1 — Hạ tầng mạng và Dấu vân tay công nghệ (Nmap + Fingerprint)
- **Cổng dịch vụ mở:** Chỉ có 2 cổng:
  - `22/tcp`: `OpenSSH 10.0p2 Debian`
  - `80/tcp`: `nginx` (reverse proxy phục vụ ứng dụng web)
- **Công nghệ nhận diện được (Tech Stack):** `Nginx`, `Echo (Go)`, `Go`, `HTMX`, `JWT Authentication`.
- **Phân tích ý nghĩa:**
  - Header phản hồi có `X-Powered-By: Echo` — đây là một web framework viết bằng ngôn ngữ **Go**.
  - Ứng dụng sử dụng **HTMX** *(một thư viện frontend gọn nhẹ cho phép các thẻ HTML gửi yêu cầu HTTP trực tiếp qua thuộc tính `hx-get`/`hx-post` và cập nhật từng mảnh giao diện thay vì tải lại cả trang)*.
  - Nhận diện sớm bộ công nghệ `Go/Echo + HTMX` giúp kiểm thử viên hiểu ngay kiến trúc ứng dụng: logic xử lý nằm tập trung ở máy chủ Go, còn giao diện giao tiếp chủ yếu qua các mảnh HTML tại nhóm đường dẫn `/partials/*`.

### 4.2. Lớp 2 — Bản đồ bề mặt ứng dụng sau đăng nhập (Directory + Crawl + JS/HTMX)
Từ bảng *Executive Summary* của `report.md`:
- **86 đường dẫn** được phát hiện (trong đó WebRecon tự động phân loại và **ẩn 17 tệp tĩnh** như ảnh `.jpg`/`.png`, `.css` để người đọc chỉ tập trung vào 69 endpoint logic).
- **72 tài nguyên** thu thập qua crawl và **49 route ẩn** trích xuất từ mã HTML/JS.
- Các cụm chức năng chính lộ diện rõ ràng sau Pha 2:
  - Điều hướng giao diện mảnh (HTMX): `/dashboard`, `/partials/dashboard`, `/partials/search`, `/partials/trips`, `/partials/check-in`, `/partials/profile`, `/partials/payment-cards`.
  - Nghiệp vụ đặt vé & tài khoản: `/trips/K9NFPP`, `/tickets/K9NFPP/preview`, `/tickets/K9NFPP/download`, `POST /tickets/K9NFPP/notes`, `POST /bookings/K9NFPP/refund`, `POST /payment-cards`.
  - Nghiệp vụ làm thủ tục bay (Check-in): `/check-in` và form `POST /api/check-in`.

### 4.3. Lớp 3 — Manh mối kỹ thuật trọng tâm: Trường ẩn `qr_data` & cấu trúc Go `gob`
Đây là kết quả thể hiện rõ nhất giá trị của mô-đun phân tích tĩnh (`extractor.py` + `encoded_detector.py`) trong WebRecon:
- Trong mục **API & High-Interest Endpoints**, công cụ bóc tách được một biểu mẫu tại `/partials/check-in` gửi yêu cầu `POST /api/check-in` với **hai trường ẩn (hidden form fields)** — *tức các trường `<input type="hidden">` không hiển thị trên giao diện người dùng nhưng vẫn được trình duyệt gửi lên máy chủ*:
  - `gate=WEB`
  - `qr_data=ThAAHSpnb2IuVmVyaWZ5VGlja2V0QXV0aGVudGljaXR5...`
- Trong mục **Encoded Strings & Serialized Payloads**, bộ phân tích entropy của WebRecon tự động gắn cờ chuỗi `qr_data` này với độ hỗn loạn thông tin (entropy) cao **`5.653`**, xác định định dạng **Base64** và nhận diện bên trong có chữ ký cấu trúc tuần tự hóa nhị phân của Go (**Go `gob`**), kèm định danh kiểu dữ liệu **`*gob.VerifyTicketAuthenticity`**.
- **Giải thích ý nghĩa học thuật của manh mối này (dừng ở mức phân tích đầu vào):**
  - **Tuần tự hóa (Serialization)** là kỹ thuật chuyển một đối tượng dữ liệu trong bộ nhớ thành chuỗi byte để lưu trữ hoặc truyền qua mạng; trong Go, gói chuẩn `encoding/gob` thực hiện việc này.
  - Khi một ứng dụng đưa trực tiếp một đối tượng tuần tự hóa vào trường ẩn phía client (`qr_data`) rồi nhận lại qua API (`POST /api/check-in`), đây là **một bề mặt kiểm tra có độ ưu tiên rất cao** trong đánh giá an toàn phần mềm: kiểm thử viên cần xác minh xem máy chủ có bảo vệ tính toàn vẹn của dữ liệu (ví dụ bằng chữ ký mật mã MAC/HMAC) hay không, và các trường dữ liệu sau khi giải tuần tự hóa có được kiểm tra hợp lệ trước khi đưa vào logic xử lý phía máy chủ hay không.
  - **Giá trị cốt lõi của WebRecon:** Thay vì kiểm thử viên phải dò thủ công qua hàng chục trang và hàng trăm yêu cầu HTTP, công cụ đã **tự động thu hẹp không gian phân tích** từ 86 đường dẫn xuống đúng 1–2 manh mối có giá trị kỹ thuật cao nhất.

### 4.4. Lớp 4 — Đánh giá tự động bằng chữ ký (Nuclei + SearchSploit)
- **Nuclei** ghi nhận **6 phát hiện ở mức `INFO`** (chủ yếu là thiếu một số HTTP security header, cấu hình CSP chưa chặt và header `X-XSS-Protection` đã lỗi thời).
- **SearchSploit cục bộ (offline)** trích xuất được `OpenSSH 10.0p2` và `nginx` (ẩn phiên bản), không ghi nhận CVE công khai khớp trực tiếp.
- **Nhận xét đối chiếu:** Kết quả này minh chứng một nguyên lý quan trọng trong kiểm thử bảo mật: *các máy quét lỗ hổng tự động dựa trên chữ ký (signature-based) thường chỉ phát hiện được lỗi cấu hình hoặc CVE đã biết; còn các điểm yếu tiềm ẩn trong thiết kế luồng dữ liệu (như trường ẩn `qr_data` ở trên) đòi hỏi công cụ trinh sát có khả năng bóc tách ngữ cảnh ứng dụng kết hợp với tư duy phân tích của con người.*

> **[Chuyển ý sang Phần 5]:** *“Từ những kết quả thực nghiệm vừa phân tích, em xin đi đến phần cuối cùng: bàn luận tổng kết, nhìn nhận khách quan các giới hạn của công cụ và rút ra bài học từ đề tài.”*

---

## PHẦN 5: BÀN LUẬN, GIỚI HẠN VÀ BÀI HỌC (~2 phút)

### 5.1. Bàn luận học thuật
- **Kỷ luật quy trình quan trọng hơn brute-force:** Thực nghiệm cho thấy một quy trình trinh sát có cấu trúc (chia 2 pha ẩn danh / sau đăng nhập, tách lọc tài nguyên tĩnh, phân tích ngữ cảnh HTML/JS) mang lại manh mối sâu sắc hơn nhiều so với việc chạy fuzzing ồ ạt bằng danh sách từ điển lớn — đặc biệt trong bối cảnh băng thông mạng hạn chế hoặc yêu cầu không gây quá tải máy chủ mục tiêu.
- **Tự động hóa là công cụ khuếch đại tư duy:** WebRecon không thay thế chuyên gia bảo mật, mà loại bỏ các thao tác lặp lại dễ sai sót (chạy tool rời rạc, copy cookie, tổng hợp báo cáo), giúp kiểm thử viên dành trọn thời gian cho việc đọc hiểu kiến trúc và đánh giá rủi ro.

### 5.2. Giới hạn hiện tại của hệ thống
Một cách khách quan, WebRecon vẫn còn 3 giới hạn cần tiếp tục hoàn thiện:
1. **Phụ thuộc hệ sinh thái công cụ bên ngoài:** Pipeline cần các binary độc lập (`nmap`, `httpx`, `katana`, `feroxbuster`, `nuclei`, `searchsploit`) được cài đặt đúng phiên bản trên máy chủ kiểm thử.
2. **Giới hạn của phân tích tĩnh:** Bộ bóc tách HTML/JS và nhận diện chuỗi mã hóa hoạt động tốt trên ứng dụng server-rendered/HTMX hoặc JS rõ ràng, nhưng sẽ giảm hiệu quả nếu gặp mã JavaScript bị rối hóa mạnh (heavy obfuscation) hoặc dữ liệu chỉ sinh ra sau nhiều bước tương tác phức tạp.
3. **Chưa tự động kiểm chứng lỗ hổng logic nghiệp vụ:** Công cụ chỉ dừng ở mức phát hiện và xếp hạng manh mối; việc xác minh xem một manh mối (như trường `qr_data`) có thực sự dẫn đến lỗ hổng hay không vẫn cần đánh giá thủ công có kiểm soát.

### 5.3. Bài học rút ra & Lời kết
- **Bài học kỹ thuật:** Thiết kế mô-đun rõ ràng, kiểm tra dữ liệu bằng Pydantic, cơ chế Checkpoint/Resume và fail-fast giúp hệ thống vận hành ổn định ngay cả trong điều kiện mạng chập chờn.
- **Bài học về đạo đức nghề nghiệp:** Mọi hoạt động trinh sát và kiểm thử an toàn thông tin chỉ được phép thực hiện trong phạm vi có ủy quyền rõ ràng (như môi trường lab cô lập Hack The Box hoặc hệ thống thuộc quyền sở hữu).

> *“Phần trình bày của em đến đây là kết thúc. Em xin cảm ơn thầy/cô và các bạn đã lắng nghe, và rất mong nhận được các câu hỏi, góp ý để em hoàn thiện đề tài tốt hơn.”*

---

## PHỤ LỤC: GỢI Ý TRẢ LỜI NHANH KHI GIẢNG VIÊN HỎI PHẢN BIỆN (Q&A)

*(Chỉ xem nhanh khi cần lúc trả lời câu hỏi, không cần đọc trong phần thuyết trình chính)*

1. **Hỏi:** *Tại sao không dùng luôn Burp Suite Scanner mà phải viết thêm WebRecon?*  
   **Đáp:** Burp Suite mạnh về phân tích tương tác thủ công và quét chủ động sâu, nhưng không tự điều phối các công cụ trinh sát mạng/CLI như `nmap`, `feroxbuster`, `katana`, `nuclei`, `searchsploit` thành một pipeline có cấu trúc JSON/Markdown. WebRecon không thay thế Burp mà **bổ trợ trực tiếp cho Burp** (đẩy kết quả sạch vào Burp Site Map qua Replay Proxy và đọc ngược cookie phiên từ Burp qua Cookie Bridge).

2. **Hỏi:** *Nếu cookie phiên hết hạn giữa chừng khi chạy `--auth-fast` thì công cụ xử lý thế nào?*  
   **Đáp:** Trước khi chạy crawl và phân tích JS, WebRecon gọi hàm `verify_auth_session()` để kiểm tra phản hồi thực tế. Nếu gặp `401 Unauthorized` hoặc bị chuyển hướng về trang đăng nhập (`/login`, `/sign-in`), công cụ dừng ngay theo cơ chế **fail-fast** và thông báo người dùng đăng nhập lại trên trình duyệt, tránh sinh dữ liệu sai lệch.

3. **Hỏi:** *Tại sao trong demo không chạy quét fuzzing trực tiếp?*  
   **Đáp:** Thứ nhất là do điều kiện thực tế tại lớp không có Wi-Fi và dữ liệu 4G hạn chế. Thứ hai, về mặt phương pháp luận, một bài thuyết trình về quy trình kiểm thử nên nhấn mạnh vào **khả năng chuẩn bị trước (dry-run), kiểm soát lưu lượng mạng và năng lực phân tích manh mối** thay vì chờ màn hình chạy hàng chục nghìn request brute-force.
