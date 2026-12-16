# Ghi chú phát triển & kết nối — `ogk-agent-service`

## 1. Môi trường & cấu trúc dự án (Bước 1)
* **Thư mục làm việc:** `C:\OGK\ogk-agent-service` (Python 3.11+ dùng `.venv`).
* **Thư viện đã cài:** `psutil`, `pywin32`, `sqlalchemy`, `httpx`, `cryptography`.
* **File `.gitignore`:** Đã chặn đẩy `.venv/`, `__pycache__/`, file `.db/.sqlite`, `.env`, `dist/`, `build/` lên GitHub.

## 2. Quét tiến trình & băm SHA-256 (`hash_proc.py` — Bước 2)
* **Đã làm:** Hàm `get_sha256(file_path)` tính mã băm SHA-256 của file thực thi `.exe` và `list_running_apps()` liệt kê các tiến trình đang chạy (`pid`, `name`, `exe`, `sha256`).
* **Mục đích:** Nhận diện chính xác phần mềm kể cả khi trẻ đổi tên file (ví dụ đổi `notepad.exe` thành `game.exe`).
* **Cách kết hợp sau này:**
  * Nối với **Policy từ Server (`ogk-server`)**: Lấy danh sách ứng dụng cho phép/chặn (gồm tên tiến trình + mã SHA-256) để so khớp.
  * Nối với **Tray UI (`ogk-tray`)**: Khi phát hiện tiến trình nằm trong danh sách chặn thì kết thúc tiến trình và gửi lý do + người đặt luật sang Tray UI để hiển thị popup (không chặn im lặng).
  * Nối với **`db_cache.py`**: Ghi lại sự kiện `blocked_app` vào hàng đợi SQLite.

## 3. Kho dữ liệu cục bộ SQLite (`db_cache.py` — Bước 3)
* **Đã làm:** Lớp `LocalCacheDB` tạo 2 bảng trong SQLite (chế độ `WAL`):
  * `events_queue`: Lưu hàng đợi sự kiện (`idempotency_key`, `ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id`, `synced`).
  * `policy_store`: Lưu bản sao chính sách gần nhất (`policy_id`, `policy_version`, `raw_json`).
* **Mục đích:** Đệm dữ liệu khi mất mạng và lưu chính sách chạy cục bộ.
* **Cách kết hợp sau này:**
  * Đổi đường dẫn DB từ file test sang thư mục `ProgramData` (chỉ cấp quyền ghi cho `SYSTEM` và `Administrators`) và mã hóa các trường nhạy cảm bằng AES-GCM.
  * Khi có mạng, lấy các dòng có `synced = 0` gửi lên endpoint `POST /events` của Sang kèm `idempotency_key` để tránh đếm trùng, sau đó đánh dấu `synced = 1`.
  * Khi phụ huynh bấm "Xóa toàn bộ dữ liệu của con tôi", xóa sạch dữ liệu trong SQLite cục bộ.

## 4. Kết nối mạng tới Server của Sang (`api_client.py` — Bước 4)
* **Đã làm:** Lớp `ServerClient` dùng `httpx` hỗ trợ gắn header `Authorization: Bearer <token>`, kiểm tra kết nối (`ping_docs_or_health`) và gửi dữ liệu JSON (`post_json`).
* **Mục đích:** Làm cầu nối giao tiếp HTTPS giữa máy trẻ và `ogk-server`.
* **Cách kết hợp sau này (cần hỏi Sang chốt chi tiết):**
  * Điền `base_url` thật của Sang vào `config.py` và cấu hình Certificate Pinning (TLS 1.2+) nếu server dùng chứng chỉ tự ký.
  * Viết thêm các hàm gọi đúng endpoint của Sang: `POST /enroll` (mã 8 ký tự + `device_fingerprint` -> nhận `device_id`, access token 15p, refresh token), `POST /heartbeat` (mỗi 60s), `GET /policy` (kiểm tra chữ ký/HMAC), `POST /events`, và kênh `WebSocket` nhận lệnh khẩn (`khóa ngay`, `mở khóa`, `+15 phút` < 5s).

  ## 5. Bộ đếm giờ & chống lùi đồng hồ (`time_tracker.py` — Bước 5)
* **Đã làm:** Lớp `ScreenTimeTracker` và hàm `is_slot_allowed_7x48` tính thời gian sử dụng thực tế, bỏ qua lúc khóa màn hình hoặc không thao tác > 5 phút, hỗ trợ hạn mức ngày thường/cuối tuần, lịch tuần `7×48` (30 phút/ô), cảnh báo 10/5/1 phút, ân hạn 60 giây và phát hiện lùi đồng hồ hệ thống.
* **Mục đích:** Đếm giờ chính xác theo tiêu chí đồ án và ngăn hành vi chỉnh đồng hồ để kéo dài thời gian sử dụng.
* **Cách kết hợp sau này:**
  * Nối với **Windows API / sự kiện hệ thống**: Lấy trạng thái khóa màn hình và thời điểm thao tác chuột/phím cuối cùng thay cho tham số giả lập trong `tick()`.
  * Nối với **Policy từ Server (`ogk-server`)**: Nhận `weekday_quota_sec`, `weekend_quota_sec` và ma trận `7×48` từ chính sách đã ký/xác thực, đồng thời cập nhật ngay khi nhận lệnh khẩn (`+15 phút`, `khóa ngay`, `mở khóa`) qua WebSocket.
  * Nối với **`ogk-tray` & `db_cache.py`**: Gửi `remaining_sec`, cảnh báo 10/5/1 phút và lý do khóa sang Tray UI; lưu sự kiện (`quota_warning`, `locked`, ...) vào SQLite cục bộ.
```[cite: 1, 2]

## 6. Kiểm soát ứng dụng theo tên & SHA-256 (`app_blocker.py` — Bước 6)
* **Đã làm:** Hàm `compute_sha256` tính mã băm file `.exe` và lớp `AppBlocker` đối chiếu danh sách chặn/cho phép theo SHA-256 và tên tiến trình, hỗ trợ chế độ chạy thử (`dry_run`) và kết thúc tiến trình khi áp dụng thật.
* **Mục đích:** Chặn đúng ứng dụng ngay cả khi người dùng đổi tên file thực thi và ghi nhận thông tin giải thích lý do chặn.
* **Cách kết hợp sau này:**
  * Nối với **Policy từ Server (`ogk-server`)**: Nhận danh sách ứng dụng chặn/cho phép (tên tiến trình + SHA-256) và *(nếu làm mục NÊN CÓ)* phân nhóm ứng dụng để phục vụ ngân sách thời gian theo nhóm[cite: 1, 2].
  * Nối với **`ogk-tray` & `db_cache.py`**: Khi chặn thành công (`terminated=True`), gửi `reason` và `set_by` sang Tray UI để bật cửa sổ giải thích lý do (không im lặng), đồng thời lưu sự kiện `blocked_app` vào SQLite cục bộ[cite: 1].

  ## 7. Bộ lọc tên miền, miễn chặn & SafeSearch (`domain_filter.py` — Bước 7)
* **Đã làm:** Lớp `DomainPolicyFilter` cùng hàm chuẩn hóa tên miền kiểm tra danh sách miễn chặn vĩnh viễn, chặn tên miền và toàn bộ tên miền con (`endswith(".domain")`), danh sách cho phép và ánh xạ SafeSearch (`forcesafesearch.google.com`, v.v.).
* **Mục đích:** Tách riêng phần quyết định lọc web/tìm kiếm an toàn và minh bạch trước khi gắn vào DNS proxy tại `127.0.0.1:53`[cite: 1].
* **Cách kết hợp sau này:**
  * Nối với **DNS Proxy `127.0.0.1:53`**: Khi nhận truy vấn DNS, gọi `flt.evaluate(qname)` để quyết định trả lời chặn, trỏ CNAME SafeSearch hoặc chuyển tiếp phân giải bình thường.
  * Nối với **Policy từ Server (`ogk-server`)**: Nạp danh sách chặn/cho phép theo nhóm độ tuổi (mặc định 6–11 tuổi) và giữ luôn danh sách miễn chặn vĩnh viễn (cổng trường, 111, cứu hộ khẩn cấp)[cite: 1, 2].
  * Nối với **`ogk-tray` & `db_cache.py`**: Khi `action == "block"`, gửi `reason` và `set_by` sang Tray UI để giải thích lý do chặn (không im lặng) và lưu sự kiện `blocked_domain` (với `subject` là tên miền cấp hai, không lưu URL đầy đủ) vào SQLite cục bộ[cite: 1].

  ## 8. DNS Proxy cục bộ tại 127.0.0.1:53 (`dns_proxy.py` — Bước 8)
* **Đã làm:** Lớp `LocalDNSProxy` lắng nghe UDP tại `127.0.0.1:53`, phân tích tên miền truy vấn, gọi `DomainPolicyFilter.evaluate()` để trả về `NXDOMAIN` khi chặn, trả về `CNAME` SafeSearch khi cần, hoặc chuyển tiếp lên upstream DNS khi được phép.
* **Mục đích:** Lọc website/tên miền con, cưỡng chế SafeSearch qua DNS và giữ danh sách miễn chặn vĩnh viễn tại máy cục bộ.
* **Cách kết hợp sau này:**
  * Nối với **`db_cache.py`**: Khi `action == "block"`, ghi sự kiện `blocked_domain` (với `subject` là tên miền cấp hai, không lưu URL đầy đủ) và có thể ghi `domain_query` theo chính sách vào hàng đợi SQLite.
  * Nối với **`ogk-tray`**: Khi chặn tên miền, gửi `reason` và `set_by` sang Tray UI để hiển thị thông báo giải thích (không chặn im lặng) và hỗ trợ nút "Con nghĩ trang này bị chặn nhầm"[cite: 1].
  * Nối với **cấu hình mạng Windows & Service**: Khi chạy bản chính thức/service, cấu hình DNS adapter của máy dùng `127.0.0.1` và khôi phục/xử lý an toàn khi dừng dịch vụ.

  ## 9. Mã hóa AES-GCM & đồng bộ lô sự kiện (`sync_crypto.py` — Bước 9)
* **Đã làm:** Lớp `AESGCMCipher` (mã hóa/giải mã AES-GCM với nonce 12-byte ngẫu nhiên), hàm `derive_aes_key` suy dẫn khóa 32-byte, cùng các hàm `build_event_with_key`, `make_batches`, `apply_sync_ack` phục vụ gửi sự kiện theo lô kèm `idempotency_key`.
* **Mục đích:** Bảo vệ dữ liệu nhạy cảm lưu cục bộ và đảm bảo khi mất mạng rồi đồng bộ lại, server không đếm sự kiện hai lần.
* **Cách kết hợp sau này:**
  * Nối với **DPAPI / biến môi trường Windows**: Lấy khóa bí mật qua DPAPI hoặc biến môi trường thay vì giá trị test, đồng thời băm bí mật thiết bị theo yêu cầu bảo mật lưu trữ.
  * Nối với **`db_cache.py` & `api_client.py`**: Mã hóa token/dữ liệu nhạy cảm trước khi lưu SQLite; khi có mạng, lấy sự kiện chưa gửi chia lô gửi lên endpoint sự kiện của server kèm `idempotency_key` và cập nhật trạng thái `synced` theo phản hồi từ server.
```[cite: 1, 2]

Bạn đã chạy thử `sync_crypto.py` xong chưa, hay muốn sang làm tiếp **khung Windows Service (`pywin32`) + quy tắc tự dừng nếu Tray UI không hiển thị được**?

## 10. Điều phối vòng chạy & kiểm tra Tray UI (`service_runner.py` — Bước 10)
* **Đã làm:** Lớp `AgentRunner` phối hợp `ScreenTimeTracker`, `AppBlocker` và `LocalCacheDB`, kiểm tra trạng thái sống của Tray UI để tự dừng nếu không hiển thị được biểu tượng, và kiểm tra chính sách hết hạn khi mất mạng lâu.
* **Mục đích:** Tạo khung vận hành thống nhất cho agent trước khi bọc thành Windows Service (`pywin32`) và kết nối với server/UI.
* **Cách kết hợp sau này:**
  * Nối với **`ogk-tray` (IPC)**: Nhận tín hiệu heartbeat từ Tray UI qua Named Pipe hoặc HTTP `127.0.0.1` có token cục bộ; gửi thông tin đồng hồ, cảnh báo và lý do chặn sang Tray UI[cite: 1].
  * Nối với **`api_client.py` & WebSocket**: Cập nhật `policy_fetched_at` khi tải policy mới có chữ ký/HMAC hợp lệ; áp dụng ngay lệnh khẩn (`khóa ngay`, `mở khóa`, `+15 phút`) và đẩy lô sự kiện khi có mạng[cite: 1].
  * Nối với **Windows Service (`pywin32`) & ACL/DPAPI**: Bọc `AgentRunner.run_loop()` vào `ServiceFramework` chạy dưới `LocalSystem`, lưu DB ở thư mục `ProgramData` (ACL chỉ cho `SYSTEM` và `Administrators` ghi)[cite: 1].

  ## 11. Khung Windows Service với `pywin32` (`win_service.py` — Bước 11)
* **Đã làm:** Lớp `OGKAgentWindowsService` kế thừa `win32serviceutil.ServiceFramework` với các hàm `SvcDoRun`, `SvcStop` và vòng lặp nền gọi `AgentRunner.run_once()`.
* **Mục đích:** Đưa agent từ script chạy tay sang dạng dịch vụ nền chuẩn của Windows (`LocalSystem`), có thể điều khiển qua Service Control Manager[cite: 1].
* **Cách kết hợp sau này:**
  * Nối với **cấu hình thư mục & quyền Windows**: Chuyển đường dẫn DB sang thư mục cấu hình trong `ProgramData` có ACL chỉ cho `SYSTEM` và `Administrators` ghi, cấu hình Service Recovery Options tự khởi động lại khi lỗi[cite: 1].
  * Nối với **`ogk-tray` & `api_client.py`**: Cập nhật trạng thái Tray UI qua IPC thay vì chỉ gọi giả lập, đồng bộ heartbeat/policy/events/WebSocket với server của Sang[cite: 1, 2].
  * Nối với **đóng gói PyInstaller**: Build thành file `.exe` để chạy ổn định trên Windows 10/11 (x64) với tài khoản trẻ không có quyền Admin[cite: 1].

  ## 11. Khung Windows Service với `pywin32` (`win_service.py` — Bước 11)
* **Đã làm:** Lớp `OGKAgentWindowsService` kế thừa `win32serviceutil.ServiceFramework` với các hàm `SvcDoRun`, `SvcStop` và vòng lặp nền gọi `AgentRunner.run_once()`.
* **Mục đích:** Đưa agent từ script chạy tay sang dạng dịch vụ nền chuẩn của Windows (`LocalSystem`), có thể điều khiển qua Service Control Manager[cite: 1].
* **Cách kết hợp sau này:**
  * Nối với **cấu hình thư mục & quyền Windows**: Chuyển đường dẫn DB sang thư mục cấu hình trong `ProgramData` có ACL chỉ cho `SYSTEM` và `Administrators` ghi, cấu hình Service Recovery Options tự khởi động lại khi lỗi[cite: 1].
  * Nối với **`ogk-tray` & `api_client.py`**: Cập nhật trạng thái Tray UI qua IPC thay vì chỉ gọi giả lập, đồng bộ heartbeat/policy/events/WebSocket với server của Sang[cite: 1, 2].
  * Nối với **đóng gói PyInstaller**: Build thành file `.exe` để chạy ổn định trên Windows 10/11 (x64) với tài khoản trẻ không có quyền Admin[cite: 1].

  ## 12. Thư mục `ProgramData`, quyền ACL & DPAPI (`dpapi_store.py` — Bước 12)
* **Đã làm:** Tạo `C:\ProgramData\OGK\Agent`, khóa ACL qua `icacls` chỉ cho `SYSTEM` và `Administrators` toàn quyền, viết `dpapi_store.py` mã hóa cấu hình nhạy cảm bằng DPAPI và trỏ `config.py` / `win_service.py` sang `DEFAULT_DB_PATH`.
* **Mục đích:** Tách dữ liệu vận hành khỏi thư mục mã nguồn và ngăn tài khoản người dùng thường sửa/xóa DB hoặc đọc trộm khóa.

## 13. Đóng gói `.exe` bằng PyInstaller & Service Recovery (Bước 13)
* **Đã làm:** Đóng gói `win_service.py` thành `dist\OGKAgentService.exe` bằng PyInstaller (`--onefile`, `--hidden-import=win32timezone`, `cryptography`, `sqlite3`) và cấu hình `sc.exe failure` tự khởi động lại khi gặp sự cố.
* **Mục đích:** Tạo bản thực thi độc lập chạy trên Windows 10/11 (x64) và tăng khả năng tự phục hồi của dịch vụ nền.
* **Lưu ý khi ráp code:** Sau khi hoàn tất phần ráp API/WebSocket/IPC thật của Sang và Tray UI, cần chạy lại lệnh PyInstaller để cập nhật bản `.exe` mới nhất.

## Tích hợp Local IPC với OGK Tray (`tray_ipc.py`)

* **Địa chỉ & cổng lắng nghe:** `http://127.0.0.1:47811` (chỉ bind `127.0.0.1`, chạy luồng nền `TrayIPCServerThread` bằng FastAPI + Uvicorn).
* **Token xác thực:** Tự sinh token ngẫu nhiên mỗi lần khởi động IPC, lưu tại `C:\ProgramData\OGK\Tray\ipc_token.txt` và kiểm tra header `X-OGK-Token` trên mọi request từ Tray.
* **Các endpoint IPC:**
  * `POST /v1/tray/heartbeat`: Nhận `{"windows_user": ...}`, trả `enrolled`, `applies_to_this_user`, `remaining_sec`, `should_lock`, `lock_reason` (bao gồm `"grace_period_60s"` khi ân hạn), `grace_remaining_sec`, và `notices` (mỗi notice phát một lần rồi xóa khỏi hàng đợi).
  * `POST /v1/tray/requests`: Nhận `{"type": "more_time" | "wrong_block", "subject": ..., "minutes": ..., "note": ...}`, trả `202` kèm `request_id` hoặc lỗi có mã `TOO_MANY_PENDING` khi vượt giới hạn chờ.
  * `POST /v1/tray/transparency`: Trả `used_sec`, `top_apps` (`name`, `used_sec`), `top_domains` (`domain`, `count`), `blocked_count`, và `rule_changes` (`at`, `set_by`, `what`, `old`, `new`).
  * `POST /v1/tray/enroll`: Nhận `{"code": ..., "windows_user": ...}`, trả mã trạng thái `200`, `409`, `422`, hoặc `501`.
* **Vòng đời & thông báo (`notices`):** `TrayIPCServerThread` khởi động trước `WaitForSingleObject` trong `SvcDoRun` và dừng trong `SvcStop`; `AgentRunner` gắn `ipc_bridge` và gọi `push_notice(...)` kèm cờ chống lặp (`_warned_5m`, `_notified_locked`, v.v.) cho các sự kiện `quota_warning`, `blocked_app`, `blocked_domain`, `locked`, `request_answered`, và `time_added`.

