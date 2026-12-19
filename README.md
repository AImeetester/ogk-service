# ogk-service — Agent Service của OpenGuard Kids (OGK-Agent)

Windows Service chạy dưới LocalSystem trên máy của trẻ: đếm giờ, khóa theo hạn mức và lịch, chặn ứng dụng,
lọc web bằng DNS proxy 127.0.0.1:53, đồng bộ với OGK-Server, và cung cấp dữ liệu cho Tray UI qua 127.0.0.1:47811.

| Thành phần | Repo |
|---|---|
| Agent Service (repo này, fork từ `thanhvinh95chomoi/DoAn_MangMayTinh`) | `ogk-service` |
| Tray UI | `ogk-tray` — hợp đồng giao tiếp: `IPC_CONTRACT.md` (v0.7) |
| Server + API | `ogk-server` — Contract Pack v1.8.0 |

## Các file

| File | Việc |
|---|---|
| `win_service.py` | Bọc thành Windows Service, nhận sự kiện khóa/mở khóa phiên (`SERVICE_CONTROL_SESSIONCHANGE`) |
| `agent_core.py` | Ráp mọi thành phần; chạy tay để thử: `python agent_core.py` |
| `service_runner.py` | Nhịp 2 giây: tạm dừng khi không có Tray, đếm giờ, quyết định khóa, quét tiến trình, nhận lệnh khẩn |
| `time_tracker.py` | Bộ đếm giờ theo ngày ở múi giờ của trẻ, cảnh báo 10/5/1 phút, ân hạn 60 giây, đồng hồ tin cậy chống chỉnh giờ |
| `sync_worker.py` | Heartbeat 60 giây, tải + verify chính sách, gửi sự kiện theo lô, lệnh khẩn, lệnh xóa dữ liệu, yêu cầu của trẻ |
| `device_api.py` | Client `/device/**`, `/child-view/**`: ghép đôi, refresh token xoay vòng, ghim chứng chỉ |
| `policy.py` | Verify chữ ký Ed25519, chống quay lui revision, đọc nội dung chính sách |
| `domain_filter.py` | Quyết định lọc tên miền theo `precedence`, nhóm phân loại, miễn chặn, SafeSearch, chặn DoH |
| `dns_proxy.py` | DNS proxy UDP+TCP tại 127.0.0.1 và ::1 |
| `app_blocker.py` | Chặn ứng dụng theo tên .exe và SHA-256, ghi app_start / app_stop |
| `ws_client.py` | WebSocket tới server: lệnh khẩn < 5 giây, chính sách mới áp ngay, heartbeat khi đang kết nối |
| `exemption_baseline.json` | Danh sách miễn chặn nhúng trong bộ cài (bản sao từ Contract Pack), dùng khi chưa có chính sách |
| `tray_ipc.py` | HTTP cục bộ cho Tray (đặc tả IPC v0.7) |
| `transparency.py` | Đổi lịch sử chính sách của server sang "Bố mẹ đã thay đổi gì" |
| `db_cache.py` | SQLite (WAL) trong ProgramData: hàng đợi sự kiện, chính sách đã ký, giờ đã dùng, lệnh đã làm |
| `dpapi_store.py` | Token thiết bị lưu bằng DPAPI phạm vi máy; ACL thư mục chỉ SYSTEM/Administrators |
| `win_platform.py` | Đổi/khôi phục DNS card mạng, tắt DoH của Chrome/Edge/Firefox, đọc người dùng phiên console |
| `install.ps1`, `uninstall.ps1` | Bộ cài: chép exe, ghi cấu hình, cài Service + Recovery, Tray tự chạy (HKLM Run) |
| `tests/` | 34 test: server giả theo contract, server WebSocket giả, và bộ golden vectors của Contract Pack (`tests/contract/`) |

## Các quyết định cần bảo vệ khi vấn đáp

| Vấn đề | Lựa chọn | Lý do |
|---|---|---|
| Chính sách hết hạn (đề 2.3) | Không fail-open, không khóa cả máy: **tiếp tục áp chính sách đã ký gần nhất vô thời hạn**, miễn chặn luôn truy cập được | Khớp agent-sync-protocol của server ("không bao giờ nới lỏng"). Mất mạng không phải lý do để trẻ được dùng tự do, nhưng khóa cả máy thì trẻ mất cả việc học |
| Không có Tray | Tạm dừng thực thi, ghi `app_stop ogktray.exe` gửi phụ huynh; không tắt Service | Đề: không hiện được biểu tượng thì agent phải dừng. Tắt hẳn thì lúc mới bật máy (chưa ai đăng nhập) Service cũng tắt |
| Chống chỉnh đồng hồ | Đồng hồ tin cậy = `server_time` + monotonic; mất mạng thì không cho lùi quá mốc đã lưu | Lùi giờ Windows 3 tiếng không đổi "hôm nay", không đổi số đã dùng |
| Đếm giờ thực | Chỉ đếm khi phiên không khóa và có thao tác trong 300 giây; mỗi nhịp tối đa 10 giây | Service ở Session 0 không đọc được thao tác của trẻ, nên Tray gửi `idle_sec` |
| Khóa máy | Tray gọi `LockWorkStation()`; Service quyết định | Service ở Session 0 không khóa được màn hình người dùng. Màn hình khóa chuẩn không chặn chức năng khẩn cấp của HĐH (NT6) |
| Lúc khóa (lệnh khóa, ngoài giờ, hết hạn mức) | DNS chặn mọi trang trừ miễn chặn (đúng precedence của contract); kết nối của agent tới server luôn được phép; **không** tắt hàng loạt ứng dụng | Màn hình đã khóa bằng LockWorkStation; tắt ứng dụng làm trẻ mất bài dở. Agent vẫn phải nhận được lệnh UNLOCK |
| DoH (Phụ lục) | Chặn các điểm cuối DoH phổ biến, trả NXDOMAIN cho `use-application-dns.net`, tắt DoH bằng chính sách HKLM của Chrome/Edge/Firefox | Không để trình duyệt vượt DNS proxy |

## Chạy test (Linux, macOS hoặc Windows)

```
pip install -r requirements.txt pytest
python -m pytest -q tests
```

## Đóng gói và cài trên Windows 10/11

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt pyinstaller
pyinstaller --onefile --name OGKAgentService --hidden-import win32timezone ^
  --collect-data publicsuffixlist --collect-data tzdata --collect-submodules websockets ^
  --add-data "exemption_baseline.json;." ^
  --hidden-import uvicorn.logging --hidden-import uvicorn.loops.auto ^
  --hidden-import uvicorn.protocols.http.auto --hidden-import uvicorn.lifespan.on win_service.py
```

Chép `dist\OGKAgentService.exe` và `OGKTray.exe` (repo ogk-tray) vào cùng thư mục với `install.ps1`, rồi chạy
PowerShell **Run as Administrator**:

```
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ChildUser TenTaiKhoanCuaTre
```

Log: `C:\ProgramData\OGK\Logs\agent_service.log`. Thử nhanh không cài Service: `python win_service.py debug`.

### Kiểm tra nhanh sau khi cài

| Tiêu chí của đề | Cách thử |
|---|---|
| Ghép đôi | Dashboard tạo mã, nhập ở Tray, Dashboard thấy thiết bị online trong 60 giây |
| Quota 3 phút | Dashboard đặt hạn mức 3 phút, dùng máy: cảnh báo, ân hạn 60 giây, khóa |
| Ngoài khung giờ khóa trong 5 giây | Tắt ô giờ hiện tại trong lịch 7×48 |
| Đổi tên notepad.exe vẫn bị chặn | Chặn theo SHA-256 của notepad.exe, chép thành `game.exe` rồi mở |
| Lọc DNS, tên miền con | `nslookup sub.example-game.com` trả NXDOMAIN; Tray hiện lý do |
| SafeSearch | `nslookup www.google.com` trả CNAME `forcesafesearch.google.com` |
| Lùi đồng hồ 3 giờ | Đổi giờ Windows: thời gian còn lại không tăng |
| Lệnh khẩn dưới 5 giây | Dashboard "Khóa ngay": máy khóa ngay qua WebSocket (log có `WebSocket`); rút mạng thì nhận qua heartbeat REST khi có mạng lại |

## Còn lại

- Ghim chứng chỉ cho `api.openguardkids.com`: cần Sang đưa pin chính thức (SHA-256 base64 của SPKI, bản hiện tại + dự phòng) để điền vào `pinned_spki_sha256` trong `agent_config.json`. Chưa có pin thì agent chỉ kiểm tra CA và tên miền.
- Báo chặn nhầm **ứng dụng**: server v1.8.0 chưa có `BLOCKED_APP`, Service giữ lại (trạng thái `held`).
- Xin 30/60 phút: server luôn cộng 15 phút (`GRANT_EXTRA_TIME`), Service dùng `grant_minutes` server gửi.