"""Giao tiếp Tray UI <-> Service qua HTTP 127.0.0.1:47811 (đặc tả IPC_CONTRACT.md v0.6 của ogk-tray).

Tray chạy bằng tài khoản của trẻ, không bao giờ cầm token thiết bị; mọi lệnh gọi server đi qua Service.
Token cục bộ: sinh ngẫu nhiên mỗi lần khởi động, ghi ra file SAU KHI đã mở được cổng.
Bổ sung so với v0.6 (tương thích ngược): heartbeat của Tray có thể gửi `idle_sec` (số giây không thao tác,
Tray đọc bằng GetLastInputInfo trong phiên của trẻ) vì Service ở Session 0 không đọc được giá trị này.
"""
from __future__ import annotations

import logging
import secrets
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal

import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from config import IS_WINDOWS
from db_cache import utc_now_iso
from device_api import ApiError, DeviceApi, NetworkError
from domain_filter import normalize_domain
from transparency import to_rule_changes

log = logging.getLogger("ogk.ipc")

IPC_HOST = "127.0.0.1"
IPC_PORT = 47811
TRAY_IPC_DIR = Path(r"C:\ProgramData\OGK\Tray") if IS_WINDOWS else Path("/tmp/ogk-tray")
IPC_TOKEN_FILE = TRAY_IPC_DIR / "ipc_token.txt"
MAX_PENDING_PER_TYPE = 3


class HeartbeatIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    windows_user: str | None = None
    idle_sec: float | None = Field(default=None, ge=0)


class TrayRequestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["more_time", "wrong_block"]
    subject: str | None = Field(default=None, max_length=253)
    minutes: Literal[15, 30, 60] | None = None
    note: str | None = Field(default=None, max_length=200)


class EnrollIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    code: str = Field(min_length=8, max_length=9)
    windows_user: str | None = None


def _err(status: int, code: str, message: str, **extra) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message, **extra}})


def _short_user(name: str) -> str:
    return name.split("\\")[-1].strip().lower()


class TrayIPCBridge:
    def __init__(self, runner, api: DeviceApi, store, sync=None):
        self.runner = runner
        self.api = api
        self.store = store
        self.sync = sync
        self._lock = threading.Lock()
        self._token = ""
        self._notices: list[dict[str, Any]] = []
        self._history_cache: tuple[float, list] = (0.0, [])

    # ---------------------------------------------------------------- token
    def write_token_file(self) -> str:
        TRAY_IPC_DIR.mkdir(parents=True, exist_ok=True)
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._token = token
        IPC_TOKEN_FILE.write_text(token, encoding="utf-8")
        return token

    def token_ok(self, value: str | None) -> bool:
        with self._lock:
            expected = self._token
        return bool(expected and value and secrets.compare_digest(value.strip(), expected))

    # -------------------------------------------------------------- notices
    def push_notice(self, notice: dict[str, Any]) -> None:
        with self._lock:
            self._notices.append(notice)
            del self._notices[:-50]

    def pop_notices(self) -> list[dict[str, Any]]:
        with self._lock:
            items, self._notices = self._notices, []
        return items

    # ------------------------------------------------------------- heartbeat
    def heartbeat(self, body: HeartbeatIn) -> dict:
        # Mỗi tài khoản đang đăng nhập đều có một Tray (kể cả tài khoản chạy ngầm khi chuyển tài khoản).
        # Chỉ Tray của người đang ngồi trước màn hình (Service tự đọc qua WTS) được báo "còn sống", gửi số giây
        # rảnh và nhận thông báo. Nếu không, Tray của tài khoản chạy ngầm (rảnh lâu) làm Service lúc đếm lúc
        # không, và "lấy mất" thông báo cảnh báo của trẻ.
        foreground = self.runner.session_user
        if foreground and body.windows_user and _short_user(body.windows_user) != _short_user(foreground):
            return {"enrolled": bool(self.api.enrolled), "applies_to_this_user": False, "remaining_sec": None,
                    "should_lock": False, "lock_reason": None, "grace_remaining_sec": None, "notices": []}
        self.runner.on_tray_heartbeat(body.windows_user, body.idle_sec)
        s = self.runner.snapshot
        return {
            "enrolled": bool(self.api.enrolled),
            "applies_to_this_user": bool(s.get("applies_to_this_user", True)),
            "remaining_sec": s.get("remaining_sec"),
            "should_lock": bool(s.get("should_lock")),
            "lock_reason": s.get("lock_reason"),
            "grace_remaining_sec": s.get("grace_remaining_sec"),
            "notices": self.pop_notices(),
        }

    # -------------------------------------------------------------- yêu cầu
    def create_request(self, body: TrayRequestIn) -> JSONResponse:
        if not self.api.enrolled:
            return _err(409, "NOT_ENROLLED", "Máy chưa ghép đôi với bố mẹ")
        if body.type == "more_time":
            if body.subject is not None or body.minutes is None:
                return _err(400, "VALIDATION_FAILED", "Xin thêm giờ cần minutes = 15, 30 hoặc 60")
            subject = None
        else:
            if not body.subject or body.minutes is not None:
                return _err(400, "VALIDATION_FAILED", "Báo chặn nhầm cần subject là tên miền hoặc tên .exe")
            raw = body.subject.strip().lower()
            if raw.endswith(".exe"):
                if "\\" in raw or "/" in raw:
                    return _err(400, "VALIDATION_FAILED", "Chỉ gửi tên tệp .exe, không gửi đường dẫn")
                subject = raw
            else:
                subject = normalize_domain(raw)
                if "/" in subject or ":" in subject or "." not in subject:
                    return _err(400, "VALIDATION_FAILED", "Tên miền không hợp lệ")
        is_app = bool(subject and subject.endswith(".exe")) if body.type == "wrong_block" else None
        if self.store.count_open_requests(body.type, is_app) >= MAX_PENDING_PER_TYPE:
            return _err(409, "TOO_MANY_PENDING", "Con đang có 3 yêu cầu loại này chờ bố mẹ trả lời")

        local_id = str(uuid.uuid4())
        self.store.add_child_request({
            "local_id": local_id, "idempotency_key": str(uuid.uuid4()), "type": body.type,
            "subject": subject, "minutes": body.minutes, "note": body.note,
            "status": "queued", "created_at": utc_now_iso(),
        })
        self.runner.record_event("unlock_request", "")   # contract v1.4.1: subject rỗng
        if self.sync is not None:
            self.sync.wake()
        return JSONResponse(status_code=202, content={"request_id": local_id, "status": "queued"})

    # ----------------------------------------------------------- minh bạch
    def transparency(self) -> dict:
        snap = self.runner.snapshot
        local_date = snap.get("local_date") or self.runner.tracker.local_date(self.runner.now())
        summary = self.store.day_summary(local_date)
        return {
            "date": local_date,
            "used_sec": int(snap.get("used_sec") or 0),
            **summary,
            "rule_changes": self._rule_changes(),
        }

    def _rule_changes(self) -> list[dict]:
        now = time.monotonic()
        ts, cached = self._history_cache
        if now - ts < 60 and cached:
            return cached
        if not self.api.enrolled:
            return []
        try:
            records = self.api.child_view_policy_history(limit=20)
            changes = to_rule_changes(records, self.runner.tracker.tz)
            self._history_cache = (now, changes)
            return changes
        except (ApiError, NetworkError, KeyError, ValueError) as exc:
            log.info("Không lấy được lịch sử chính sách: %s", exc)
            return cached

    # ------------------------------------------------------------- ghép đôi
    def enroll(self, body: EnrollIn) -> JSONResponse:
        if self.api.enrolled:
            return _err(409, "ALREADY_ENROLLED", "Máy này đã ghép đôi rồi")
        try:
            data = self.api.enroll(body.code)
        except ApiError as exc:
            if exc.code in ("PAIRING_CODE_INVALID", "VALIDATION_FAILED"):
                return _err(422, exc.code, "Mã ghép sai hoặc đã hết hạn")
            if exc.code == "DEVICE_ALREADY_ENROLLED":
                return _err(409, exc.code, "Máy này đang được ghép với hồ sơ khác. Nhờ bố mẹ gỡ thiết bị cũ trên trang quản lý trước.")
            if exc.status == 429:
                return _err(429, "RATE_LIMITED", "Thử lại sau ít phút", retry_after=exc.retry_after)
            return _err(502, exc.code, "Server chưa nhận mã ghép")
        except NetworkError:
            return _err(503, "SERVER_UNREACHABLE", "Không kết nối được tới server")
        self.store.kv_delete("child_deleted")
        self.store.kv_delete("revoked_notice")
        self.runner.set_identity(data["device_id"], data["child_id"])
        if data.get("server_time"):
            self.runner.clock.anchor(data["server_time"])
        if self.sync is not None:
            self.sync.wake()
        return JSONResponse(status_code=200, content={"enrolled": True})


def create_app(bridge: TrayIPCBridge) -> FastAPI:
    app = FastAPI(title="OGK Agent Local IPC", docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(RequestValidationError)
    async def _validation(_req: Request, _exc: RequestValidationError):
        return _err(400, "VALIDATION_FAILED", "Dữ liệu gửi lên sai dạng")

    @app.middleware("http")
    async def _auth(request: Request, call_next):
        if not request.url.path.startswith("/v1/tray/"):
            return _err(404, "NOT_FOUND", "Sai đường dẫn")
        if not bridge.token_ok(request.headers.get("X-OGK-Token")):
            return _err(401, "UNAUTHORIZED", "Token không hợp lệ")
        try:
            return await call_next(request)
        except Exception:
            log.exception("Lỗi IPC")
            return _err(500, "INTERNAL", "Lỗi bên trong Service")

    @app.post("/v1/tray/heartbeat")
    def tray_heartbeat(body: HeartbeatIn):
        return bridge.heartbeat(body)

    @app.post("/v1/tray/requests")
    def tray_requests(body: TrayRequestIn):
        return bridge.create_request(body)

    @app.post("/v1/tray/transparency")
    def tray_transparency():
        return bridge.transparency()

    @app.post("/v1/tray/enroll")
    def tray_enroll(body: EnrollIn):
        return bridge.enroll(body)

    return app


def _port_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def _wait_for_port(host: str, port: int, timeout_sec: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            if sock.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.05)
    return False


class TrayIPCServerThread:
    """Chạy uvicorn ở luồng nền; chỉ ghi ipc_token.txt khi chính mình đã mở được cổng."""

    def __init__(self, bridge: TrayIPCBridge, host: str = IPC_HOST, port: int = IPC_PORT):
        self.bridge = bridge
        self.host, self.port = host, port
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> bool:
        if not _port_free(self.host, self.port):
            log.error("Cổng %s:%s đang bị tiến trình khác giữ, không ghi token", self.host, self.port)
            return False
        config = uvicorn.Config(app=create_app(self.bridge), host=self.host, port=self.port,
                                log_level="warning", access_log=False)
        self._server = uvicorn.Server(config=config)
        self._thread = threading.Thread(target=self._server.run, name="ogk-tray-ipc", daemon=True)
        self._thread.start()
        if _wait_for_port(self.host, self.port):
            self.bridge.write_token_file()
            return True
        return False

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)