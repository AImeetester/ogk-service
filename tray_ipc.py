import secrets
import socket
import threading
import time
from pathlib import Path
from typing import Any, Literal

import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

IPC_HOST = "127.0.0.1"
IPC_PORT = 47811
TRAY_IPC_DIR = Path(r"C:\ProgramData\OGK\Tray")
IPC_TOKEN_FILE = TRAY_IPC_DIR / "ipc_token.txt"


class HeartbeatIn(BaseModel):
    windows_user: str | None = None


class TrayRequestIn(BaseModel):
    type: Literal["more_time", "wrong_block"]
    subject: str | None = None
    minutes: int | None = None
    note: str | None = Field(default=None, max_length=200)


class EnrollIn(BaseModel):
    code: str
    windows_user: str | None = None


class TrayIPCBridge:
    """Cầu nối trạng thái & thao tác giữa AgentRunner/Server và Tray qua 127.0.0.1:47811."""

    def __init__(self, runner: Any = None, api_client: Any = None) -> None:
        self.runner = runner
        self.api_client = api_client
        self._lock = threading.Lock()
        self._token: str = ""
        self._notices: list[dict[str, Any]] = []
        self._pending_requests: dict[str, dict[str, Any]] = {}

        self.state: dict[str, Any] = {
            "enrolled": False,
            "applies_to_this_user": True,
            "remaining_sec": 3600,
            "should_lock": False,
            "lock_reason": None,
            "grace_remaining_sec": None,
        }

        self.transparency_data: dict[str, Any] = {
            "used_sec": 0,
            "top_apps": [],
            "top_domains": [],
            "blocked_count": 0,
            "rule_changes": [],
        }

    def write_token_file(self) -> str:
        TRAY_IPC_DIR.mkdir(parents=True, exist_ok=True)
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._token = token
        IPC_TOKEN_FILE.write_text(token, encoding="utf-8")
        return token

    def verify_token(self, x_ogk_token: str | None) -> None:
        with self._lock:
            expected = self._token
        if (
            not expected
            or not x_ogk_token
            or not secrets.compare_digest(x_ogk_token.strip(), expected)
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"error": {"code": "INVALID_IPC_TOKEN", "message": "Invalid X-OGK-Token"}},
            )

    def push_notice(self, notice: dict[str, Any]) -> None:
        with self._lock:
            self._notices.append(notice)

    def _pop_notices_locked(self) -> list[dict[str, Any]]:
        items = list(self._notices)
        self._notices.clear()
        return items

    def pop_notices(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._pop_notices_locked()

    def update_state_from_runner(self, windows_user: str | None = None) -> dict[str, Any]:
        runner = self.runner
        if runner is not None and hasattr(runner, "mark_tray_alive"):
            try:
                runner.mark_tray_alive(windows_user=windows_user)
            except TypeError:
                runner.mark_tray_alive()


    def create_request(self, payload: TrayRequestIn) -> tuple[int, dict[str, Any]]:
        with self._lock:
            pending_same_type = sum(
                1
                for r in self._pending_requests.values()
                if r.get("type") == payload.type and r.get("status") == "pending"
            )
            if pending_same_type >= 3:
                return status.HTTP_409_CONFLICT, {
                    "error": {
                        "code": "TOO_MANY_PENDING",
                        "message": "Maximum 3 pending requests per type",
                    }
                }

            req_id = f"req_{secrets.token_hex(6)}"
            record = {
                "request_id": req_id,
                "type": payload.type,
                "subject": payload.subject,
                "minutes": payload.minutes,
                "note": payload.note,
                "status": "pending",
            }
            self._pending_requests[req_id] = record

        client = self.api_client
        if client is not None and hasattr(client, "submit_request"):
            try:
                ok, server_resp = client.submit_request(record)
                with self._lock:
                    if ok:
                        self._pending_requests[req_id]["status"] = "submitted"
                        if isinstance(server_resp, dict) and server_resp.get("request_id"):
                            self._pending_requests[req_id]["server_request_id"] = server_resp["request_id"]
            except Exception:
                # Giữ ở trạng thái pending để vòng lặp sync của AgentRunner retry.
                pass

        return status.HTTP_202_ACCEPTED, {"request_id": req_id, "status": "pending"}

    def get_transparency(self) -> dict[str, Any]:
        runner = self.runner
        if runner is not None and hasattr(runner, "get_transparency_payload"):
            data = runner.get_transparency_payload() or {}
            with self._lock:
                self.transparency_data = dict(data)
            return data

        with self._lock:
            return dict(self.transparency_data)

    def enroll_device(
        self,
        code: str,
        windows_user: str | None = None,
        enroll_path: str = "/device/enrollments",
        ) -> tuple[int, dict]:
        """Ghép đôi thiết bị theo contract v1.8.0 (kỳ vọng 201)."""
        clean_code = code.replace("-", "").replace(" ", "").strip().upper()
        payload = {"code": clean_code, "windows_user": windows_user}
        try:
            with httpx.Client(verify=self.verify_ssl, timeout=10.0) as client:
                resp = client.post(
                    f"{self.base_url.rstrip('/')}{enroll_path}",
                    json=payload,
                    headers=self._headers(),
                )
            try:
                body = resp.json()
            except ValueError:
                body = {"detail": resp.text}

            if isinstance(body, dict) and resp.status_code == 429:
                retry_after = resp.headers.get("Retry-After")
                if retry_after is not None:
                    body.setdefault("retry_after", retry_after)

            if resp.status_code in (200, 201) and isinstance(body, dict):
                token = body.get("access_token") or body.get("device_token")
                if token:
                    self.access_token = token
                refresh_token = body.get("refresh_token")
                if refresh_token:
                    self.refresh_token = refresh_token
            return resp.status_code, body if isinstance(body, dict) else {"data": body}
        except httpx.RequestError:
            return 503, {"error": {"code": "SERVER_UNREACHABLE", "message": "Cannot reach server"}}

    def refresh_tokens(
        self,
        idempotency_key: str,
        fingerprint: str | None = None,
        refresh_path: str = "/device/tokens/refresh",
    ) -> tuple[int, dict]:
        """Xoay vòng access/refresh token kèm Idempotency-Key (cửa sổ 60s)."""
        headers = self._headers()
        headers["Idempotency-Key"] = idempotency_key
        payload = {
            "refresh_token": getattr(self, "refresh_token", None),
            "fingerprint": fingerprint,
        }
        try:
            with httpx.Client(verify=self.verify_ssl, timeout=10.0) as client:
                resp = client.post(
                    f"{self.base_url.rstrip('/')}{refresh_path}",
                    json=payload,
                    headers=headers,
                )
            try:
                body = resp.json()
            except ValueError:
                body = {"detail": resp.text}

            if resp.status_code == 200 and isinstance(body, dict):
                if body.get("access_token"):
                    self.access_token = body["access_token"]
                if body.get("refresh_token"):
                    self.refresh_token = body["refresh_token"]
            return resp.status_code, body if isinstance(body, dict) else {"data": body}
        except httpx.RequestError:
            return 503, {"error": {"code": "SERVER_UNREACHABLE", "message": "Cannot reach server"}}




def create_app(bridge: TrayIPCBridge) -> FastAPI:
    app = FastAPI(title="OGK Agent Local IPC", docs_url=None, redoc_url=None)

    @app.post("/v1/tray/heartbeat")
    def tray_heartbeat(
        body: HeartbeatIn,
        x_ogk_token: str | None = Header(default=None, alias="X-OGK-Token"),
    ):
        bridge.verify_token(x_ogk_token)
        return bridge.update_state_from_runner(windows_user=body.windows_user)

    @app.post("/v1/tray/requests")
    def tray_requests(
        body: TrayRequestIn,
        x_ogk_token: str | None = Header(default=None, alias="X-OGK-Token"),
    ):
        bridge.verify_token(x_ogk_token)
        code, data = bridge.create_request(body)
        return JSONResponse(status_code=code, content=data)

    @app.post("/v1/tray/transparency")
    def tray_transparency(
        _request: Request,
        x_ogk_token: str | None = Header(default=None, alias="X-OGK-Token"),
    ):
        bridge.verify_token(x_ogk_token)
        return bridge.get_transparency()

    @app.post("/v1/tray/enroll")
    def tray_enroll(
        body: EnrollIn,
        x_ogk_token: str | None = Header(default=None, alias="X-OGK-Token"),
    ):
        bridge.verify_token(x_ogk_token)
        code, data = bridge.enroll_device(body.code, body.windows_user)
        return JSONResponse(status_code=code, content=data)

    return app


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
    """Chạy uvicorn trên luồng nền riêng, mở cổng trước rồi mới ghi ipc_token.txt."""

    def __init__(self, bridge: TrayIPCBridge) -> None:
        self.bridge = bridge
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        config = uvicorn.Config(
            app=create_app(self.bridge),
            host=IPC_HOST,
            port=IPC_PORT,
            log_level="warning",
        )
        self._server = uvicorn.Server(config=config)
        self._thread = threading.Thread(
            target=self._server.run, name="ogk-tray-ipc", daemon=True
        )
        self._thread.start()

        if _wait_for_port(IPC_HOST, IPC_PORT, timeout_sec=5.0):
            self.bridge.write_token_file()

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
