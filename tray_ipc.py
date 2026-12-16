import secrets
import threading
from pathlib import Path
from typing import Any, Literal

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
        self._token = secrets.token_urlsafe(32)
        IPC_TOKEN_FILE.write_text(self._token, encoding="utf-8")
        return self._token

    def verify_token(self, x_ogk_token: str | None) -> None:
        if (
            not self._token
            or not x_ogk_token
            or not secrets.compare_digest(x_ogk_token.strip(), self._token)
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"error": {"code": "INVALID_IPC_TOKEN", "message": "Invalid X-OGK-Token"}},
            )

    def push_notice(self, notice: dict[str, Any]) -> None:
        with self._lock:
            self._notices.append(notice)

    def pop_notices(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._notices)
            self._notices.clear()
            return items

    def update_state_from_runner(self) -> dict[str, Any]:
        with self._lock:
            if self.runner is not None and hasattr(self.runner, "get_tray_snapshot"):
                snap = self.runner.get_tray_snapshot() or {}
                for k in (
                    "enrolled",
                    "applies_to_this_user",
                    "remaining_sec",
                    "should_lock",
                    "lock_reason",
                    "grace_remaining_sec",
                ):
                    if k in snap:
                        self.state[k] = snap[k]
            return {
                **self.state,
                "notices": self.pop_notices(),
            }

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
            self._pending_requests[req_id] = {
                "request_id": req_id,
                "type": payload.type,
                "subject": payload.subject,
                "minutes": payload.minutes,
                "note": payload.note,
                "status": "pending",
            }

        return status.HTTP_202_ACCEPTED, {"request_id": req_id, "status": "pending"}

    def get_transparency(self) -> dict[str, Any]:
        with self._lock:
            if self.runner is not None and hasattr(self.runner, "get_transparency_payload"):
                return self.runner.get_transparency_payload()
            return dict(self.transparency_data)

    def enroll_device(self, code: str, windows_user: str | None) -> tuple[int, dict[str, Any]]:
        clean_code = code.replace("-", "").replace(" ", "").strip().upper()
        if len(clean_code) != 8 or not clean_code.isalnum():
            return status.HTTP_422_UNPROCESSABLE_ENTITY, {
                "error": {
                    "code": "INVALID_PAIRING_CODE",
                    "message": "Pairing code must be 8 alphanumeric chars",
                }
            }

        if self.api_client is not None and hasattr(self.api_client, "enroll_device"):
            return self.api_client.enroll_device(code=clean_code, windows_user=windows_user)

        with self._lock:
            self.state["enrolled"] = True
        return status.HTTP_200_OK, {"enrolled": True}


def create_app(bridge: TrayIPCBridge) -> FastAPI:
    app = FastAPI(title="OGK Agent Local IPC", docs_url=None, redoc_url=None)

    @app.post("/v1/tray/heartbeat")
    def tray_heartbeat(
        _body: HeartbeatIn,
        x_ogk_token: str | None = Header(default=None, alias="X-OGK-Token"),
    ):
        bridge.verify_token(x_ogk_token)
        return bridge.update_state_from_runner()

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


class TrayIPCServerThread:
    """Chạy uvicorn trên luồng nền riêng, không chặn vòng lặp chính của Service."""

    def __init__(self, bridge: TrayIPCBridge) -> None:
        self.bridge = bridge
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self.bridge.write_token_file()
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

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
