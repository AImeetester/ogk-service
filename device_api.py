"""Client các route /device/** và /child-view/** của OGK-Server (Contract Pack v1.8.0).

- Token thiết bị: access 15 phút + refresh 90 ngày xoay vòng, lưu bằng DPAPI, không bao giờ đưa cho Tray.
- Refresh mất phản hồi: gửi lại cùng Idempotency-Key trong 60 giây (không bị coi là dùng lại).
- 403 DEVICE_REVOKED: ném DeviceRevoked để agent xóa trạng thái cục bộ.
- Ghim chứng chỉ (F5, agent-sync-protocol §2): SHA-256 (base64) của SPKI chứng chỉ lá phải nằm trong danh sách
  pin (bản hiện tại + bản dự phòng), ngoài việc kiểm tra CA và tên miền như thường; không khớp thì từ chối.
"""
from __future__ import annotations

import base64
import hashlib
import platform
import ssl
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx

from config import AGENT_VERSION, DEFAULT_SECRET_FILE, AgentConfig
from dpapi_store import load_protected_config, save_protected_config


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str = "", body: dict | None = None,
                 retry_after: float | None = None):
        super().__init__(f"{status} {code} {message}")
        self.status, self.code, self.message = status, code, message
        self.body = body or {}
        self.retry_after = retry_after


class DeviceRevoked(ApiError):
    pass


class NotEnrolled(Exception):
    pass


class NetworkError(Exception):
    pass


class PinMismatch(NetworkError):
    pass


def device_fingerprint() -> str:
    """Dấu vân thiết bị ổn định: SHA-256 của MachineGuid (Windows) hoặc machine-id."""
    raw = ""
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography",
                                0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                raw = winreg.QueryValueEx(k, "MachineGuid")[0]
        except OSError:
            raw = ""
    else:
        for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                raw = open(p).read().strip()
                break
            except OSError:
                continue
    raw = raw or platform.node()
    return hashlib.sha256(("ogk-device:" + raw).encode()).hexdigest()


def os_version() -> str:
    if sys.platform == "win32":
        build = sys.getwindowsversion().build
        return f"Windows {'11' if build >= 22000 else '10'} (build {build})"[:64]
    return f"{platform.system()} {platform.release()}"[:64]


def _parse_error(resp: httpx.Response) -> ApiError:
    try:
        body = resp.json()
    except ValueError:
        body = {}
    err = body.get("error", {}) if isinstance(body, dict) else {}
    code = err.get("code") or f"HTTP_{resp.status_code}"
    ra = resp.headers.get("Retry-After")
    retry_after = float(ra) if ra and ra.replace(".", "", 1).isdigit() else None
    cls = DeviceRevoked if code == "DEVICE_REVOKED" else ApiError
    return cls(resp.status_code, code, err.get("message", ""), body, retry_after)


def _normalize_pin(pin: str) -> str:
    """Nhận pin dạng base64 (như tls/pins.json của Contract Pack) hoặc hex; đưa về base64."""
    p = pin.strip()
    hexchars = p.lower().replace(":", "")
    if len(hexchars) == 64 and all(c in "0123456789abcdef" for c in hexchars):
        return base64.b64encode(bytes.fromhex(hexchars)).decode()
    return p


def spki_pin_of(der_cert: bytes) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    spki = x509.load_der_x509_certificate(der_cert).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def _iso_to_dt(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class DeviceApi:
    def __init__(self, cfg: AgentConfig, secret_file=DEFAULT_SECRET_FILE, transport: httpx.BaseTransport | None = None):
        self.cfg = cfg
        self.secret_file = secret_file
        self._lock = threading.RLock()
        self._secrets: dict = load_protected_config(secret_file)
        verify: bool | str | ssl.SSLContext = cfg.ca_bundle or True
        self._http = httpx.Client(base_url=cfg.api_base.rstrip("/"), timeout=15.0, verify=verify,
                                  transport=transport, headers={"User-Agent": f"OGK-Agent/{AGENT_VERSION}"})
        self._pins = {_normalize_pin(p) for p in (cfg.pinned_spki_sha256 or [])}
        self._cv_token: tuple[str, datetime] | None = None
        self.last_server_time: str | None = None

    # ----------------------------------------------------------- danh tính
    @property
    def enrolled(self) -> bool:
        return bool(self._secrets.get("device_id") and self._secrets.get("refresh_token"))

    @property
    def device_id(self) -> str | None:
        return self._secrets.get("device_id")

    @property
    def child_id(self) -> str | None:
        return self._secrets.get("child_id")

    @property
    def public_key(self) -> str | None:
        return self._secrets.get("policy_signing_public_key")

    def _save(self) -> None:
        save_protected_config(self._secrets, self.secret_file)

    def forget_identity(self) -> None:
        with self._lock:
            self._secrets = {}
            self._cv_token = None
            self._save()

    # --------------------------------------------------------------- HTTP
    def _check_pin(self, resp: httpx.Response) -> None:
        if not self._pins or not str(resp.url).startswith("https://"):
            return
        stream = resp.extensions.get("network_stream")
        ssl_obj = stream.get_extra_info("ssl_object") if stream is not None else None
        der = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
        if not der:
            raise PinMismatch("Không đọc được chứng chỉ server để kiểm tra ghim")
        if spki_pin_of(der) not in self._pins:
            raise PinMismatch("Chứng chỉ server không khớp chứng chỉ đã ghim, từ chối kết nối")

    def check_pin_der(self, der: bytes | None) -> None:
        """Dùng cho WebSocket: kiểm tra chứng chỉ của kết nối đã mở."""
        if self._pins and (not der or spki_pin_of(der) not in self._pins):
            raise PinMismatch("Chứng chỉ server (WebSocket) không khớp chứng chỉ đã ghim")

    def _send(self, method: str, path: str, *, auth: str | None = None, json=None, headers=None,
              params=None) -> httpx.Response:
        h = dict(headers or {})
        if auth:
            h["Authorization"] = f"Bearer {auth}"
        try:
            with self._http.stream(method, path, json=json, headers=h, params=params) as resp:
                self._check_pin(resp)
                resp.read()
        except httpx.TransportError as exc:
            raise NetworkError(str(exc)) from exc
        return resp

    def _authed(self, method: str, path: str, **kw) -> httpx.Response:
        """Gọi route /device/** bằng access token; hết hạn thì refresh một lần rồi gửi lại."""
        if not self.enrolled:
            raise NotEnrolled()
        token = self._access_token()
        resp = self._send(method, path, auth=token, **kw)
        if resp.status_code == 401:
            err = _parse_error(resp)
            if err.code in ("TOKEN_EXPIRED", "TOKEN_INVALID", "UNAUTHENTICATED"):
                self.refresh(force=True)
                resp = self._send(method, path, auth=self._access_token(), **kw)
        if resp.status_code >= 400 and resp.status_code != 304:
            raise _parse_error(resp)
        return resp

    def access_token(self) -> str:
        return self._access_token()

    def _access_token(self) -> str:
        with self._lock:
            exp = self._secrets.get("access_expires_at")
            # Làm mới khi còn dưới 2 phút (agent-sync-protocol §4)
            if not self._secrets.get("access_token") or not exp or _iso_to_dt(exp) - timedelta(seconds=120) < datetime.now(timezone.utc):
                self.refresh()
            return self._secrets["access_token"]

    # ------------------------------------------------------------- ghép đôi
    def enroll(self, pairing_code: str) -> dict:
        body = {
            "pairing_code": pairing_code.strip(),
            "device_fingerprint": device_fingerprint(),
            "device_name": self.cfg.effective_device_name(),
            "agent_version": AGENT_VERSION,
            "os_version": os_version(),
        }
        resp = self._send("POST", "/device/enrollments", json=body)
        if resp.status_code != 201:
            raise _parse_error(resp)
        data = resp.json()
        with self._lock:
            self._secrets = {
                "device_id": data["device_id"],
                "child_id": data["child_id"],
                "policy_signing_public_key": data["policy_signing_public_key"],
                "signing_key_id": data.get("signing_key_id"),
                "access_token": data["access_token"],
                "access_expires_at": data["access_expires_at"],
                "refresh_token": data["refresh_token"],
                "refresh_expires_at": data["refresh_expires_at"],
                "enrolled_at": data.get("server_time"),
            }
            self._save()
        self.last_server_time = data.get("server_time")
        return data

    def refresh(self, force: bool = False) -> None:
        with self._lock:
            if not self.enrolled:
                raise NotEnrolled()
            # Lần thử trước mất phản hồi (< 60 giây): dùng lại đúng Idempotency-Key.
            pending = self._secrets.get("refresh_pending")
            if pending and time.time() - pending["at"] < 55:
                key = pending["key"]
            else:
                key = str(uuid.uuid4())
                self._secrets["refresh_pending"] = {"key": key, "at": time.time()}
                self._save()
            body = {"device_id": self.device_id, "refresh_token": self._secrets["refresh_token"],
                    "device_fingerprint": device_fingerprint()}
            resp = self._send("POST", "/device/tokens/refresh", json=body, headers={"Idempotency-Key": key})
            if resp.status_code != 200:
                # Server đã trả lời (không phải mất phản hồi) nên không cần giữ khóa cũ nữa.
                self._secrets.pop("refresh_pending", None)
                self._save()
                err = _parse_error(resp)
                if err.code == "REFRESH_REUSED":
                    raise DeviceRevoked(err.status, err.code, err.message, err.body)
                raise err
            data = resp.json()
            self._secrets.update({
                "access_token": data["access_token"], "access_expires_at": data["access_expires_at"],
                "refresh_token": data["refresh_token"], "refresh_expires_at": data["refresh_expires_at"],
            })
            self._secrets.pop("refresh_pending", None)
            self._save()
            self.last_server_time = data.get("server_time")

    # ------------------------------------------------------------ đồng bộ
    def heartbeat(self, body: dict) -> dict:
        data = self._authed("POST", "/device/heartbeats", json=body).json()
        self.last_server_time = data.get("server_time")
        return data

    def get_policy(self, etag: str | None = None) -> tuple[int, dict | None, str | None]:
        headers = {"If-None-Match": etag} if etag else None
        resp = self._authed("GET", "/device/policy", headers=headers)
        if resp.status_code == 304:
            return 304, None, etag
        return resp.status_code, resp.json(), resp.headers.get("ETag")

    def upload_events(self, batch: dict) -> dict:
        return self._authed("POST", "/device/event-batches", json=batch).json()

    def ack_command(self, command_id: str) -> None:
        self._authed("POST", f"/device/commands/{command_id}/acknowledgements")

    def report_command(self, command_id: str, outcome: str, executed_at: str, failure_code: str | None = None) -> None:
        self._authed("POST", f"/device/commands/{command_id}/results",
                     json={"outcome": outcome, "executed_at": executed_at, "failure_code": failure_code})

    def confirm_deletion(self, instruction_id: str, deleted_at: str) -> None:
        self._authed("POST", f"/device/deletion-instructions/{instruction_id}/confirmations",
                     json={"deleted_at": deleted_at})

    # ---------------------------------------------------------- child-view
    def _child_view_token(self) -> str:
        with self._lock:
            if self._cv_token and self._cv_token[1] - timedelta(seconds=60) > datetime.now(timezone.utc):
                return self._cv_token[0]
            data = self._authed("POST", "/device/child-view-tokens").json()
            self._cv_token = (data["token"], _iso_to_dt(data["expires_at"]))
            return self._cv_token[0]

    def _cv(self, method: str, path: str, **kw) -> httpx.Response:
        resp = self._send(method, path, auth=self._child_view_token(), **kw)
        if resp.status_code == 401:
            self._cv_token = None
            resp = self._send(method, path, auth=self._child_view_token(), **kw)
        if resp.status_code >= 400:
            raise _parse_error(resp)
        return resp

    def child_view_me(self) -> dict:
        return self._cv("GET", "/child-view/me").json()

    def child_view_policy_history(self, limit: int = 20) -> list[dict]:
        return self._cv("GET", "/child-view/policy-history", params={"limit": limit}).json().get("items", [])

    def child_view_requests(self, limit: int = 50) -> list[dict]:
        return self._cv("GET", "/child-view/requests", params={"limit": limit}).json().get("items", [])

    def child_view_create_request(self, body: dict, idempotency_key: str) -> dict:
        return self._cv("POST", "/child-view/requests", json=body, headers={"Idempotency-Key": idempotency_key}).json()

    def child_view_screen_time(self) -> dict:
        return self._cv("GET", "/child-view/screen-time").json()

    def close(self) -> None:
        self._http.close()