"""Kênh WebSocket tới server (websocket-protocol.md, Contract Pack v1.8.0): lệnh khẩn < 5 giây,
chính sách mới có hiệu lực ngay, heartbeat qua kênh này khi đang kết nối.

- Kết nối wss://.../device/ws, token chỉ nằm trong header Authorization.
- Tin đầu tiên server gửi là `hello`: neo đồng hồ, tải chính sách nếu revision mới hơn, gửi heartbeat ngay.
- `command.deliver` -> ServerSync.handle_command(..., ws=self) (ack/result trả qua WebSocket).
- `policy.updated` -> tải chính sách. `deletion.instruction` -> xóa rồi `deletion.confirm`.
- `auth.expiring` -> làm mới token bằng REST rồi gửi `auth.refresh`.
- Mã đóng: 4403 thu hồi máy, 4409 có kết nối mới hơn (không nối lại), 4401 làm mới token rồi nối lại,
  4429 chờ 60 giây, 4400/1009 chờ 30 giây, còn lại backoff min(60 giây, 1 giây x 2^n) +-20%.
Mất WebSocket thì ServerSync tự quay về heartbeat REST mỗi 60 giây, nên không mất lệnh nào.
"""
from __future__ import annotations

import json
import logging
import random
import ssl
import threading
import time
import uuid

from websockets.exceptions import ConnectionClosed, InvalidStatus
from websockets.sync.client import connect

from device_api import ApiError, DeviceRevoked, NetworkError, NotEnrolled, PinMismatch
from time_tracker import iso_z, parse_ts

log = logging.getLogger("ogk.ws")

HEARTBEAT_SEC = 60


class WsClient:
    def __init__(self, sync, url: str, ca_bundle: str = ""):
        self.sync = sync          # ServerSync
        self.api = sync.api
        self.url = url
        self.ca_bundle = ca_bundle
        self.connected = False
        self._conn = None
        self._send_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._backoff_n = 0
        self._replaced = False

    # ------------------------------------------------------------ vòng đời
    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="ogk-ws", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        conn = self._conn
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=5)

    def send(self, mtype: str, payload: dict) -> str:
        conn = self._conn
        if conn is None or not self.connected:
            raise ConnectionError("WebSocket chưa kết nối")
        mid = str(uuid.uuid4())
        frame = json.dumps({"type": mtype, "id": mid, "ts": iso_z(self.sync.runner.clock.now()), "payload": payload},
                           ensure_ascii=False)
        with self._send_lock:
            conn.send(frame)
        return mid

    # ---------------------------------------------------------------- chạy
    def _ssl_context(self) -> ssl.SSLContext | None:
        if not self.url.startswith("wss://"):
            return None
        ctx = ssl.create_default_context(cafile=self.ca_bundle or None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def _run(self) -> None:
        while not self._stop.is_set() and not self._replaced:
            if not self.api.enrolled:
                self._stop.wait(2)
                continue
            delay = self._session()
            if delay is None:
                return
            self._stop.wait(delay)

    def _session(self) -> float | None:
        """Một lần kết nối. Trả số giây chờ trước khi nối lại, None = dừng hẳn."""
        try:
            token = self.api.access_token()
            with connect(self.url, additional_headers={"Authorization": f"Bearer {token}"},
                         ssl=self._ssl_context(), open_timeout=10, max_size=64 * 1024,
                         ping_interval=None) as conn:   # server tự ping mỗi 30 giây, thư viện tự trả pong
                return self._serve(conn)
        except InvalidStatus as exc:
            if _error_code_from_body(exc) == "DEVICE_REVOKED":
                self._revoked()
                return 2.0
            if exc.response.status_code == 401:
                self._safe_refresh()
                return 1.0
            return self._next_backoff()
        except DeviceRevoked:
            self._revoked()
            return 2.0
        except NotEnrolled:
            return 2.0
        except Exception as exc:   # mạng lỗi, DNS, TLS...
            log.info("Không mở được WebSocket: %s", exc)
            return self._next_backoff()

    def _serve(self, conn) -> float | None:
        try:
            sock = conn.socket
            der = sock.getpeercert(binary_form=True) if isinstance(sock, ssl.SSLSocket) else None
            self.api.check_pin_der(der)
        except PinMismatch as exc:
            log.error("%s", exc)
            return 300.0

        self._conn = conn
        connected_at = time.monotonic()
        next_hb = 0.0
        try:
            while not self._stop.is_set():
                if self.connected and time.monotonic() >= next_hb:
                    self._send_heartbeat()
                    next_hb = time.monotonic() + HEARTBEAT_SEC + random.uniform(-5, 5)
                try:
                    raw = conn.recv(timeout=1.0)
                except TimeoutError:
                    continue
                self._dispatch(json.loads(raw))
                if not self.connected and self._hello_seen:
                    self.connected = True
                    next_hb = 0.0                       # v1.4.0: kết nối xong gửi heartbeat ngay
                if time.monotonic() - connected_at > 300:
                    self._backoff_n = 0
        except ConnectionClosed as exc:
            return self._on_close(exc.rcvd.code if exc.rcvd else 1006)
        except Exception:
            log.exception("Lỗi trong phiên WebSocket")
            return self._next_backoff()
        finally:
            self.connected = False
            self._hello_seen = False
            self._conn = None
            self.sync._next_hb = 0.0     # quay về heartbeat REST ngay
        return None

    _hello_seen = False

    def _on_close(self, code: int) -> float | None:
        log.info("WebSocket đóng với mã %s", code)
        if code == 4403:
            self._revoked()
            return 2.0
        if code == 4409:
            self._replaced = True
            return None
        if code == 4401:
            self._safe_refresh()
            return 1.0
        if code == 4429:
            return 60.0
        if code in (4400, 1009):
            return 30.0
        return self._next_backoff()

    def _next_backoff(self) -> float:
        d = min(60.0, 1.0 * 2 ** self._backoff_n) * random.uniform(0.8, 1.2)
        self._backoff_n += 1
        return d

    def _safe_refresh(self) -> None:
        try:
            with self.sync.lock:
                self.api.refresh(force=True)
        except DeviceRevoked:
            self._revoked()
        except (ApiError, NetworkError, NotEnrolled) as exc:
            log.info("Làm mới token thất bại: %s", exc)

    def _revoked(self) -> None:
        with self.sync.lock:
            if self.api.enrolled:
                self.sync.handle_revoked()

    # ------------------------------------------------------------- tin nhắn
    def _send_heartbeat(self) -> None:
        with self.sync.lock:
            body = self.sync.heartbeat_body()
        self._last_hb_body = body
        self.send("heartbeat", body)

    def _dispatch(self, msg: dict) -> None:
        mtype, p = msg.get("type"), msg.get("payload") or {}
        with self.sync.lock:
            if mtype == "hello":
                self._hello_seen = True
                self.sync.runner.clock.anchor(p["server_time"])
                if int(p.get("latest_effective_revision", 0)) > self.sync.runner.policy.revision:
                    self.sync.sync_policy()
            elif mtype == "heartbeat.ack":
                body = getattr(self, "_last_hb_body", None)
                if body is not None:
                    self.sync.after_heartbeat(body, p)
                else:
                    self.sync.runner.clock.anchor(p["server_time"])
            elif mtype == "policy.updated":
                if int(p.get("effective_revision", 0)) > self.sync.runner.policy.revision:
                    self.sync.sync_policy()
            elif mtype == "command.deliver":
                server_now = parse_ts(p["server_time"]) if p.get("server_time") else None
                if server_now is not None:
                    self.sync.runner.clock.anchor(server_now)
                self.sync.handle_command(p, server_now=server_now, ws=self)
            elif mtype == "command.cancelled":
                self.sync.cancel_command(p["command_id"], p.get("reason", "EXPIRED"))
            elif mtype == "deletion.instruction":
                self.sync.handle_deletion(p, ws=self)
            elif mtype == "auth.expiring":
                try:
                    self.api.refresh(force=True)
                    self.send("auth.refresh", {"access_token": self.api.access_token()})
                except (ApiError, NetworkError) as exc:
                    log.info("Không làm mới được token khi WebSocket sắp hết hạn: %s", exc)
            elif mtype == "error":
                log.warning("Server báo lỗi WebSocket: %s", p.get("code"))
            # command.ack.ok, command.result.ok, deletion.confirm.ok, auth.ok: không cần làm gì


def _error_code_from_body(exc: InvalidStatus) -> str | None:
    try:
        return json.loads(exc.response.body or b"{}").get("error", {}).get("code")
    except (ValueError, AttributeError):
        return None