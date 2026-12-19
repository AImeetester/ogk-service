"""Ráp mọi thành phần của agent. Windows Service (win_service.py) và chế độ chạy tay đều dùng lớp này."""
from __future__ import annotations

import logging
import logging.handlers
import threading

from config import DEFAULT_DB_PATH, LOG_DIR, AgentConfig, ensure_data_dir, load_config
from db_cache import LocalCacheDB
from device_api import DeviceApi
from dns_proxy import LocalDNSProxy
from dpapi_store import lock_down_data_dir
from service_runner import AgentRunner
from sync_worker import ServerSync, load_cached_policy
from time_tracker import CLOCK_TAMPER_THRESHOLD_SEC, TrustedClock
from tray_ipc import TrayIPCBridge, TrayIPCServerThread
from ws_client import WsClient
import win_platform

log = logging.getLogger("ogk")

TICK_SEC = 2.0


def setup_logging() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    h = logging.handlers.RotatingFileHandler(LOG_DIR / "agent_service.log", maxBytes=2_000_000,
                                             backupCount=3, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(h)


class AgentCore:
    def __init__(self, cfg: AgentConfig | None = None, db_path=DEFAULT_DB_PATH):
        self.cfg = cfg or load_config()
        ensure_data_dir()
        lock_down_data_dir()
        self.store = LocalCacheDB(db_path)
        self.clock = TrustedClock(self.store)
        self.api = DeviceApi(self.cfg)
        self.runner = AgentRunner(self.store, self.clock, child_windows_user=self.cfg.child_windows_user,
                                  enforce_app_block=self.cfg.enforce_app_block,
                                  tray_timeout_sec=self.cfg.tray_timeout_sec,
                                  internal_allow={self.cfg.api_host})
        self.runner.set_identity(self.api.device_id, self.api.child_id)
        self.runner.load_cached_policy(load_cached_policy(self.store, self.api))
        self.sync = ServerSync(self.api, self.runner, self.store, on_policy_applied=win_platform.flush_dns_cache)
        self.ws = WsClient(self.sync, self.cfg.ws_url, self.cfg.ca_bundle)
        self.sync.ws = self.ws
        self.bridge = TrayIPCBridge(self.runner, self.api, self.store, self.sync)
        self.runner.ipc_bridge = self.bridge
        self.ipc = TrayIPCServerThread(self.bridge)
        self.dns: LocalDNSProxy | None = None
        self._stop = threading.Event()
        self._dns_redirected = False
        self._clock_tampered = False

    # ------------------------------------------------------------------ DNS
    def _start_dns(self) -> None:
        if not self.cfg.dns_enabled:
            return
        original = self.store.kv_get("dns_original")
        current = win_platform.read_adapter_dns()
        if original is None:
            # Chỉ lưu DNS gốc một lần (lần khởi động sau sự cố, DNS đang là 127.0.0.1 thì không được ghi đè).
            original = current
            self.store.kv_set("dns_original", original)
        upstreams = [s for a in original for s in a["servers"] if s not in ("127.0.0.1", "::1")]
        upstreams = list(dict.fromkeys(upstreams)) or list(self.cfg.fallback_upstream_dns)
        self.dns = LocalDNSProxy(self.runner.evaluate_domain, upstreams)
        opened = self.dns.start()
        if "127.0.0.1" not in opened:
            log.error("DNS proxy không mở được 127.0.0.1:53 - không đổi DNS card mạng (tránh mất mạng)")
            return
        try:
            win_platform.disable_browser_doh()
            win_platform.point_dns_to_proxy(current)
            self._dns_redirected = True
        except Exception:
            log.exception("Không đổi được DNS của card mạng")

    def _stop_dns(self) -> None:
        if self._dns_redirected:
            win_platform.restore_dns(self.store.kv_get("dns_original") or [])
            self.store.kv_delete("dns_original")
            self._dns_redirected = False
        if self.dns:
            self.dns.stop()

    # -------------------------------------------------------------- vòng đời
    def start(self) -> None:
        log.info("OGK Agent khởi động (đã ghép đôi: %s)", self.api.enrolled)
        self.runner.set_session_state(user=win_platform.active_console_user(), locked=False)
        self.ipc.start()
        self.sync.start()
        self.ws.start()
        self._start_dns()

    def on_session_change(self, event_type: int) -> None:
        if event_type == win_platform.WTS_SESSION_LOCK:
            self.runner.set_session_state(locked=True)
        elif event_type == win_platform.WTS_SESSION_UNLOCK:
            self.runner.set_session_state(locked=False, user=win_platform.active_console_user())
        elif event_type in (win_platform.WTS_SESSION_LOGON, win_platform.WTS_SESSION_LOGOFF):
            self.runner.set_session_state(user=win_platform.active_console_user() or "", locked=False)

    def refresh_session(self) -> None:
        """Mỗi nhịp đọc lại người đang ở trước màn hình và màn hình có khóa không (sự kiện có thể sai/thiếu
        khi chuyển tài khoản: thiếu "mở khóa", hoặc phiên khác chạy ngầm báo "khóa")."""
        user = win_platform.active_console_user()
        locked = win_platform.console_session_locked()
        if locked is None:
            self.runner.set_session_state(user=user or "")
        else:
            self.runner.set_session_state(user=user or "", locked=locked)

    def check_clock(self) -> None:
        """F1: phát hiện giờ Windows bị chỉnh lệch (lùi hoặc tiến) quá 2 phút so với đồng hồ tin cậy
        (giờ server + đồng hồ đơn điệu). Thời gian còn lại không đổi vì Service không dùng giờ Windows;
        ở đây chỉ ghi nhận sự việc: nhật ký agent và bảng kv "clock_tamper_log" (90 lần gần nhất)."""
        skew = self.clock.wall_skew_sec()
        if skew is None:
            return
        tampered = abs(skew) > CLOCK_TAMPER_THRESHOLD_SEC
        if tampered and not self._clock_tampered:
            huong = "lùi" if skew < 0 else "tiến"
            log.warning("Phát hiện giờ Windows bị chỉnh %s %d giây so với giờ tin cậy; hạn mức không đổi",
                        huong, int(abs(skew)))
            ghi = self.store.kv_get("clock_tamper_log") or []
            ghi.append({"at": self.clock.now().isoformat(), "skew_sec": int(skew)})
            self.store.kv_set("clock_tamper_log", ghi[-90:])
        elif not tampered and self._clock_tampered:
            log.info("Giờ Windows đã khớp lại với giờ tin cậy")
        self._clock_tampered = tampered

    def run_forever(self) -> None:
        while not self._stop.is_set():
            try:
                self.refresh_session()
                self.check_clock()
                self.runner.run_once()
            except Exception:
                log.exception("Lỗi trong nhịp thực thi")
            self._stop.wait(TICK_SEC)

    def stop(self) -> None:
        self._stop.set()
        try:
            self.runner.tracker.flush()
        finally:
            self._stop_dns()
            self.ws.stop()
            self.sync.stop()
            self.ipc.stop()
            self.api.close()
            log.info("OGK Agent đã dừng")


if __name__ == "__main__":
    # Chạy tay để thử (cần quyền Administrator vì mở cổng 53): python agent_core.py
    import signal

    logging.basicConfig(level=logging.INFO)
    core = AgentCore()
    signal.signal(signal.SIGINT, lambda *_: core._stop.set())
    core.start()
    try:
        core.run_forever()
    finally:
        core.stop()