from datetime import datetime, timedelta, timezone
import time

from app_blocker import AppBlocker
from db_cache import LocalCacheDB
from sync_crypto import build_event_with_key
from time_tracker import ScreenTimeTracker


def is_policy_expired(fetched_at: datetime | None, now_utc: datetime, max_offline_days: int = 3) -> bool:
    """Kiểm tra chính sách đã quá N ngày chưa nhận cập nhật từ server hay chưa."""
    if fetched_at is None:
        return True
    return (now_utc - fetched_at) > timedelta(days=max_offline_days)


class AgentRunner:
    def __init__(
        self,
        tracker: ScreenTimeTracker,
        blocker: AppBlocker,
        cache_db: LocalCacheDB,
        device_id: str = "dev-local-01",
        child_id: str = "child-local-01",
        policy_id: str = "pol-local-v1",
        max_offline_days: int = 3,
        expired_policy_fail_closed: bool = False,
        tray_heartbeat_timeout_sec: float = 15.0,
    ):
        self.tracker = tracker
        self.blocker = blocker
        self.cache_db = cache_db
        self.device_id = device_id
        self.child_id = child_id
        self.policy_id = policy_id
        self.max_offline_days = max_offline_days
        self.expired_policy_fail_closed = expired_policy_fail_closed
        self.tray_heartbeat_timeout_sec = tray_heartbeat_timeout_sec

        self.last_tray_seen_mono: float = time.monotonic()
        self.policy_fetched_at: datetime | None = datetime.now(timezone.utc)
        self._stop_requested = False

        # Cờ chống gửi trùng thông báo sang Tray
        self._warned_5m = False
        self._notified_locked = False

        # Cầu nối IPC sang Tray (được win_service.py gán vào) + cờ chống lặp thông báo
        self.ipc_bridge = None
        self._notified_locked = False
        self._last_warning_rem: int | None = None

        self.enrolled: bool = False
        self.applies_to_this_user: bool = True
        self.remaining_sec: int | None = None
        self.should_lock: bool = False
        self.lock_reason: str | None = None
        self.grace_remaining_sec: int | None = None

    def _emit_tray_notice(self, notice: dict) -> None:
        bridge = getattr(self, "ipc_bridge", None)
        if bridge is not None:
            bridge.push_notice(notice)

    def mark_tray_alive(self, now_mono: float | None = None) -> None:
        self.last_tray_seen_mono = time.monotonic() if now_mono is None else now_mono

    def is_tray_visible_and_alive(self, now_mono: float | None = None) -> bool:
        now_mono = time.monotonic() if now_mono is None else now_mono
        return (now_mono - self.last_tray_seen_mono) <= self.tray_heartbeat_timeout_sec

    def _record_event(self, event_type: str, subject: str, ts_iso: str, duration_sec: int = 0) -> None:
        key = f"{self.device_id}:{event_type}:{subject}:{ts_iso}:{duration_sec}"
        ev = build_event_with_key(
            device_id=self.device_id,
            child_id=self.child_id,
            event_type=event_type,
            subject=subject,
            ts=ts_iso,
            duration_sec=duration_sec,
            policy_id=self.policy_id,
            idempotency_key=key,
        )
        self.cache_db.enqueue_event(ev, idempotency_key=key)

    def on_enrolled(self, payload: dict | None = None) -> None:
        info = payload or {}
        device_id = info.get("device_id") or self.device_id
        child_id = info.get("child_id") or self.child_id
        self.device_id = device_id
        self.child_id = child_id
        self.enrolled = True
        self.policy_fetched_at = datetime.now(timezone.utc)
        if hasattr(self.cache_db, "set_enrollment"):
            self.cache_db.set_enrollment(
                enrolled=True,
                device_id=device_id,
                child_id=child_id,
                meta=info,
            )
    
    def get_tray_snapshot(self) -> dict:
            enrolled = bool(getattr(self, "enrolled", False))
            if hasattr(self.cache_db, "is_enrolled"):
                enrolled = bool(self.cache_db.is_enrolled())

            return {
                "enrolled": enrolled,
                "applies_to_this_user": bool(getattr(self, "applies_to_this_user", True)),
                "remaining_sec": getattr(self, "remaining_sec", None),
                "should_lock": bool(getattr(self, "should_lock", False)),
                "lock_reason": getattr(self, "lock_reason", None),
                "grace_remaining_sec": getattr(self, "grace_remaining_sec", None),
            }


    def get_transparency_payload(self) -> dict:
        # TODO: Thay bằng dữ liệu truy vấn từ db_cache.py / time_tracker.py cho ngày hiện tại
        if hasattr(self.cache_db, "get_today_transparency"):
            data = self.cache_db.get_today_transparency()
        else:
            data = {}

        return {
            "used_sec": int(data.get("used_sec", 0)),
            "top_apps": data.get("top_apps", []),
            "top_domains": data.get("top_domains", []),
            "blocked_count": int(data.get("blocked_count", 0)),
            "rule_changes": data.get("rule_changes", []),
        }

    def run_once(self, is_screen_locked: bool = False, now_mono: float | None = None) -> dict:
        now_mono = time.monotonic() if now_mono is None else now_mono
        now_utc = datetime.now(timezone.utc)
        ts_iso = now_utc.isoformat()

        # 1. Quy tắc minh bạch: không hiển thị được Tray UI thì agent tự dừng
        if not self.is_tray_visible_and_alive(now_mono):
            self._stop_requested = True
            self._record_event("locked", "tray_ui_unavailable", ts_iso, duration_sec=0)
            return {
                "status": "stopped_tray_missing",
                "should_stop": True,
                "lock_reason": "tray_ui_unavailable",
            }

        # 2. Kiểm tra chính sách hết hạn khi mất mạng lâu
        expired = is_policy_expired(self.policy_fetched_at, now_utc, self.max_offline_days)
        force_lock_by_expiry = expired and self.expired_policy_fail_closed

        # 3. Cập nhật bộ đếm thời gian
        t_res = self.tracker.tick(
            is_screen_locked=is_screen_locked,
            now_mono=now_mono,
            now_wall=now_utc,
        )
        rem_sec = t_res.get("remaining_sec")
        for ev in t_res.get("events", []):
            if ev.get("type") == "quota_warning":
                self._record_event(
                    "quota_warning",
                    "daily_quota",
                    ts_iso,
                    duration_sec=int(rem_sec or 0),
                )
                if rem_sec is not None and int(rem_sec) != self._last_warning_rem:
                    self._last_warning_rem = int(rem_sec)
                    self._emit_tray_notice({
                        "type": "quota_warning",
                        "remaining_sec": int(rem_sec),
                    })

        # 4. Quét & áp dụng luật chặn ứng dụng
        blocked_apps = self.blocker.scan_and_enforce()
        for item in blocked_apps:
            app_name = item["name"] or "unknown.exe"
            self._record_event("blocked_app", app_name, ts_iso, duration_sec=0)
            self._emit_tray_notice({
                "type": "blocked_app",
                "subject": app_name,
                "reason": item.get("reason") or "Ứng dụng đang bị chặn theo chính sách",
                "set_by": item.get("set_by") or "parent",
            })

        should_lock = bool(t_res.get("should_lock") or force_lock_by_expiry)
        if force_lock_by_expiry:
            lock_reason = "policy_expired_fail_closed"
        else:
            lock_reason = t_res.get("lock_reason") or ("daily_quota_exhausted" if should_lock else None)

        if should_lock:
            self._record_event("locked", lock_reason or "policy_lock", ts_iso, duration_sec=0)
            if not self._notified_locked:
                self._notified_locked = True
                self._emit_tray_notice({
                    "type": "locked",
                    "reason": lock_reason or "daily_quota_exhausted",
                })
        else:
            self._notified_locked = False

        if hasattr(self.cache_db, "is_enrolled"):
            self.enrolled = bool(self.cache_db.is_enrolled())
        self.remaining_sec = rem_sec
        self.should_lock = should_lock
        self.lock_reason = lock_reason
        self.grace_remaining_sec = t_res.get("grace_remaining_sec")

        
        return {
            "status": "ok",
            "should_stop": False,
            "remaining_sec": t_res["remaining_sec"],
            "blocked_count": len(blocked_apps),
            "should_lock": should_lock,
            "lock_reason": lock_reason,
            "policy_expired": expired,
        }

    def run_loop(self, max_cycles: int = 3, sleep_sec: float = 0.2) -> list[dict]:
        history: list[dict] = []
        for _ in range(max_cycles):
            if self._stop_requested:
                break
            res = self.run_once()
            history.append(res)
            if res.get("should_stop"):
                break
            time.sleep(sleep_sec)
        return history


if __name__ == "__main__":
    runner = AgentRunner(
        tracker=ScreenTimeTracker(weekday_quota_sec=180, weekend_quota_sec=180),
        blocker=AppBlocker(dry_run=True),
        cache_db=LocalCacheDB("ogk_runner_test.db"),
        max_offline_days=3,
        expired_policy_fail_closed=False,
    )
    runner.mark_tray_alive()
    results = runner.run_loop(max_cycles=2, sleep_sec=0.1)
    for idx, r in enumerate(results, start=1):
        print(f"Chu kỳ {idx}:", r)
    print("Tổng sự kiện đang nằm trong hàng đợi DB:", len(runner.cache_db.get_pending_events()))
