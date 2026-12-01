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
        for ev in t_res.get("events", []):
            if ev.get("type") == "quota_warning":
                self._record_event("quota_warning", "daily_quota", ts_iso, duration_sec=t_res["remaining_sec"])

        # 4. Quét & áp dụng luật chặn ứng dụng
        blocked_apps = self.blocker.scan_and_enforce()
        for item in blocked_apps:
            self._record_event("blocked_app", item["name"] or "unknown.exe", ts_iso, duration_sec=0)

        should_lock = bool(t_res["should_lock"] or force_lock_by_expiry)
        lock_reason = "policy_expired_fail_closed" if force_lock_by_expiry else t_res["lock_reason"]

        if should_lock:
            self._record_event("locked", lock_reason or "policy_lock", ts_iso, duration_sec=0)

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
        expired_policy_fail_closed=False,  # Nhóm tự quyết định fail-open hay fail-closed để bảo vệ khi vấn đáp
    )
    runner.mark_tray_alive()
    results = runner.run_loop(max_cycles=2, sleep_sec=0.1)
    for idx, r in enumerate(results, start=1):
        print(f"Chu kỳ {idx}:", r)
    print("Tổng sự kiện đang nằm trong hàng đợi DB:", len(runner.cache_db.get_pending_events()))