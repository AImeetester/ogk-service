"""Bộ điều phối thực thi trên máy của trẻ.

Mỗi nhịp (2 giây) AgentRunner:
  1. Tray vắng quá 15 giây -> tạm dừng thực thi (không đếm, không chặn, không khóa), ghi nhận cho phụ huynh.
     Không tắt Service (lúc mới bật máy chưa ai đăng nhập thì chưa có Tray) - đặc tả IPC mục 8.1.
  2. Tài khoản đang dùng không phải của trẻ -> không áp luật (mục 8.2).
  3. Đếm giờ (time_tracker), quyết định khóa, cảnh báo 10/5/1 phút, ân hạn 60 giây.
  4. Quét tiến trình: chặn theo luật, ghi app_start/app_stop.
Lệnh khẩn, chính sách mới, quyết định của DNS proxy đi vào qua các hàm on_*/apply_*.

Mất mạng bao lâu cũng tiếp tục thực thi chính sách đã ký gần nhất, không bao giờ nới lỏng
(lựa chọn của nhóm cho mục 2.3 của đề, khớp agent-sync-protocol của server).
"""
from __future__ import annotations

import threading
import time
from datetime import datetime

from app_blocker import AppBlocker, ProcessWatcher
from db_cache import LocalCacheDB
from domain_filter import DomainPolicyFilter, LockState, is_reportable_subject
from policy import EffectivePolicy
from time_tracker import IDLE_THRESHOLD_SEC, ScreenTimeTracker, TrustedClock, get_tz, iso_z

EVENT_TYPES = {"app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
               "quota_warning", "locked", "unlock_request", "override_granted"}
# Contract v1.4.1: các loại này có subject rỗng "" (hoặc tên .exe với locked / quota_warning)
EMPTY_SUBJECT_OK = {"quota_warning", "locked", "unlock_request", "override_granted"}


def _reportable_domain(subject: str) -> bool:
    """Chỉ ghi sự kiện cho tên miền Internet thật mà server chấp nhận (bỏ localhost, .arpa, tên nội bộ)."""
    return is_reportable_subject(subject)


class AgentRunner:
    def __init__(self, store: LocalCacheDB, clock: TrustedClock, *, child_windows_user: str = "",
                 enforce_app_block: bool = True, tray_timeout_sec: float = 15.0,
                 internal_allow: set[str] | None = None):
        self.store = store
        self.clock = clock
        self.child_windows_user = child_windows_user
        self.tray_timeout_sec = tray_timeout_sec
        self._lock = threading.RLock()

        self.device_id: str | None = None
        self.child_id: str | None = None
        self.enrolled = False

        self.policy = EffectivePolicy.server_default()
        self.tracker = ScreenTimeTracker(store, self.policy.quota, get_tz(store.kv_get("time_zone")))
        self.domain_filter = DomainPolicyFilter(self.policy, internal_allow=internal_allow)
        self.blocker = AppBlocker(self.policy, dry_run=not enforce_app_block)
        self.watcher = ProcessWatcher(self.blocker)

        self.command_locked: bool = bool(store.kv_get("command_locked", False))
        self.ipc_bridge = None

        # Trạng thái phiên Windows (win_service cập nhật) và Tray
        self.session_user: str | None = None
        self.session_locked: bool = False
        self.last_tray_seen: float | None = None
        self.tray_windows_user: str | None = None
        self.tray_idle_sec: float | None = None
        self.paused = True

        self.snapshot: dict = {"enrolled": False, "applies_to_this_user": True, "remaining_sec": None,
                               "should_lock": False, "lock_reason": None, "grace_remaining_sec": None,
                               "state": "IDLE", "used_sec": 0, "local_date": None}
        self._throttle: dict[tuple, float] = {}
        self._tray_session_started: float | None = None
        self._last_scan = 0.0

    # ----------------------------------------------------------- danh tính
    def set_identity(self, device_id: str | None, child_id: str | None) -> None:
        with self._lock:
            self.device_id, self.child_id = device_id, child_id
            self.enrolled = bool(device_id and child_id)

    def load_cached_policy(self, policy: EffectivePolicy | None) -> None:
        if policy is not None:
            self.apply_policy(policy)

    def apply_policy(self, policy: EffectivePolicy) -> None:
        with self._lock:
            self.policy = policy
            if policy.time_zone:
                self.store.kv_set("time_zone", policy.time_zone)
            tz = get_tz(policy.time_zone or self.store.kv_get("time_zone"))
            self.tracker.set_policy(policy.quota, tz)
            self.domain_filter.set_policy(policy)
            self.blocker.set_policy(policy)

    def set_time_zone(self, name: str | None) -> None:
        if name:
            with self._lock:
                self.store.kv_set("time_zone", name)
                self.tracker.tz = get_tz(name)

    # ------------------------------------------------------- tín hiệu vào
    def on_tray_heartbeat(self, windows_user: str | None, idle_sec: float | None = None,
                          mono: float | None = None) -> None:
        with self._lock:
            self.last_tray_seen = time.monotonic() if mono is None else mono
            self.tray_windows_user = windows_user
            self.tray_idle_sec = idle_sec

    def set_session_state(self, user: str | None = None, locked: bool | None = None) -> None:
        with self._lock:
            if user is not None:
                self.session_user = user or None
            if locked is not None:
                self.session_locked = locked

    def tray_alive(self, mono: float) -> bool:
        return self.last_tray_seen is not None and (mono - self.last_tray_seen) <= self.tray_timeout_sec

    def applies_to_this_user(self) -> bool:
        if not self.child_windows_user:
            return True
        # Không tin tên do Tray tự khai; dùng tên phiên Windows do Service tự đọc (WTS).
        user = self.session_user or ""
        return user.split("\\")[-1].lower() == self.child_windows_user.split("\\")[-1].lower()

    # --------------------------------------------------------------- sự kiện
    def now(self) -> datetime:
        return self.clock.now()

    def record_event(self, etype: str, subject: str, duration_sec: int = 0) -> None:
        if etype not in EVENT_TYPES or not self.enrolled or not self.policy.policy_id:
            return
        if not subject and etype not in EMPTY_SUBJECT_OK:
            return
        now = self.now()
        ev = {"ts": iso_z(now), "device_id": self.device_id, "child_id": self.child_id, "type": etype,
              "subject": subject[:253],
              # Hợp đồng server: duration_sec chỉ khác 0 với app_stop.
              "duration_sec": max(0, min(86400, int(duration_sec))) if etype == "app_stop" else 0,
              "policy_id": self.policy.policy_id}
        self.store.enqueue_event(ev, local_date=self.tracker.local_date(now))

    def notify(self, notice: dict) -> None:
        if self.ipc_bridge is not None:
            self.ipc_bridge.push_notice(notice)

    def _throttled(self, key: tuple, every_sec: float, mono: float | None = None) -> bool:
        mono = time.monotonic() if mono is None else mono
        last = self._throttle.get(key)
        if last is not None and mono - last < every_sec:
            return True
        self._throttle[key] = mono
        if len(self._throttle) > 5000:
            self._throttle.clear()
        return False

    # -------------------------------------------------------- DNS proxy
    def evaluate_domain(self, qname: str):
        with self._lock:
            active = self.enrolled and not self.paused and self.applies_to_this_user()
            reason = self.snapshot.get("lock_reason") if self.snapshot.get("should_lock") else None
            lock = LockState(lock_command=self.command_locked and active,
                             schedule_or_quota=active and reason in ("outside_allowed_schedule", "daily_quota_exhausted"))
            decision = self.domain_filter.evaluate(qname, lock)
        if not active and decision.action == "block" and decision.rule not in ("DOH", "INTERNAL"):
            # Tạm dừng (Tray tắt, tài khoản phụ huynh): không chặn web theo luật của trẻ.
            decision.action = "allow"
            return decision
        if active and decision.rule != "INTERNAL" and _reportable_domain(decision.subject):
            if decision.action == "block" and decision.notify:
                if not self._throttled(("bd", decision.subject), 30):
                    self.record_event("blocked_domain", decision.subject)
                    self.notify({"type": "blocked_domain", "subject": decision.subject,
                                 "reason": decision.reason, "set_by": decision.set_by, "remaining_sec": None})
            elif decision.action in ("allow", "safesearch") and decision.notify:
                if not self._throttled(("dq", decision.subject), 60):
                    self.record_event("domain_query", decision.subject)
        return decision

    # ------------------------------------------------------- lệnh khẩn
    def execute_command(self, ctype: str, grant_minutes: int | None = None) -> tuple[str, str | None]:
        """Trả (outcome, failure_code). Hết hạn/chống trùng do sync_worker kiểm tra trước."""
        with self._lock:
            now = self.now()
            if ctype == "LOCK":
                self.command_locked = True
                self.store.kv_set("command_locked", True)
                # Cập nhật ngay trạng thái trả cho Tray, không chờ nhịp 2 giây kế tiếp (lệnh khẩn < 5 giây)
                if not self.paused:
                    if not self.snapshot.get("should_lock"):
                        # Báo Tray ngay (nhịp run_once sau sẽ thấy đã khóa nên không báo lại lần hai)
                        self.record_event("locked", "")
                        self.notify({"type": "locked", "reason": "parent_lock"})
                    self.snapshot = {**self.snapshot, "should_lock": True, "lock_reason": "parent_lock",
                                     "grace_remaining_sec": None, "state": "LOCKED"}
                return "EXECUTED", None
            if ctype == "UNLOCK":
                self.command_locked = False
                self.store.kv_set("command_locked", False)
                if self.snapshot.get("lock_reason") == "parent_lock":
                    # Chỉ gỡ khóa do lệnh; nếu đang ngoài giờ/hết hạn mức thì nhịp kế tiếp sẽ khóa lại
                    self.snapshot = {**self.snapshot, "should_lock": False, "lock_reason": None, "state": "ACTIVE"}
                return "EXECUTED", None
            if ctype == "GRANT_EXTRA_TIME":
                minutes = int(grant_minutes or 15)
                self.tracker.add_extra(now, minutes * 60)
                self.record_event("override_granted", "")
                remaining = self.tracker.remaining_quota(now)
                self.notify({"type": "time_added", "remaining_sec": remaining, "set_by": "parent",
                             "minutes": minutes})
                return "EXECUTED", None
            return "FAILED", "NOT_APPLICABLE"

    # --------------------------------------------------------------- nhịp
    def run_once(self, mono: float | None = None) -> dict:
        mono = time.monotonic() if mono is None else mono
        with self._lock:
            now = self.now()
            if not self.enrolled:
                self.paused = True
                self.snapshot = {**self.snapshot, "enrolled": False, "remaining_sec": None,
                                 "should_lock": False, "lock_reason": None, "grace_remaining_sec": None,
                                 "state": "IDLE"}
                return self.snapshot

            tray_ok = self.tray_alive(mono)
            applies = self.applies_to_this_user()
            self._track_tray_session(tray_ok, mono)
            was_paused = self.paused
            self.paused = not tray_ok or not applies
            if self.paused and not was_paused:
                for s in self.watcher.stop_all(mono):
                    self.record_event("app_stop", s["name"], s["duration_sec"])

            idle = self.tray_idle_sec if (tray_ok and self.tray_idle_sec is not None) else 0
            active = (not self.paused) and (not self.session_locked) and idle <= IDLE_THRESHOLD_SEC
            t = self.tracker.tick(now, mono, active=active, command_locked=self.command_locked)

            # Chỉ tính thời lượng ứng dụng khi con đang thật sự dùng máy (không khóa, không rảnh, chưa hết giờ)
            self._track_apps = active and not t["should_lock"]
            if self.paused:
                self.snapshot = {"enrolled": True, "applies_to_this_user": applies,
                                 "remaining_sec": t["remaining_sec"] if applies else None,
                                 "should_lock": False, "lock_reason": None, "grace_remaining_sec": None,
                                 "state": "IDLE", "used_sec": t["used_sec"], "local_date": t["local_date"]}
                return self.snapshot

            for ev in t["events"]:
                if ev["type"] == "quota_warning":
                    self.record_event("quota_warning", "")
                    self.notify({"type": "quota_warning", "remaining_sec": ev["remaining_sec"]})

            prev_lock = self.snapshot.get("should_lock")
            if t["should_lock"] and not prev_lock:
                self.record_event("locked", "")
                self.notify({"type": "locked", "reason": t["lock_reason"]})

            self.snapshot = {"enrolled": True, "applies_to_this_user": True, "remaining_sec": t["remaining_sec"],
                             "should_lock": t["should_lock"], "lock_reason": t["lock_reason"],
                             "grace_remaining_sec": t["grace_remaining_sec"], "state": t["state"],
                             "used_sec": t["used_sec"], "local_date": t["local_date"]}

        # Quét tiến trình ngoài khóa (psutil có thể chậm)
        if mono - self._last_scan >= 2.0:
            self._last_scan = mono
            track = getattr(self, "_track_apps", False)
            if not track:
                for s in self.watcher.stop_all(mono):
                    self.record_event("app_stop", s["name"], s["duration_sec"])
            res = self.watcher.scan(mono, self.child_windows_user or self.session_user or None,
                                    enforce=not self.snapshot["should_lock"], track=track)
            for name in res["started"]:
                self.record_event("app_start", name)
            for s in res["stopped"]:
                self.record_event("app_stop", s["name"], s["duration_sec"])
            for b in res["blocked"]:
                if not self._throttled(("ba", b["name"]), 10, mono):
                    self.record_event("blocked_app", b["name"])
                    self.notify({"type": "blocked_app", "subject": b["name"], "reason": b["reason"],
                                 "set_by": b["set_by"], "remaining_sec": None})
        return self.snapshot

    def _track_tray_session(self, tray_ok: bool, mono: float) -> None:
        """Tray bị tắt: ghi app_stop cho ogktray.exe để phụ huynh thấy (mục 8.1)."""
        if tray_ok and self._tray_session_started is None:
            self._tray_session_started = mono
            self.record_event("app_start", "ogktray.exe")
        elif not tray_ok and self._tray_session_started is not None:
            self.record_event("app_stop", "ogktray.exe", int(mono - self._tray_session_started))
            self._tray_session_started = None

    def heartbeat_state(self) -> str:
        return self.snapshot.get("state") or "IDLE"

    def usage_today(self) -> dict:
        with self._lock:
            self.tracker.flush()
            d = self.tracker.local_date(self.now())
            return {"local_date": d, "used_sec": min(86400, int(self.store.get_usage(d)["used_sec"]))}

    def wipe(self) -> None:
        with self._lock:
            self.command_locked = False
            self.set_identity(None, None)
            self.apply_policy(EffectivePolicy.server_default())
            self.tracker = ScreenTimeTracker(self.store, self.policy.quota, self.tracker.tz)