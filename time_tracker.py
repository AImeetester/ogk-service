"""Đếm thời gian dùng máy (F1) và đồng hồ tin cậy chống chỉnh giờ hệ thống.

Đồng hồ tin cậy: mỗi lần server trả server_time (heartbeat), agent neo lại
    giờ_tin_cậy = server_time + (monotonic_bây_giờ - monotonic_lúc_neo)
nên trẻ đổi giờ Windows không làm đổi "hôm nay" hay kéo dài hạn mức. Khi mất mạng sau khi
khởi động lại (chưa có neo), dùng giờ Windows nhưng không bao giờ lùi quá mốc tin cậy đã lưu.

Bộ đếm: chỉ cộng khi trẻ đang dùng thật (máy không khóa, có thao tác trong 5 phút gần nhất),
cộng theo monotonic (không theo giờ Windows), mỗi nhịp tối đa MAX_TICK_SEC giây để giờ máy ngủ
không bị tính.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore

MAX_TICK_SEC = 10.0
IDLE_THRESHOLD_SEC = 300
GRACE_PERIOD_SEC = 60
WARNING_MARKS_SEC = (600, 300, 60)
CLOCK_TAMPER_THRESHOLD_SEC = 120
# Chính sách mặc định của server (Tài liệu API, US3) dùng khi đã ghép đôi nhưng chưa tải được chính sách.
DEFAULT_SCHEDULE = ("0" * 12 + "1" * 32 + "0" * 4) * 7   # cấm 22:00–06:00
DEFAULT_WEEKDAY_MIN = 120
DEFAULT_WEEKEND_MIN = 180


def get_tz(name: str | None) -> tzinfo:
    if name and ZoneInfo is not None:
        try:
            return ZoneInfo(name)
        except Exception:
            pass
    try:
        return ZoneInfo("Asia/Ho_Chi_Minh") if ZoneInfo else timezone(timedelta(hours=7))
    except Exception:
        return timezone(timedelta(hours=7))


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class TrustedClock:
    def __init__(self, store=None):
        self.store = store
        self._anchor_utc: datetime | None = None
        self._anchor_mono: float = 0.0
        self._floor: datetime | None = None
        self._last_floor_save = 0.0
        if store is not None:
            raw = store.kv_get("clock_floor")
            if raw:
                try:
                    self._floor = parse_ts(raw)
                except ValueError:
                    self._floor = None

    def anchor(self, server_time: str | datetime, mono: float | None = None) -> None:
        st = parse_ts(server_time) if isinstance(server_time, str) else server_time
        self._anchor_utc = st.astimezone(timezone.utc)
        self._anchor_mono = time.monotonic() if mono is None else mono

    @property
    def anchored(self) -> bool:
        return self._anchor_utc is not None

    def now(self, mono: float | None = None) -> datetime:
        mono = time.monotonic() if mono is None else mono
        if self._anchor_utc is not None:
            t = self._anchor_utc + timedelta(seconds=mono - self._anchor_mono)
        else:
            t = datetime.now(timezone.utc)
            if self._floor is not None and t < self._floor:
                t = self._floor
        self._maybe_save_floor(t, mono)
        return t

    def _maybe_save_floor(self, t: datetime, mono: float) -> None:
        if self.store is None or mono - self._last_floor_save < 60:
            return
        if self._floor is None or t > self._floor:
            self._floor = t
            self.store.kv_set("clock_floor", iso_z(t))
        self._last_floor_save = mono

    def wall_skew_sec(self) -> float | None:
        """Giờ Windows lệch bao nhiêu so với giờ tin cậy (âm = bị lùi)."""
        if self._anchor_utc is None:
            return None
        return (datetime.now(timezone.utc) - self.now()).total_seconds()


@dataclass
class QuotaPolicy:
    weekday_quota_min: int = DEFAULT_WEEKDAY_MIN
    weekend_quota_min: int = DEFAULT_WEEKEND_MIN
    schedule_slots: str = DEFAULT_SCHEDULE
    warning_marks_sec: tuple = WARNING_MARKS_SEC
    grace_period_sec: int = GRACE_PERIOD_SEC


def slot_index(local_dt: datetime) -> int:
    return local_dt.weekday() * 48 + local_dt.hour * 2 + (1 if local_dt.minute >= 30 else 0)


def is_slot_allowed(local_dt: datetime, schedule_slots: str) -> bool:
    if not schedule_slots or len(schedule_slots) != 336:
        return True
    return schedule_slots[slot_index(local_dt)] == "1"


def seconds_until_schedule_closes(local_dt: datetime, schedule_slots: str, horizon_sec: int = 3 * 3600) -> int | None:
    """Số giây tới lúc hết khung giờ được dùng (tối đa horizon). None = còn rất lâu."""
    if not is_slot_allowed(local_dt, schedule_slots):
        return 0
    start = local_dt.replace(minute=30 if local_dt.minute >= 30 else 0, second=0, microsecond=0)
    t = start
    while (t - local_dt).total_seconds() < horizon_sec:
        t = t + timedelta(minutes=30)
        if not is_slot_allowed(t, schedule_slots):
            return max(0, int((t - local_dt).total_seconds()))
    return None


class ScreenTimeTracker:
    """Một bộ đếm cho một máy. Số đã dùng lưu theo ngày ở múi giờ của trẻ (giống server)."""

    def __init__(self, store, policy: QuotaPolicy | None = None, tz: tzinfo | None = None):
        self.store = store
        self.policy = policy or QuotaPolicy()
        self.tz = tz or get_tz(None)
        self._date: str | None = None
        self.used_sec: float = 0.0
        self.extra_sec: int = 0
        self._fired: set[int] = set()
        self._grace_used: float = 0.0
        self._last_mono: float | None = None
        self._last_save_mono: float = 0.0

    # ------------------------------------------------------------------
    def set_policy(self, policy: QuotaPolicy, tz: tzinfo | None = None) -> None:
        self.policy = policy
        if tz is not None:
            self.tz = tz
        self._fired.clear()   # hạn mức đổi thì cảnh báo lại từ đầu

    def local_now(self, now_utc: datetime) -> datetime:
        return now_utc.astimezone(self.tz)

    def local_date(self, now_utc: datetime) -> str:
        return self.local_now(now_utc).date().isoformat()

    def _roll_date(self, local_date: str) -> None:
        if self._date == local_date:
            return
        if self._date is not None:
            self.store.save_used(self._date, int(self.used_sec))
        row = self.store.get_usage(local_date)
        self._date = local_date
        self.used_sec = float(row["used_sec"])
        self.extra_sec = int(row["extra_sec"])
        self._fired = set()
        self._grace_used = 0.0

    def quota_sec(self, local_dt: datetime) -> int:
        mins = self.policy.weekend_quota_min if local_dt.weekday() >= 5 else self.policy.weekday_quota_min
        return int(mins) * 60 + self.extra_sec

    def add_extra(self, now_utc: datetime, seconds: int) -> None:
        """Lệnh GRANT_EXTRA_TIME: cộng vào hạn mức hôm nay, hết tác dụng lúc nửa đêm."""
        d = self.local_date(now_utc)
        self._roll_date(d)
        self.extra_sec = self.store.add_extra(d, seconds)
        self._grace_used = 0.0
        for m in list(self._fired):
            if self.remaining_quota(now_utc) > m:
                self._fired.discard(m)

    def remaining_quota(self, now_utc: datetime) -> int:
        local_dt = self.local_now(now_utc)
        return max(0, int(self.quota_sec(local_dt) - self.used_sec))

    def flush(self) -> None:
        if self._date is not None:
            self.store.save_used(self._date, int(self.used_sec))

    # ------------------------------------------------------------------
    def tick(self, now_utc: datetime, mono: float, *, active: bool, command_locked: bool = False) -> dict:
        """active = có người dùng thật (không khóa máy, không rảnh quá 5 phút, đúng tài khoản trẻ)."""
        elapsed = 0.0 if self._last_mono is None else min(MAX_TICK_SEC, max(0.0, mono - self._last_mono))
        self._last_mono = mono

        local_dt = self.local_now(now_utc)
        self._roll_date(local_dt.date().isoformat())

        slot_ok = is_slot_allowed(local_dt, self.policy.schedule_slots)
        if active and slot_ok and not command_locked:
            self.used_sec += elapsed

        quota_left = max(0, int(self.quota_sec(local_dt) - self.used_sec))
        sched_left = seconds_until_schedule_closes(local_dt, self.policy.schedule_slots)
        remaining = quota_left if sched_left is None else min(quota_left, sched_left)

        events: list[dict] = []
        if slot_ok and not command_locked and active:   # chỉ báo khi trẻ đang dùng máy, kẻo mất cảnh báo
            for mark in self.policy.warning_marks_sec:
                if 0 < remaining <= mark and mark not in self._fired:
                    # Chỉ báo mốc nhỏ nhất vừa vượt qua (máy bật lại khi còn 2 phút thì báo mốc 5, không báo cả 10)
                    self._fired.update(m for m in self.policy.warning_marks_sec if m >= mark)
                    events.append({"type": "quota_warning", "remaining_sec": remaining, "mark_sec": mark})
                    break

        should_lock, reason, grace_left, state = False, None, None, "ACTIVE" if active else "IDLE"
        if command_locked:
            should_lock, reason, state = True, "parent_lock", "LOCKED"
        elif not slot_ok:
            should_lock, reason, state = True, "outside_allowed_schedule", "SCHEDULE_LOCKED"
        elif quota_left == 0:
            if self._grace_used < self.policy.grace_period_sec and active:
                self._grace_used += elapsed
                left = max(0, int(self.policy.grace_period_sec - self._grace_used))
                if left > 0:
                    reason, grace_left = "grace_period_60s", left
                else:
                    should_lock, reason, state = True, "daily_quota_exhausted", "QUOTA_LOCKED"
            elif self._grace_used >= self.policy.grace_period_sec or not active:
                should_lock, reason, state = True, "daily_quota_exhausted", "QUOTA_LOCKED"

        if mono - self._last_save_mono >= 15:
            self.flush()
            self._last_save_mono = mono

        return {
            "local_date": self._date,
            "used_sec": int(self.used_sec),
            "remaining_sec": int(remaining),
            "quota_remaining_sec": int(quota_left),
            "should_lock": should_lock,
            "lock_reason": reason,
            "grace_remaining_sec": grace_left,
            "state": state,
            "events": events,
        }