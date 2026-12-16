from datetime import datetime, timedelta, timezone
import time


def is_slot_allowed_7x48(now_local: datetime, schedule_7x48: list[list[int]] | None) -> bool:
    """
    schedule_7x48: mảng 7 dòng (0=Thứ 2 .. 6=Chủ nhật), mỗi dòng 48 phần tử (0 hoặc 1),
    mỗi phần tử ứng với 30 phút trong ngày (00:00-00:29 là index 0, ..., 23:30-23:59 là index 47).
    Nếu chưa truyền lịch thì mặc định cho phép (True).
    """
    if not schedule_7x48 or len(schedule_7x48) != 7:
        return True
    day_idx = now_local.weekday()
    row = schedule_7x48[day_idx]
    if not row or len(row) != 48:
        return True
    slot_idx = now_local.hour * 2 + (1 if now_local.minute >= 30 else 0)
    return bool(row[slot_idx])


class ScreenTimeTracker:
    def __init__(
        self,
        weekday_quota_sec: int = 5400,       # Mặc định 90 phút ngày thường (khi test nhanh có thể truyền 180)
        weekend_quota_sec: int = 5400,       # Hạn mức cuối tuần
        idle_threshold_sec: int = 300,       # Không thao tác quá 5 phút = 300s
        grace_period_sec: int = 60,          # Ân hạn 60 giây trước khi khóa
        clock_jump_threshold_sec: int = 120, # Lùi đồng hồ > 2 phút bị coi là bất thường
    ):
        self.weekday_quota_sec = weekday_quota_sec
        self.weekend_quota_sec = weekend_quota_sec
        self.idle_threshold_sec = idle_threshold_sec
        self.grace_period_sec = grace_period_sec
        self.clock_jump_threshold_sec = clock_jump_threshold_sec

        self.used_sec: float = 0.0
        self.grace_used_sec: float = 0.0
        self.last_mono: float = time.monotonic()
        self.last_wall: datetime = datetime.now(timezone.utc)
        self.last_input_mono: float = self.last_mono
        self.fired_warnings: set[int] = set()

    def get_current_daily_quota_sec(self, now_local: datetime) -> int:
        # Thứ 6 (4), Thứ 7 (5), Chủ nhật (6) hoặc T7/CN tùy quy ước của chính sách server
        if now_local.weekday() >= 5:
            return self.weekend_quota_sec
        return self.weekday_quota_sec

    def record_user_activity(self, now_mono: float | None = None) -> None:
        self.last_input_mono = time.monotonic() if now_mono is None else now_mono

    def _detect_clock_rollback(self, now_wall: datetime, elapsed_mono: float) -> float | None:
        expected_wall = self.last_wall + timedelta(seconds=elapsed_mono)
        diff_sec = (expected_wall - now_wall).total_seconds()
        if diff_sec > self.clock_jump_threshold_sec:
            return diff_sec
        return None

    def tick(
        self,
        is_screen_locked: bool = False,
        schedule_7x48: list[list[int]] | None = None,
        now_mono: float | None = None,
        now_wall: datetime | None = None,
        now_local: datetime | None = None,
    ) -> dict:
        now_mono = time.monotonic() if now_mono is None else now_mono
        now_wall = datetime.now(timezone.utc) if now_wall is None else now_wall
        now_local = now_local if now_local is not None else now_wall.astimezone()

        elapsed_mono = max(0.0, now_mono - self.last_mono)
        rollback_sec = self._detect_clock_rollback(now_wall, elapsed_mono)

        self.last_mono = now_mono
        self.last_wall = now_wall

        events: list[dict] = []
        if rollback_sec is not None:
            events.append({
                "type": "clock_rollback_detected",
                "rollback_sec": int(rollback_sec),
                "ts": now_wall.isoformat(),
            })

        quota_sec = self.get_current_daily_quota_sec(now_local)
        is_allowed_slot = is_slot_allowed_7x48(now_local, schedule_7x48)
        idle_sec = now_mono - self.last_input_mono
        is_active_session = (not is_screen_locked) and (idle_sec <= self.idle_threshold_sec)

        counted_sec = 0.0
        if is_active_session and is_allowed_slot and rollback_sec is None:
            if self.used_sec < quota_sec:
                add_sec = min(elapsed_mono, quota_sec - self.used_sec)
                self.used_sec += add_sec
                counted_sec = add_sec

        remaining_sec = max(0, int(quota_sec - self.used_sec))

        for mark_sec in (600, 300, 60):
            if 0 < remaining_sec <= mark_sec and mark_sec not in self.fired_warnings:
                self.fired_warnings.add(mark_sec)
                events.append({
                    "type": "quota_warning",
                    "remaining_sec": remaining_sec,
                    "warning_mark_sec": mark_sec,
                })

        should_lock = False
        lock_reason = None

        if not is_allowed_slot:
            should_lock = True
            lock_reason = "outside_allowed_schedule"
        elif remaining_sec == 0:
            if is_active_session and self.grace_used_sec < self.grace_period_sec:
                self.grace_used_sec += elapsed_mono
                lock_reason = "grace_period_60s"
            else:
                should_lock = True

        grace_remaining_sec = None
        if lock_reason == "grace_period_60s":
            grace_remaining_sec = max(0, int(self.grace_period_sec - self.grace_used_sec))

              
        return {
            "used_sec": int(self.used_sec),
            "counted_sec": round(counted_sec, 2),
            "remaining_sec": remaining_sec,
            "idle_sec": int(idle_sec),
            "is_active_session": is_active_session,
            "is_allowed_slot": is_allowed_slot,
            "should_lock": should_lock,
            "lock_reason": lock_reason,
            "events": events,
            "grace_remaining_sec": grace_remaining_sec,
        }


if __name__ == "__main__":
    tracker = ScreenTimeTracker(weekday_quota_sec=180, weekend_quota_sec=180)
    base_mono = 5000.0
    base_wall = datetime(2026, 11, 30, 10, 0, 0, tzinfo=timezone.utc)
    tracker.last_mono = base_mono
    tracker.last_wall = base_wall
    tracker.last_input_mono = base_mono

    # Test 1: Chạy 120s hợp lệ (còn 60s -> kích hoạt cảnh báo 1 phút)
    r1 = tracker.tick(
        is_screen_locked=False,
        now_mono=base_mono + 120,
        now_wall=base_wall + timedelta(seconds=120),
        now_local=datetime(2026, 11, 30, 17, 2, 0),
    )
    print("Test 1 (120s):", r1)

    # Test 2: Giả lập lùi đồng hồ 3 giờ
    r2 = tracker.tick(
        is_screen_locked=False,
        now_mono=base_mono + 130,
        now_wall=(base_wall + timedelta(seconds=130)) - timedelta(hours=3),
        now_local=datetime(2026, 11, 30, 14, 2, 10),
    )
    print("Test 2 (lùi 3h):", r2)