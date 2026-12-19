"""Đổi lịch sử chính sách của server sang `rule_changes` cho Tray (đặc tả IPC v0.6, mục 9.2)."""
from __future__ import annotations

from datetime import tzinfo

from domain_filter import CATEGORY_LABELS
from time_tracker import parse_ts

ROLE_TO_SET_BY = {"PARENT": "parent", "SYSTEM": "default", "ADMIN": "system_safety"}
DAYS = ["Thứ Hai", "Thứ Ba", "Thứ Tư", "Thứ Năm", "Thứ Sáu", "Thứ Bảy", "Chủ nhật"]


def _minutes(v) -> str:
    return f"{int(v)} phút" if v is not None else "Chưa có"


def _schedule_summary(slots: str | None) -> str:
    """Tóm tắt lịch 336 ô: số giờ được dùng mỗi tuần, hoặc khung giờ nếu mọi ngày giống nhau."""
    if not slots or len(slots) != 336:
        return "Chưa có"
    days = [slots[i * 48:(i + 1) * 48] for i in range(7)]
    if len(set(days)) == 1:
        return "Mỗi ngày " + _ranges(days[0])
    hours = slots.count("1") / 2
    return f"{hours:g} giờ mỗi tuần"


def _ranges(day: str) -> str:
    out, start = [], None
    for i, ch in enumerate(day + "0"):
        if ch == "1" and start is None:
            start = i
        elif ch != "1" and start is not None:
            out.append(f"{start // 2:02d}:{30 * (start % 2):02d}–{i // 2 % 24:02d}:{30 * (i % 2):02d}")
            start = None
    return ", ".join(out) if out else "không được dùng"


def _rules_text(rules, key) -> set[str]:
    out = set()
    for r in rules or []:
        verb = "Cho phép" if r.get("action") == "ALLOW" else "Chặn"
        out.add(f"{verb} {r.get(key)}")
    return out


def diff_policy(old: dict | None, new: dict | None) -> list[tuple[str, str, str]]:
    if new is None:
        return [("Luật riêng của máy này", "Luật riêng", "Dùng lại luật chung của con")]
    old = old or {}
    rows: list[tuple[str, str, str]] = []

    def cmp(label, o, n, fmt=str):
        if o != n:
            rows.append((label, fmt(o) if o is not None else "Chưa có", fmt(n) if n is not None else "Chưa có"))

    cmp("Hạn mức ngày thường", old.get("weekday_quota_min"), new.get("weekday_quota_min"), _minutes)
    cmp("Hạn mức cuối tuần", old.get("weekend_quota_min"), new.get("weekend_quota_min"), _minutes)
    cmp("Lịch dùng máy", old.get("schedule_slots"), new.get("schedule_slots"), _schedule_summary)
    cmp("Tìm kiếm an toàn", old.get("safesearch_enabled"), new.get("safesearch_enabled"),
        lambda v: "Bật" if v else "Tắt")
    oc, nc = old.get("categories") or {}, new.get("categories") or {}
    for code, label in CATEGORY_LABELS.items():
        cmp(f"Nhóm {label}", oc.get(code), nc.get(code), lambda v: "Cho phép" if v == "ALLOW" else "Chặn")
    for label, key, field in (("Luật ứng dụng", "applications", "value"), ("Luật trang web", "domains", "domain")):
        o, n = _rules_text(old.get(key), field), _rules_text(new.get(key), field)
        for added in sorted(n - o):
            rows.append((label, "Chưa có", added))
        for removed in sorted(o - n):
            rows.append((label, removed, "Đã bỏ"))
    if not rows and not old:
        rows.append(("Luật dùng máy", "Chưa có", "Luật mặc định"))
    return rows


def to_rule_changes(records: list[dict], tz: tzinfo, limit: int = 30) -> list[dict]:
    out: list[dict] = []
    for rec in records:
        at = parse_ts(rec["occurred_at"]).astimezone(tz).isoformat(timespec="seconds")
        set_by = ROLE_TO_SET_BY.get(rec.get("actor_role"), "parent")
        if rec.get("action") == "OVERRIDE_REMOVED":
            rows = [("Luật riêng của máy này", "Luật riêng", "Dùng lại luật chung của con")]
        else:
            rows = diff_policy(rec.get("previous_value"), rec.get("new_value"))
        for what, old, new in rows:
            out.append({"at": at, "set_by": set_by, "what": what, "old": old, "new": new})
            if len(out) >= limit:
                return out
    return out