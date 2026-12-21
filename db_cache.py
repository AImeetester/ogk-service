"""Kho dữ liệu cục bộ của agent (SQLite, WAL) trong ProgramData.

Chứa: hàng đợi sự kiện, bản sao chính sách đã ký gần nhất, số giây đã dùng theo ngày,
lệnh đã thực hiện (chống trùng), yêu cầu của trẻ, trạng thái khóa. Token KHÔNG nằm ở đây
(xem dpapi_store.py).
"""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

RETENTION_DAYS = 90

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events_queue (
    event_id     TEXT PRIMARY KEY,
    ts           TEXT NOT NULL,
    local_date   TEXT NOT NULL,
    device_id    TEXT NOT NULL,
    child_id     TEXT NOT NULL,
    type         TEXT NOT NULL,
    subject      TEXT NOT NULL,
    duration_sec INTEGER NOT NULL DEFAULT 0,
    policy_id    TEXT,
    status       TEXT NOT NULL DEFAULT 'pending'   -- pending | sent
);
CREATE INDEX IF NOT EXISTS ix_events_status ON events_queue(status);
CREATE INDEX IF NOT EXISTS ix_events_date ON events_queue(local_date);

CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_store (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    revision       INTEGER NOT NULL,
    document_b64   TEXT NOT NULL,
    signature_b64  TEXT NOT NULL,
    signing_key_id TEXT,
    applied_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS usage_daily (
    local_date   TEXT PRIMARY KEY,
    used_sec     INTEGER NOT NULL DEFAULT 0,
    reported_sec INTEGER NOT NULL DEFAULT -1,
    extra_sec    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS commands (
    command_id   TEXT PRIMARY KEY,
    seq          INTEGER,
    type         TEXT NOT NULL,
    outcome      TEXT NOT NULL,
    failure_code TEXT,
    executed_at  TEXT NOT NULL,
    reported     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS child_requests (
    local_id        TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL,
    type            TEXT NOT NULL,      -- more_time | wrong_block
    subject         TEXT,
    minutes         INTEGER,
    note            TEXT,
    server_id       TEXT,
    status          TEXT NOT NULL,      -- queued | submitted | approved | denied | expired | held
    decision_note   TEXT,
    created_at      TEXT NOT NULL,
    notified        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS deletions (
    instruction_id TEXT PRIMARY KEY,
    deleted_at     TEXT NOT NULL,
    confirmed      INTEGER NOT NULL DEFAULT 0
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")



def _background_exe() -> frozenset:
    """Tiến trình nền không hiện trong 'Hôm nay con đã dùng gì' (kể cả dữ liệu ghi trước bản sửa)."""
    from app_blocker import BACKGROUND_EXE  # nhập muộn để tránh vòng lặp import
    return frozenset(BACKGROUND_EXE)

class LocalCacheDB:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self._conn() as c:
            c.execute("PRAGMA journal_mode=WAL;")
            c.executescript(_SCHEMA)

    @contextmanager
    def _conn(self):
        with self._lock:
            conn = sqlite3.connect(self.db_path, timeout=10)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            finally:
                conn.close()

    # ---------------------------------------------------------------- kv
    def kv_get(self, key: str, default=None):
        with self._conn() as c:
            row = c.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def kv_set(self, key: str, value) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value, ensure_ascii=False)),
            )

    def kv_delete(self, key: str) -> None:
        with self._conn() as c:
            c.execute("DELETE FROM kv WHERE key = ?", (key,))

    # ------------------------------------------------------------ events
    def enqueue_event(self, event: dict, local_date: str, event_id: str | None = None) -> str:
        """event có đúng 7 trường của đề F3. event_id là UUID, không đổi khi gửi lại."""
        eid = event_id or str(uuid.uuid4())
        with self._conn() as c:
            c.execute(
                """INSERT OR IGNORE INTO events_queue
                   (event_id, ts, local_date, device_id, child_id, type, subject, duration_sec, policy_id, status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')""",
                (eid, event["ts"], local_date, event["device_id"], event["child_id"], event["type"],
                 event["subject"], int(event.get("duration_sec", 0)), event.get("policy_id")),
            )
        return eid

    def get_pending_events(self, limit: int = 100) -> list[dict]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM events_queue WHERE status = 'pending' ORDER BY ts ASC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def count_pending_events(self) -> int:
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM events_queue WHERE status = 'pending'").fetchone()[0]

    def mark_events_sent(self, event_ids: list[str]) -> None:
        if not event_ids:
            return
        with self._conn() as c:
            c.executemany("UPDATE events_queue SET status = 'sent' WHERE event_id = ?", [(e,) for e in event_ids])

    def drop_events(self, event_ids: list[str]) -> None:
        if not event_ids:
            return
        with self._conn() as c:
            c.executemany("DELETE FROM events_queue WHERE event_id = ?", [(e,) for e in event_ids])

    def delete_events_in_range(self, child_id: str, range_start: str | None, range_end: str) -> int:
        """ts lưu dạng RFC 3339 UTC có đuôi Z, nên so sánh chuỗi đúng thứ tự thời gian."""
        with self._conn() as c:
            if range_start:
                cur = c.execute(
                    "DELETE FROM events_queue WHERE child_id = ? AND ts >= ? AND ts <= ?",
                    (child_id, range_start, range_end),
                )
            else:
                cur = c.execute("DELETE FROM events_queue WHERE child_id = ? AND ts <= ?", (child_id, range_end))
            return cur.rowcount

    def purge_old_events(self, now: datetime | None = None) -> int:
        """Tác vụ tự xóa sau 90 ngày (đề F3)."""
        now = now or datetime.now(timezone.utc)
        cutoff = (now - timedelta(days=RETENTION_DAYS)).date().isoformat()
        with self._conn() as c:
            n = c.execute("DELETE FROM events_queue WHERE local_date < ?", (cutoff,)).rowcount
            c.execute("DELETE FROM usage_daily WHERE local_date < ?", (cutoff,))
            c.execute("DELETE FROM commands WHERE executed_at < ?", ((now - timedelta(days=RETENTION_DAYS)).isoformat(),))
        return n

    def day_summary(self, local_date: str) -> dict:
        """Số liệu cho màn hình 'Hôm nay con đã dùng gì' (cùng cách đo với báo cáo server)."""
        with self._conn() as c:
            apps = c.execute(
                """SELECT subject, SUM(duration_sec) AS s FROM events_queue
                   WHERE local_date = ? AND type = 'app_stop' AND subject <> 'ogktray.exe' GROUP BY subject ORDER BY s DESC LIMIT 60""",
                (local_date,),
            ).fetchall()
            doms = c.execute(
                """SELECT subject, COUNT(*) AS n FROM events_queue
                   WHERE local_date = ? AND type = 'domain_query' GROUP BY subject ORDER BY n DESC LIMIT 10""",
                (local_date,),
            ).fetchall()
            blocked = c.execute(
                "SELECT COUNT(*) FROM events_queue WHERE local_date = ? AND type IN ('blocked_app','blocked_domain')",
                (local_date,),
            ).fetchone()[0]
        return {
            "top_apps": [{"name": r["subject"], "used_sec": int(r["s"] or 0)}
                         for r in apps if r["subject"] not in _background_exe()][:10],
            "top_domains": [{"domain": r["subject"], "count": int(r["n"])} for r in doms],
            "blocked_count": int(blocked),
        }

    # ------------------------------------------------------------- usage
    def get_usage(self, local_date: str) -> dict:
        with self._conn() as c:
            row = c.execute("SELECT * FROM usage_daily WHERE local_date = ?", (local_date,)).fetchone()
        if not row:
            return {"local_date": local_date, "used_sec": 0, "reported_sec": -1, "extra_sec": 0}
        return dict(row)

    def save_used(self, local_date: str, used_sec: int) -> None:
        """Chỉ tăng, không bao giờ giảm (giống server giữ giá trị lớn nhất)."""
        with self._conn() as c:
            c.execute(
                """INSERT INTO usage_daily(local_date, used_sec) VALUES(?, ?)
                   ON CONFLICT(local_date) DO UPDATE SET used_sec = MAX(used_sec, excluded.used_sec)""",
                (local_date, int(used_sec)),
            )

    def add_extra(self, local_date: str, extra_sec: int) -> int:
        with self._conn() as c:
            c.execute(
                """INSERT INTO usage_daily(local_date, extra_sec) VALUES(?, ?)
                   ON CONFLICT(local_date) DO UPDATE SET extra_sec = extra_sec + excluded.extra_sec""",
                (local_date, int(extra_sec)),
            )
            return c.execute("SELECT extra_sec FROM usage_daily WHERE local_date = ?", (local_date,)).fetchone()[0]

    def unreported_usage(self, before_date: str, max_items: int = 7) -> list[dict]:
        """Các ngày trước hôm nay mà số đã dùng chưa được báo lên server (usage_backfill)."""
        with self._conn() as c:
            rows = c.execute(
                """SELECT local_date, used_sec FROM usage_daily
                   WHERE local_date < ? AND used_sec > reported_sec ORDER BY local_date DESC LIMIT ?""",
                (before_date, max_items),
            ).fetchall()
        return [{"local_date": r["local_date"], "used_sec": min(86400, int(r["used_sec"]))} for r in rows]

    def mark_usage_reported(self, items: list[dict]) -> None:
        with self._conn() as c:
            c.executemany(
                "UPDATE usage_daily SET reported_sec = MAX(reported_sec, ?) WHERE local_date = ?",
                [(int(i["used_sec"]), i["local_date"]) for i in items],
            )

    def delete_usage_before(self, child_local_date_end: str, keep_date: str) -> None:
        """Xóa số liệu usage của các ngày đã qua trong khoảng phụ huynh xóa, giữ hôm nay để còn thực thi hạn mức."""
        with self._conn() as c:
            c.execute(
                "DELETE FROM usage_daily WHERE local_date <= ? AND local_date <> ?",
                (child_local_date_end, keep_date),
            )

    # ---------------------------------------------------------- policy
    def save_policy(self, revision: int, document_b64: str, signature_b64: str, signing_key_id: str | None) -> None:
        with self._conn() as c:
            c.execute(
                """INSERT INTO policy_store(id, revision, document_b64, signature_b64, signing_key_id, applied_at)
                   VALUES (1, ?, ?, ?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET revision = excluded.revision, document_b64 = excluded.document_b64,
                     signature_b64 = excluded.signature_b64, signing_key_id = excluded.signing_key_id,
                     applied_at = excluded.applied_at""",
                (int(revision), document_b64, signature_b64, signing_key_id, utc_now_iso()),
            )

    def load_policy(self) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM policy_store WHERE id = 1").fetchone()
        return dict(row) if row else None

    # --------------------------------------------------------- commands
    def get_command(self, command_id: str) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM commands WHERE command_id = ?", (command_id,)).fetchone()
        return dict(row) if row else None

    def record_command(self, command_id: str, seq, ctype: str, outcome: str, failure_code: str | None,
                       executed_at: str) -> None:
        with self._conn() as c:
            c.execute(
                """INSERT OR IGNORE INTO commands(command_id, seq, type, outcome, failure_code, executed_at, reported)
                   VALUES (?, ?, ?, ?, ?, ?, 0)""",
                (command_id, seq, ctype, outcome, failure_code, executed_at),
            )

    def unreported_commands(self) -> list[dict]:
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM commands WHERE reported = 0").fetchall()]

    def mark_command_reported(self, command_id: str) -> None:
        with self._conn() as c:
            c.execute("UPDATE commands SET reported = 1 WHERE command_id = ?", (command_id,))

    # ---------------------------------------------------- child requests
    def add_child_request(self, req: dict) -> None:
        with self._conn() as c:
            c.execute(
                """INSERT INTO child_requests(local_id, idempotency_key, type, subject, minutes, note, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (req["local_id"], req["idempotency_key"], req["type"], req.get("subject"), req.get("minutes"),
                 req.get("note"), req["status"], req["created_at"]),
            )

    def list_child_requests(self, statuses: tuple[str, ...]) -> list[dict]:
        q = ",".join("?" * len(statuses))
        with self._conn() as c:
            rows = c.execute(f"SELECT * FROM child_requests WHERE status IN ({q}) ORDER BY created_at", statuses)
            return [dict(r) for r in rows.fetchall()]

    def update_child_request(self, local_id: str, **fields_) -> None:
        if not fields_:
            return
        cols = ", ".join(f"{k} = ?" for k in fields_)
        with self._conn() as c:
            c.execute(f"UPDATE child_requests SET {cols} WHERE local_id = ?", (*fields_.values(), local_id))

    def count_open_requests(self, rtype: str, is_app: bool | None = None) -> int:
        with self._conn() as c:
            rows = c.execute(
                "SELECT subject FROM child_requests WHERE type = ? AND status IN ('queued','submitted','held')",
                (rtype,),
            ).fetchall()
        if is_app is None:
            return len(rows)
        return sum(1 for r in rows if bool((r["subject"] or "").endswith(".exe")) == is_app)

    # ---------------------------------------------------------- deletion
    def deletion_done(self, instruction_id: str) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM deletions WHERE instruction_id = ?", (instruction_id,)).fetchone()
        return dict(row) if row else None

    def record_deletion(self, instruction_id: str, deleted_at: str) -> None:
        with self._conn() as c:
            c.execute("INSERT OR IGNORE INTO deletions(instruction_id, deleted_at) VALUES (?, ?)",
                      (instruction_id, deleted_at))

    def mark_deletion_confirmed(self, instruction_id: str) -> None:
        with self._conn() as c:
            c.execute("UPDATE deletions SET confirmed = 1 WHERE instruction_id = ?", (instruction_id,))

    # -------------------------------------------------------------- wipe
    def wipe_all(self, keep_deletions: bool = False) -> None:
        """Thiết bị bị thu hồi, hoặc trẻ bị xóa: xóa sạch dữ liệu cục bộ."""
        with self._conn() as c:
            for t in ("events_queue", "kv", "policy_store", "usage_daily", "commands", "child_requests"):
                c.execute(f"DELETE FROM {t}")
            if not keep_deletions:
                c.execute("DELETE FROM deletions")