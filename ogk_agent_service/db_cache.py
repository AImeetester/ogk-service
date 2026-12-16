import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any


class LocalCacheDB:
    def __init__(self, db_path: str = "ogk_local_test.db"):
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS events_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    ts TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    child_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    duration_sec INTEGER NOT NULL DEFAULT 0,
                    policy_id TEXT,
                    synced INTEGER NOT NULL DEFAULT 0
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS policy_store (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    policy_id TEXT,
                    policy_version INTEGER NOT NULL DEFAULT 0,
                    raw_json TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS enrollment_store (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    enrolled INTEGER NOT NULL DEFAULT 0,
                    device_id TEXT,
                    child_id TEXT,
                    meta_json TEXT NOT NULL DEFAULT '{}'
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS rule_changes_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at TEXT NOT NULL,
                    set_by TEXT NOT NULL DEFAULT 'parent',
                    what TEXT NOT NULL,
                    old_val TEXT NOT NULL DEFAULT '',
                    new_val TEXT NOT NULL DEFAULT ''
                )
            """)

        def enqueue_event(self, event: dict, idempotency_key: str) -> None:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO events_queue (
                        idempotency_key, ts, device_id, child_id,
                        type, subject, duration_sec, policy_id, synced
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        idempotency_key,
                        event["ts"],
                        event["device_id"],
                        event["child_id"],
                        event["type"],
                        event["subject"],
                        event.get("duration_sec", 0),
                        event.get("policy_id"),
                    ),
            )


    def get_pending_events(self, limit: int = 50) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events_queue WHERE synced = 0 ORDER BY id ASC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_synced(self, event_ids: list[int]) -> None:
        if not event_ids:
            return
        placeholders = ",".join("?" for _ in event_ids)
        with self._connect() as conn:
            conn.execute(
                f"UPDATE events_queue SET synced = 1 WHERE id IN ({placeholders})",
                event_ids,
            )

    def set_enrollment(
        self,
        enrolled: bool,
        device_id: str | None = None,
        child_id: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> None:
        meta_str = json.dumps(meta or {}, ensure_ascii=False)
        with self._connect() as conn:
            conn.execute("""
                INSERT INTO enrollment_store (id, enrolled, device_id, child_id, meta_json)
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    enrolled = excluded.enrolled,
                    device_id = COALESCE(excluded.device_id, enrollment_store.device_id),
                    child_id = COALESCE(excluded.child_id, enrollment_store.child_id),
                    meta_json = excluded.meta_json
            """, (1 if enrolled else 0, device_id, child_id, meta_str))

    def is_enrolled(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT enrolled FROM enrollment_store WHERE id = 1").fetchone()
            return bool(row["enrolled"]) if row else False

    def add_rule_change(
        self,
        at_iso: str,
        what: str,
        old_val: str = "",
        new_val: str = "",
        set_by: str = "parent",
    ) -> None:
        with self._connect() as conn:
            conn.execute("""
                INSERT INTO rule_changes_log (at, set_by, what, old_val, new_val)
                VALUES (?, ?, ?, ?, ?)
            """, (at_iso, set_by, what, old_val, new_val))

    def get_today_transparency(self, now_local: datetime | None = None) -> dict[str, Any]:
        ref_date = (now_local or datetime.now().astimezone()).date().isoformat()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT ts, type, subject, duration_sec FROM events_queue ORDER BY id ASC"
            ).fetchall()

            used_sec = 0
            app_secs: dict[str, int] = {}
            domain_counts: dict[str, int] = {}
            blocked_count = 0

            for r in rows:
                ts_raw = r["ts"] or ""
                try:
                    ev_date = datetime.fromisoformat(ts_raw).astimezone().date().isoformat()
                except ValueError:
                    ev_date = ts_raw[:10]
                if ev_date != ref_date:
                    continue

                ev_type = (r["type"] or "").lower()
                subj = (r["subject"] or "").strip()
                dur = int(r["duration_sec"] or 0)

                if ev_type in ("app_usage", "screen_time", "active_usage") and dur > 0:
                    used_sec += dur
                    if subj:
                        app_secs[subj] = app_secs.get(subj, 0) + dur
                elif ev_type == "domain_visit":
                    if subj:
                        domain_counts[subj] = domain_counts.get(subj, 0) + 1
                elif ev_type in ("blocked_app", "blocked_domain"):
                    blocked_count += 1

            rc_rows = conn.execute(
                "SELECT at, set_by, what, old_val, new_val FROM rule_changes_log ORDER BY id DESC LIMIT 20"
            ).fetchall()

        top_apps = [
            {"name": name, "used_sec": sec}
            for name, sec in sorted(app_secs.items(), key=lambda x: x[1], reverse=True)[:10]
        ]
        top_domains = [
            {"domain": dom, "count": cnt}
            for dom, cnt in sorted(domain_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        ]
        rule_changes = [
            {
                "at": row["at"],
                "set_by": row["set_by"],
                "what": row["what"],
                "old": row["old_val"],
                "new": row["new_val"],
            }
            for row in rc_rows
        ]

        return {
            "used_sec": used_sec,
            "top_apps": top_apps,
            "top_domains": top_domains,
            "blocked_count": blocked_count,
            "rule_changes": rule_changes,
        }
