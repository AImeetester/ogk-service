import sqlite3
from pathlib import Path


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


if __name__ == "__main__":
    db = LocalCacheDB()
    db.enqueue_event(
        event={
            "ts": "2026-11-30T10:00:00+07:00",
            "device_id": "dev-demo-01",
            "child_id": "child-demo-01",
            "type": "app_start",
            "subject": "notepad.exe",
            "duration_sec": 0,
            "policy_id": "pol-1",
        },
        idempotency_key="evt-001",
    )
    print("Pending events:", db.get_pending_events())