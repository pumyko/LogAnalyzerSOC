import hashlib
import json
import logging
import sqlite3
from pathlib import Path

logger = logging.getLogger(__name__)

_DDL = """
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint  TEXT    UNIQUE,
    timestamp    TEXT,
    source_ip    TEXT,
    action       TEXT,
    category     TEXT,
    raw_json     TEXT,
    inserted_at  TEXT    DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip);
"""


def _event_fingerprint(event: dict) -> str:
    key = "|".join([
        event.get("timestamp", ""),
        event.get("source", {}).get("ip", ""),
        event.get("event", {}).get("action", ""),
        str(event.get("http", {}).get("response", {}).get("status_code", "")),
    ])
    return hashlib.sha256(key.encode()).hexdigest()[:16]


class SQLiteStore:
    def __init__(self, db_path: str | Path = "incidents/events.db") -> None:
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.executescript(_DDL)
        self._conn.commit()

    def save_event(self, event: dict) -> bool:
        fp = _event_fingerprint(event)

        try:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO events
                (fingerprint, timestamp, source_ip, action, category, raw_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    fp,
                    event.get("timestamp", ""),
                    event.get("source", {}).get("ip", ""),
                    event.get("event", {}).get("action", ""),
                    event.get("event", {}).get("category", ""),
                    json.dumps(event, ensure_ascii=False),
                ),
            )

            self._conn.commit()
            return self._conn.execute("SELECT changes()").fetchone()[0] > 0

        except Exception as exc:
            logger.debug("save_event failed: %s", exc)
            return False

    def load_recent(self, limit: int = 500) -> list[dict]:
        try:
            rows = self._conn.execute(
                "SELECT raw_json FROM events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()

            return [json.loads(r[0]) for r in reversed(rows)]

        except Exception as exc:
            logger.warning("load_recent failed: %s", exc)
            return []

    def close(self) -> None:
        self._conn.close()