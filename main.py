#!/usr/bin/env python3

import json
import logging
import os
import sqlite3
import time
import hashlib
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from ingestion.collector import LogCollector
from parsers.nginx_parser import NginxParser
from parsers.auth_parser import AuthParser
from parsers.normalizer import Normalizer
from enricher.enricher import Enricher
from correlation.window_aggregator import WindowAggregator
from detections.engine import DetectionEngine
from alerts.telegram_alert import TelegramAlert
from reports.incident_builder import IncidentBuilder


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)

logger = logging.getLogger("siem.main")

QUEUE_MAXLEN = 10_000
BATCH_SIZE = 200
BATCH_INTERVAL_SEC = 30
DB_PATH = "incidents/events.db"
INCIDENT_DIR = Path("incidents")


def _init_db(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT UNIQUE,
            timestamp TEXT,
            source_ip TEXT,
            action TEXT,
            category TEXT,
            raw_json TEXT,
            inserted_at TEXT DEFAULT (datetime('now'))
        )
    """)
    conn.commit()
    return conn


def _persist_event(conn: sqlite3.Connection, event: dict, fingerprint: str) -> None:
    try:
        conn.execute(
            """INSERT OR IGNORE INTO events
               (fingerprint, timestamp, source_ip, action, category, raw_json)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                fingerprint,
                event.get("timestamp", ""),
                event.get("source", {}).get("ip", ""),
                event.get("event", {}).get("action", ""),
                event.get("event", {}).get("category", ""),
                json.dumps(event, ensure_ascii=False),
            ),
        )
        conn.commit()
    except Exception:
        pass


def _load_recent_events(conn: sqlite3.Connection, limit: int = 1000) -> list[dict]:
    try:
        rows = conn.execute(
            "SELECT raw_json FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [json.loads(r[0]) for r in rows]
    except Exception:
        return []


def _fingerprint(event: dict) -> str:
    key = "|".join([
        event.get("timestamp", ""),
        event.get("source", {}).get("ip", ""),
        event.get("event", {}).get("action", ""),
        str(event.get("http", {}).get("response", {}).get("status_code", "")),
    ])
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def _build_components():
    return {
        "nginx_parser": NginxParser(),
        "auth_parser": AuthParser(),
        "normalizer": Normalizer(),
        "enricher": Enricher(),
        "aggregator": WindowAggregator(window_minutes=5, step_minutes=1),
        "detection": DetectionEngine(),
        "alert": TelegramAlert(),
        "incident": IncidentBuilder(),
    }


def _parse_raw(raw_event: dict, c: dict) -> dict | None:
    raw_log = raw_event.get("raw_log", "")
    source = raw_event.get("source", "nginx")

    try:
        if source == "nginx":
            parsed = c["nginx_parser"].parse(raw_log)
        elif source in {"auth", "auth.log"}:
            parsed = c["auth_parser"].parse(raw_log)
        else:
            return None
    except ValueError:
        return None

    normalized = c["normalizer"].normalize(parsed)
    return c["enricher"].enrich(normalized)


def _run_detection_cycle(
    event_batch: list[dict],
    c: dict,
    conn: sqlite3.Connection,
) -> None:
    if not event_batch:
        return

    windows = c["aggregator"].aggregate(event_batch)
    alerts = c["detection"].run(windows)

    if alerts:
        logger.info("Detection: %d alert(s) generated", len(alerts))
        c["alert"].send_bulk(alerts)

        incident = c["incident"].build_incident(alerts, event_batch)
        INCIDENT_DIR.mkdir(exist_ok=True)
        path = INCIDENT_DIR / f"{incident['incident_id']}.json"
        c["incident"].save_to_file(incident, str(path))
        logger.info("Incident saved: %s", path)


def run_pipeline() -> None:
    INCIDENT_DIR.mkdir(exist_ok=True)
    conn = _init_db(DB_PATH)

    queue: deque[dict] = deque(maxlen=QUEUE_MAXLEN)

    replayed = _load_recent_events(conn, limit=500)
    queue.extend(replayed)

    components = _build_components()
    collector = LogCollector()

    logger.info("SIEM pipeline started")

    last_cycle = time.monotonic()

    try:
        for raw_event in collector.stream_nginx_logs():
            enriched = _parse_raw(raw_event, components)
            if enriched is None:
                continue

            queue.append(enriched)

            fp = _fingerprint(enriched)
            _persist_event(conn, enriched, fp)

            now = time.monotonic()
            if now - last_cycle >= BATCH_INTERVAL_SEC or len(queue) >= BATCH_SIZE:
                batch = list(queue)
                _run_detection_cycle(batch, components, conn)
                last_cycle = now

    except KeyboardInterrupt:
        logger.info("Stopped")
    except Exception as exc:
        logger.error("Pipeline error: %s", exc)
    finally:
        collector.close()
        components["enricher"].close()
        conn.close()


if __name__ == "__main__":
    run_pipeline()