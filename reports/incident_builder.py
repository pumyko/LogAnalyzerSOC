#!/usr/bin/env python3

import hashlib
import json
import logging
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

_SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}


def _event_fingerprint(event: dict) -> str:
    key = "|".join([
        event.get("timestamp", ""),
        event.get("source", {}).get("ip", ""),
        event.get("event", {}).get("action", ""),
        str(event.get("http", {}).get("response", {}).get("status_code", "")),
    ])
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def _alert_fingerprint(alert: dict) -> str:
    key = "|".join([
        alert.get("alert_id", ""),
        alert.get("rule", ""),
        alert.get("source_ip", ""),
    ])
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def _dedup_events(events: list[dict]) -> list[dict]:
    seen = set()
    result = []
    for ev in events:
        fp = _event_fingerprint(ev)
        if fp not in seen:
            seen.add(fp)
            result.append(ev)
    return result


def _dedup_alerts(alerts: list[dict]) -> list[dict]:
    seen = set()
    result = []
    for al in alerts:
        fp = _alert_fingerprint(al)
        if fp not in seen:
            seen.add(fp)
            result.append(al)
    return result


def _calculate_severity(alerts: list[dict]) -> str:
    max_level = 0
    result = "low"
    for alert in alerts:
        sev = alert.get("severity", "low").lower()
        level = _SEVERITY_ORDER.get(sev, 0)
        if level > max_level:
            max_level = level
            result = sev
    return result


def _extract_ips(alerts: list[dict], events: list[dict]) -> list[str]:
    ips = set()
    for alert in alerts:
        ip = alert.get("source_ip", "")
        if ip:
            ips.add(ip)
    for event in events:
        ip = event.get("source", {}).get("ip", "")
        if ip:
            ips.add(ip)
    return sorted(ips)


def _safe_ts(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts.rstrip("Z"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return datetime.fromtimestamp(0, tz=timezone.utc)


def _build_timeline(alerts: list[dict], events: list[dict]) -> list[dict]:
    entries = []

    for alert in alerts:
        first_ev = (alert.get("events") or [{}])[0]
        ts = first_ev.get("timestamp", "") or datetime.now(timezone.utc).isoformat()
        entries.append({
            "timestamp": ts,
            "_sort_key": _safe_ts(ts),
            "type": "alert",
            "source_ip": alert.get("source_ip", ""),
            "rule": alert.get("rule", "unknown"),
            "severity": alert.get("severity", "unknown"),
            "alert_id": alert.get("alert_id", ""),
        })

    for event in events:
        ts = event.get("timestamp", "")
        entries.append({
            "timestamp": ts,
            "_sort_key": _safe_ts(ts),
            "type": "event",
            "source_ip": event.get("source", {}).get("ip", ""),
            "action": event.get("event", {}).get("action", "unknown"),
            "category": event.get("event", {}).get("category", "unknown"),
        })

    entries.sort(key=lambda x: x["_sort_key"])
    for e in entries:
        e.pop("_sort_key", None)

    return entries


def _dominant_attack(alerts: list[dict]) -> str | None:
    if not alerts:
        return None
    return Counter(a.get("rule", "unknown") for a in alerts).most_common(1)[0][0]


class IncidentBuilder:
    def build_incident(self, alerts: list[dict], events: list[dict]) -> dict[str, Any]:
        try:
            return self._build(alerts, events)
        except Exception as exc:
            logger.error("IncidentBuilder failed: %s", exc)
            return self._empty()

    def _build(self, alerts: list[dict], events: list[dict]) -> dict[str, Any]:
        if not isinstance(alerts, list):
            alerts = []
        if not isinstance(events, list):
            events = []

        alerts = _dedup_alerts(alerts)
        events = _dedup_events(events)

        severity = _calculate_severity(alerts)
        ips = _extract_ips(alerts, events)
        timeline = _build_timeline(alerts, events)
        dominant = _dominant_attack(alerts)

        ip_str = ", ".join(ips[:5])
        if len(ips) > 5:
            ip_str += f" (+{len(ips) - 5} more)"

        attack_str = f" Primary: {dominant}." if dominant else ""

        summary = (
            f"{severity.upper()} incident — {len(ips)} IP(s) ({ip_str}). "
            f"{len(alerts)} alert(s), {len(events)} event(s).{attack_str}"
        )

        return {
            "incident_id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "severity": severity,
            "summary": summary,
            "affected_ips": ips,
            "alert_count": len(alerts),
            "event_count": len(events),
            "dominant_attack_type": dominant,
            "timeline": timeline,
            "alerts": alerts,
            "metadata": {"system": "LogAnalyzerSOC", "version": "1.0"},
        }

    @staticmethod
    def _empty() -> dict[str, Any]:
        return {
            "incident_id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "severity": "low",
            "summary": "Incident build failed — check pipeline logs.",
            "affected_ips": [],
            "alert_count": 0,
            "event_count": 0,
            "dominant_attack_type": None,
            "timeline": [],
            "alerts": [],
            "metadata": {"system": "LogAnalyzerSOC", "version": "1.0"},
        }

    def save_to_file(self, incident: dict, path: str) -> bool:
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(incident, f, indent=2, ensure_ascii=False)
            logger.info("Incident saved: %s", path)
            return True
        except Exception as exc:
            logger.error("Failed to save incident to %s: %s", path, exc)
            return False