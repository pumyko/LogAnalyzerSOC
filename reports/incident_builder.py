import hashlib
import json
import logging
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from reports.mitre_mapper import MitreMapper

logger = logging.getLogger(__name__)
_mitre = MitreMapper()

_SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}


def _fp(event: dict) -> str:
    key = "|".join([
        event.get("timestamp", ""),
        event.get("source", {}).get("ip", ""),
        event.get("event", {}).get("action", ""),
        str(event.get("http", {}).get("response", {}).get("status_code", "")),
    ])
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def _dedup(items: list[dict], key_fn) -> list[dict]:
    seen = set()
    out = []
    for item in items:
        k = key_fn(item)
        if k not in seen:
            seen.add(k)
            out.append(item)
    return out


def _severity(alerts: list[dict], chains: list[dict]) -> str:
    best = "low"
    best_score = 0

    for item in alerts + chains:
        sev = item.get("severity", "low").lower()
        score = _SEVERITY_ORDER.get(sev, 0)
        if score > best_score:
            best, best_score = sev, score

    return best


def _extract_ips(alerts, events, chains) -> list[str]:
    ips = set()

    for a in alerts:
        if a.get("source_ip"):
            ips.add(a["source_ip"])

    for e in events:
        ip = e.get("source", {}).get("ip")
        if ip:
            ips.add(ip)

    for c in chains:
        if c.get("source_ip"):
            ips.add(c["source_ip"])

    return sorted(ips)


def _safe_ts(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts.rstrip("Z"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except Exception:
        return datetime.fromtimestamp(0, tz=timezone.utc)


def _build_timeline(alerts, events, chains) -> list[dict]:
    items = []

    for alert in alerts:
        ev = (alert.get("events") or [{}])[0]
        ts = ev.get("timestamp") or datetime.now(timezone.utc).isoformat()
        items.append({
            "timestamp": ts,
            "_sk": _safe_ts(ts),
            "type": "alert",
            "source_ip": alert.get("source_ip", ""),
            "rule": alert.get("rule", ""),
            "severity": alert.get("severity", ""),
        })

    for ev in events:
        ts = ev.get("timestamp", "")
        items.append({
            "timestamp": ts,
            "_sk": _safe_ts(ts),
            "type": "event",
            "source_ip": ev.get("source", {}).get("ip", ""),
            "action": ev.get("event", {}).get("action", ""),
            "category": ev.get("event", {}).get("category", ""),
        })

    for ch in chains:
        ts = ch.get("first_seen", "")
        items.append({
            "timestamp": ts,
            "_sk": _safe_ts(ts),
            "type": "attack_chain",
            "source_ip": ch.get("source_ip", ""),
            "chain_type": ch.get("chain_type", ""),
            "stages": ch.get("stages", []),
        })

    items.sort(key=lambda x: x["_sk"])
    for i in items:
        i.pop("_sk", None)

    return items


def _attack_stage(alerts: list[dict], chains: list[dict]) -> str:
    priority = {"exploitation": 3, "initial_access": 2, "recon": 1, "unknown": 0}

    best = "unknown"
    best_p = 0

    for alert in alerts:
        m = _mitre.map_alert(alert.get("rule", ""))
        stage = m.get("attack_stage", "unknown")
        p = priority.get(stage, 0)
        if p > best_p:
            best, best_p = stage, p

    for ch in chains:
        m = _mitre.map_chain(ch.get("chain_type", ""))
        stage = m.get("attack_stage", "unknown")
        p = priority.get(stage, 0)
        if p > best_p:
            best, best_p = stage, p

    return best


def _recommendations(alerts: list[dict], chains: list[dict]) -> list[str]:
    out = []
    seen = set()

    for a in alerts:
        for r in _mitre.map_alert(a.get("rule", "")).get("recommendations", []):
            if r not in seen:
                seen.add(r)
                out.append(r)

    for c in chains:
        for r in _mitre.map_chain(c.get("chain_type", "")).get("recommendations", []):
            if r not in seen:
                seen.add(r)
                out.append(r)

    return out


class IncidentBuilder:
    def build_incident(self, alerts, events, chains=None) -> dict[str, Any]:
        try:
            return self._build(alerts, events, chains or [])
        except Exception as exc:
            logger.error("IncidentBuilder failed: %s", exc)
            return self._empty()

    def _build(self, alerts, events, chains):
        alerts = _dedup(alerts or [], lambda a: a.get("alert_id", ""))
        events = _dedup(events or [], _fp)
        chains = chains or []

        sev = _severity(alerts, chains)
        ips = _extract_ips(alerts, events, chains)
        timeline = _build_timeline(alerts, events, chains)

        dominant = (
            Counter(a.get("rule", "") for a in alerts).most_common(1)[0][0]
            if alerts else None
        )

        stage = _attack_stage(alerts, chains)
        recs = _recommendations(alerts, chains)

        summary = (
            f"{sev.upper()} | stage={stage} | {len(ips)} IP(s) | "
            f"{len(alerts)} alert(s) | {len(events)} event(s)"
            + (f" | primary={dominant}" if dominant else "")
        )

        incident = {
            "incident_id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "severity": sev,
            "attack_stage": stage,
            "summary": summary,
            "affected_ips": ips,
            "alert_count": len(alerts),
            "event_count": len(events),
            "dominant_attack_type": dominant,
            "recommendations": recs,
            "timeline": timeline,
            "alerts": alerts,
            "attack_chains": chains,
            "metadata": {"system": "LogAnalyzerSOC", "version": "2.0"},
        }

        return _mitre.enrich_incident(incident)

    def _empty(self) -> dict[str, Any]:
        return {
            "incident_id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "severity": "low",
            "attack_stage": "unknown",
            "summary": "Build failed.",
            "affected_ips": [],
            "alert_count": 0,
            "event_count": 0,
            "dominant_attack_type": None,
            "recommendations": [],
            "timeline": [],
            "alerts": [],
            "attack_chains": [],
            "mitre": [],
            "metadata": {"system": "LogAnalyzerSOC", "version": "2.0"},
        }

    def save_to_file(self, incident: dict, path: str) -> bool:
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(incident, f, indent=2, ensure_ascii=False)
            logger.info("Incident saved: %s", path)
            return True
        except Exception as exc:
            logger.error("save_to_file failed: %s", exc)
            return False