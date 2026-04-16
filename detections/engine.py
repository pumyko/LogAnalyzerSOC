#!/usr/bin/env python3

import hashlib
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Callable


_STATE_TTL = timedelta(minutes=60)


@dataclass
class IPState:
    total_failed_logins: int = 0
    total_requests: int = 0
    last_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def update(self, event: dict) -> None:
        action = event.get("event", {}).get("action", "")
        if action in {"login_failed", "invalid_user"}:
            self.total_failed_logins += 1
        self.total_requests += 1
        self.last_seen = datetime.now(timezone.utc)


@dataclass
class Alert:
    alert_id: str
    source_ip: str
    rule: str
    severity: str
    description: str
    events: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "source_ip": self.source_ip,
            "rule": self.rule,
            "severity": self.severity,
            "description": self.description,
            "events": self.events,
        }


def _make_alert(source_ip: str, rule: str, severity: str, description: str, events: list) -> Alert:
    return Alert(
        alert_id=str(uuid.uuid4()),
        source_ip=source_ip,
        rule=rule,
        severity=severity,
        description=description,
        events=events,
    )


def _fingerprint(rule: str, source_ip: str, bucket_ts: str) -> str:
    raw = f"{rule}|{source_ip}|{bucket_ts}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _event_bucket_ts(events: list[dict]) -> str:
    if not events:
        return "unknown"
    try:
        ts = events[0].get("timestamp", "")
        dt = datetime.fromisoformat(ts.rstrip("Z")).replace(tzinfo=timezone.utc)
        bucket = int(dt.timestamp()) // 300 * 300
        return str(bucket)
    except Exception:
        return "unknown"


BRUTE_FORCE_THRESHOLD = 8
SCAN_URI_THRESHOLD = 5
SCAN_404_THRESHOLD = 5
STATEFUL_FAILED_LOGIN_BOOST = 3


def _rule_brute_force(ip: str, group: dict, state: IPState) -> Alert | None:
    failed = [
        e for e in group["events"]
        if e.get("event", {}).get("action") in {"login_failed", "invalid_user"}
        and e.get("http", {}).get("response", {}).get("status_code") in {401, 403}
    ]

    effective_threshold = BRUTE_FORCE_THRESHOLD
    if state.total_failed_logins >= STATEFUL_FAILED_LOGIN_BOOST:
        effective_threshold = max(3, BRUTE_FORCE_THRESHOLD // 2)

    if len(failed) > effective_threshold:
        return _make_alert(
            source_ip=ip,
            rule="brute_force",
            severity="high",
            description=f"Brute-force: {len(failed)} failed auth in window (IP history: {state.total_failed_logins}).",
            events=failed,
        )
    return None


def _rule_scanning(ip: str, group: dict, state: IPState) -> Alert | None:
    not_found = [
        e for e in group["events"]
        if e.get("http", {}).get("response", {}).get("status_code") == 404
    ]
    unique_uris = {
        e.get("http", {}).get("request", {}).get("uri", "")
        for e in not_found
    }

    if len(not_found) >= SCAN_404_THRESHOLD and len(unique_uris) >= SCAN_URI_THRESHOLD:
        return _make_alert(
            source_ip=ip,
            rule="web_scanning",
            severity="medium",
            description=f"Scanning: {len(not_found)} × 404 across {len(unique_uris)} URIs.",
            events=not_found,
        )
    return None


def _rule_anomalous_auth(ip: str, group: dict, state: IPState) -> Alert | None:
    auth_failures = [
        e for e in group["events"]
        if e.get("event", {}).get("category") == "auth"
        and e.get("event", {}).get("action") in {"login_failed", "invalid_user"}
    ]

    if len(auth_failures) < 3:
        return None

    is_foreign = any(
        not e.get("threat", {}).get("is_internal", True)
        and e.get("network", {}).get("geo", {}).get("country", "unknown")
        not in {"unknown", "internal", ""}
        for e in auth_failures
    )

    if is_foreign:
        return _make_alert(
            source_ip=ip,
            rule="anomalous_foreign_auth",
            severity="high",
            description=f"Foreign auth anomaly: {len(auth_failures)} failures from {ip}.",
            events=auth_failures,
        )
    return None


_RULES: list[Callable[[str, dict, IPState], Alert | None]] = [
    _rule_brute_force,
    _rule_scanning,
    _rule_anomalous_auth,
]


class DetectionEngine:
    def __init__(self) -> None:
        self._ip_state: dict[str, IPState] = defaultdict(IPState)
        self._emitted: set[str] = set()

    def run(self, windows: list[dict]) -> list[dict]:
        alerts: list[dict] = []

        for window in windows:
            for ip, group in window.get("groups", {}).items():
                state = self._ip_state[ip]

                for ev in group.get("events", []):
                    try:
                        state.update(ev)
                    except Exception:
                        pass

                for rule_fn in _RULES:
                    try:
                        alert = rule_fn(ip, group, state)
                        if not alert:
                            continue

                        fp = _fingerprint(
                            alert.rule,
                            alert.source_ip,
                            _event_bucket_ts(group.get("events", [])),
                        )

                        if fp in self._emitted:
                            continue

                        self._emitted.add(fp)
                        alerts.append(alert.to_dict())

                    except Exception:
                        continue

        self._prune_state()
        return alerts

    def _prune_state(self) -> None:
        cutoff = datetime.now(timezone.utc) - _STATE_TTL
        stale = [ip for ip, s in self._ip_state.items() if s.last_seen < cutoff]
        for ip in stale:
            del self._ip_state[ip]

    def reset(self) -> None:
        self._ip_state.clear()
        self._emitted.clear()