"""
detections/rule_engine.py
Rule-based detection engine driven by YAML rules.
"""

import hashlib
import logging
import uuid
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)


def _get_field(event: dict, path: str) -> Any:
    parts = path.split(".")
    node: Any = event
    for p in parts:
        if not isinstance(node, dict):
            return None
        node = node.get(p)
    return node


def _eval_filter(event: dict, f: dict) -> bool:
    field = f.get("field", "")
    op = f.get("op", "eq")
    expected = f.get("value")
    actual = _get_field(event, field)

    if op == "eq":
        return bool(actual) == expected if isinstance(expected, bool) else actual == expected
    if op == "in":
        return actual in expected
    if op == "gte":
        return actual is not None and actual >= expected
    if op == "lte":
        return actual is not None and actual <= expected
    if op == "contains":
        return isinstance(actual, str) and expected in actual
    return False


def _event_matches_filters(event: dict, filters: list[dict]) -> bool:
    return all(_eval_filter(event, f) for f in filters)


def _max_risk(events: list[dict]) -> int:
    return max((e.get("threat", {}).get("risk_score", 0) for e in events), default=0)


def _fingerprint(rule_name: str, source_ip: str, bucket: str) -> str:
    raw = f"{rule_name}|{source_ip}|{bucket}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _event_bucket(events: list[dict]) -> str:
    if not events:
        return "unknown"

    try:
        from datetime import datetime, timezone

        ts = events[0].get("timestamp", "")
        dt = datetime.fromisoformat(ts.rstrip("Z")).replace(tzinfo=timezone.utc)
        return str(int(dt.timestamp()) // 300 * 300)
    except Exception:
        return "unknown"


def _load_rules(path: str) -> list[dict]:
    try:
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)

        rules = data.get("rules", []) if isinstance(data, dict) else data
        logger.info("Loaded %d rules from %s", len(rules), path)
        return rules
    except Exception as exc:
        logger.error("Rule load failed: %s", exc)
        return []


class RuleEngine:
    def __init__(self, rules_path: str = "detections/rules.yaml") -> None:
        self._rules = _load_rules(rules_path)
        self._emitted: set[str] = set()

    def reload_rules(self, rules_path: str) -> None:
        self._rules = _load_rules(rules_path)

    def run(self, windows: list[dict]) -> list[dict]:
        if not isinstance(windows, list):
            return []

        alerts: list[dict] = []

        for window in windows:
            groups = window.get("groups", {})
            for ip, group in groups.items():
                events = group.get("events", [])
                if not events:
                    continue

                for rule in self._rules:
                    try:
                        alert = self._apply_rule(rule, ip, events, window)
                        if alert:
                            alerts.append(alert)
                    except Exception as exc:
                        logger.debug("Rule error [%s]: %s", rule.get("name"), exc)

        return alerts

    def _apply_rule(
        self,
        rule: dict,
        ip: str,
        events: list[dict],
        window: dict,
    ) -> dict | None:

        name = rule.get("name", "unknown")
        filters = rule.get("condition", {}).get("filters", [])
        threshold = rule.get("condition", {}).get("count", 1)
        risk_gate = rule.get("risk_score", 0)
        severity = rule.get("severity", "medium")

        matched = [e for e in events if _event_matches_filters(e, filters)]

        if risk_gate > 0:
            matched = [
                e for e in matched
                if _get_field(e, "threat.risk_score") >= risk_gate
            ]

        if len(matched) < threshold:
            return None

        if "unique_uri_threshold" in rule:
            uris = {
                _get_field(e, "http.request.uri")
                for e in matched
                if _get_field(e, "http.request.uri")
            }
            if len(uris) < rule["unique_uri_threshold"]:
                return None

        fp = _fingerprint(name, ip, _event_bucket(matched))
        if fp in self._emitted:
            return None
        self._emitted.add(fp)

        return {
            "alert_id": str(uuid.uuid4()),
            "source_ip": ip,
            "rule": name,
            "severity": severity,
            "description": (
                f"{name} triggered: {len(matched)} events "
                f"| ip={ip} | max_risk={_max_risk(matched)}"
            ),
            "events": matched,
        }

    def reset(self) -> None:
        self._emitted.clear()