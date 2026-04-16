import uuid
from dataclasses import dataclass
from typing import Callable, List, Dict, Any


def _new_alert(
    source_ip: str,
    rule: str,
    severity: str,
    description: str,
    events: List[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "alert_id": str(uuid.uuid4()),
        "source_ip": source_ip,
        "rule": rule,
        "severity": severity,
        "description": description,
        "events": events,
    }


def _get_action(e: dict) -> str:
    return str(e.get("event", {}).get("action", "")).lower()


def _get_category(e: dict) -> str:
    return str(e.get("event", {}).get("category", "")).lower()


def _get_status(e: dict) -> int:
    try:
        return int(e.get("http", {}).get("response", {}).get("status_code", 0))
    except Exception:
        return 0


def _get_method(e: dict) -> str:
    return str(e.get("http", {}).get("request", {}).get("method", "")).upper()


def _get_uri(e: dict) -> str:
    return str(e.get("http", {}).get("request", {}).get("uri", ""))


def _is_internal(e: dict) -> bool:
    return bool(e.get("threat", {}).get("is_internal", True))


@dataclass(frozen=True)
class Rule:
    name: str
    severity: str
    check: Callable[[str, List[dict], dict], str | None]


def _rule_brute_force(ip: str, events: list, window: dict) -> str | None:
    THRESHOLD = 8

    failures = [
        e for e in events
        if _get_action(e) in ("login_failed", "invalid_user")
        or (
            _get_category(e) == "web"
            and _get_method(e) == "POST"
            and _get_status(e) in (401, 403)
        )
    ]

    if len(failures) > THRESHOLD:
        return f"Brute-force: {len(failures)} failures from {ip}"
    return None


def _rule_scanning(ip: str, events: list, window: dict) -> str | None:
    NOT_FOUND = {404, 403, 400, 410}
    URI_THRESHOLD = 5

    bad = [e for e in events if _get_status(e) in NOT_FOUND]
    unique_uris = {_get_uri(e) for e in bad if _get_uri(e)}

    if len(unique_uris) >= URI_THRESHOLD:
        return f"Scanning: {len(unique_uris)} URIs from {ip}"
    return None


def _rule_anomalous_auth(ip: str, events: list, window: dict) -> str | None:
    THRESHOLD = 3

    if all(_is_internal(e) for e in events):
        return None

    failures = [
        e for e in events
        if _get_category(e) == "auth"
        and _get_action(e) in ("login_failed", "invalid_user")
    ]

    if len(failures) >= THRESHOLD:
        return f"Anomalous auth: {len(failures)} failures from {ip}"
    return None


_RULES: List[Rule] = [
    Rule("brute_force", "high", _rule_brute_force),
    Rule("scanning", "medium", _rule_scanning),
    Rule("anomalous_auth", "high", _rule_anomalous_auth),
]


class DetectionEngine:
    def __init__(self, rules: List[Rule] = _RULES) -> None:
        self._rules = rules

    def run(self, aggregated_windows: List[dict]) -> List[dict]:
        if not isinstance(aggregated_windows, list):
            return []

        alerts: List[dict] = []

        for window in aggregated_windows:
            groups = window.get("groups", {})
            if not isinstance(groups, dict):
                continue

            for ip, group in groups.items():
                events = group.get("events", [])
                if not events:
                    continue

                for rule in self._rules:
                    try:
                        description = rule.check(ip, events, window)
                        if description:
                            alerts.append(
                                _new_alert(
                                    source_ip=ip,
                                    rule=rule.name,
                                    severity=rule.severity,
                                    description=description,
                                    events=events,
                                )
                            )
                    except Exception:
                        continue

        return alerts