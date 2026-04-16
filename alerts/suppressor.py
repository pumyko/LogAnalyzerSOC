import hashlib
import logging
import time
from collections import defaultdict
from typing import Any

logger = logging.getLogger(__name__)


def _alert_fingerprint(alert: dict) -> str:
    key = f"{alert.get('rule', '')}|{alert.get('source_ip', '')}"
    return hashlib.sha256(key.encode()).hexdigest()[:12]


class AlertSuppressor:
    def __init__(self, window_seconds: int = 300) -> None:
        self._window = window_seconds
        self._last_sent: dict[str, float] = {}

    def filter(self, alerts: list[dict]) -> list[dict]:
        if not alerts:
            return []

        groups: dict[str, list[dict]] = defaultdict(list)
        for alert in alerts:
            groups[_alert_fingerprint(alert)].append(alert)

        now = time.monotonic()
        result = []

        for fp, group in groups.items():
            last = self._last_sent.get(fp, 0.0)

            if now - last < self._window:
                logger.debug(
                    "Suppressed fp=%s rule=%s ip=%s",
                    fp,
                    group[0].get("rule"),
                    group[0].get("source_ip"),
                )
                continue

            result.append(self._merge(group))
            self._last_sent[fp] = now

        return result

    @staticmethod
    def _merge(group: list[dict]) -> dict[str, Any]:
        base = dict(group[0])

        if len(group) == 1:
            return base

        events = []
        for a in group:
            events.extend(a.get("events", []))

        base["events"] = events
        base["grouped_count"] = len(group)
        base["description"] = f"[{len(group)}x] {base.get('description', '')}"

        return base

    def reset(self) -> None:
        self._last_sent.clear()