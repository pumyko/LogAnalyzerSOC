import logging
import re
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

_VALID_CATEGORIES = {"web", "auth", "system"}
_SOURCE_CATEGORY_MAP = {
    "nginx": "web",
    "auth": "auth",
    "auth.log": "auth",
    "sshd": "auth",
}

_SNAKE_CASE_RE = re.compile(r"[^a-z0-9]+")


def _to_snake_case(value: str) -> str:
    lowered = value.lower().strip()
    return _SNAKE_CASE_RE.sub("_", lowered).strip("_") or "unknown"


def _to_utc_iso8601(raw: object) -> str | None:
    if isinstance(raw, str) and raw:
        try:
            dt = datetime.fromisoformat(raw.rstrip("Z"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            pass
    return None


class Normalizer:
    def normalize(self, parsed_dict: dict) -> dict | None:
        try:
            return self._normalize(parsed_dict)
        except Exception as exc:
            logger.warning("Normalizer error: %s", exc)
            return None

    def _normalize(self, raw: dict) -> dict | None:
        if not isinstance(raw, dict):
            return None

        timestamp = _to_utc_iso8601(raw.get("timestamp", ""))
        if not timestamp:
            return None

        source_ip = raw.get("source", {}).get("ip") or ""
        if not source_ip:
            return None

        http = raw.get("http", {}) or {}
        req = http.get("request", {}) or {}
        resp = http.get("response", {}) or {}

        method = (req.get("method") or "UNKNOWN").upper()
        uri = req.get("uri") or "/"

        try:
            status_code = int(resp.get("status_code") or 0)
        except (TypeError, ValueError):
            status_code = 0

        user_agent = raw.get("user_agent", {}).get("original", "") or ""
        event = raw.get("event", {}) or {}

        category = self._resolve_category(
            event.get("category"),
            raw.get("_source"),
            user_agent,
        )

        action_raw = event.get("action") or ""
        action = _to_snake_case(action_raw) if action_raw else "unknown"

        result = {
            "timestamp": timestamp,
            "source": {"ip": source_ip},
            "http": {
                "request": {"method": method, "uri": uri},
                "response": {"status_code": status_code},
            },
            "user_agent": {"original": user_agent},
            "event": {"category": category, "action": action},
        }

        if isinstance(raw.get("meta"), dict):
            result["meta"] = raw["meta"]

        return result

    def _resolve_category(self, event_category, source_hint, user_agent: str) -> str:
        if isinstance(event_category, str):
            cat = event_category.lower().strip()
            if cat in _VALID_CATEGORIES:
                return cat

        hint = (source_hint or "").lower().strip()

        for key, value in _SOURCE_CATEGORY_MAP.items():
            if key in hint:
                return value

        if user_agent.lower() in {"sshd", "auth"}:
            return "auth"

        return "web"