#!/usr/bin/env python3

import re
from datetime import datetime, timezone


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


def _to_utc_iso8601(raw: object) -> str:
    if isinstance(raw, str) and raw:
        try:
            ts = raw.rstrip("Z")
            dt = datetime.fromisoformat(ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            pass

    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class Normalizer:
    """ECS normalization layer."""

    def normalize(self, parsed_dict: dict) -> dict:
        try:
            return self._normalize(parsed_dict)
        except Exception:
            return self._safe_fallback()

    def _normalize(self, raw: dict) -> dict:
        if not isinstance(raw, dict):
            return self._safe_fallback()

        timestamp = _to_utc_iso8601(raw.get("timestamp", ""))

        source_ip = str(raw.get("source", {}).get("ip", "") or "")

        http_raw = raw.get("http", {}) or {}
        request_raw = http_raw.get("request", {}) or {}
        response_raw = http_raw.get("response", {}) or {}

        method = str(request_raw.get("method", "") or "").upper()
        uri = str(request_raw.get("uri", "/") or "/")

        try:
            status_code = int(response_raw.get("status_code", 0) or 0)
        except (TypeError, ValueError):
            status_code = 0

        user_agent = str(raw.get("user_agent", {}).get("original", "") or "")
        event = raw.get("event", {}) or {}

        category = self._resolve_category(
            event_category=event.get("category"),
            source_hint=raw.get("_source"),
            user_agent=user_agent,
        )

        action = _to_snake_case(str(event.get("action", ""))) if event.get("action") else "unknown"

        return {
            "timestamp": timestamp,
            "source": {"ip": source_ip},
            "http": {
                "request": {"method": method, "uri": uri},
                "response": {"status_code": status_code},
            },
            "user_agent": {"original": user_agent},
            "event": {
                "category": category,
                "action": action,
            },
        }

    def _resolve_category(self, event_category, source_hint, user_agent: str) -> str:
        # 1. trusted parser category
        if isinstance(event_category, str):
            cat = event_category.lower().strip()
            if cat in _VALID_CATEGORIES:
                return cat

        # 2. ingestion source hint
        hint = str(source_hint or "").lower().strip()
        if hint in _SOURCE_CATEGORY_MAP:
            return _SOURCE_CATEGORY_MAP[hint]

        for k, v in _SOURCE_CATEGORY_MAP.items():
            if k in hint:
                return v

        # 3. auth system hint
        if user_agent.lower() in {"sshd", "auth"}:
            return "auth"

        # 4. safe default (НЕ system по умолчанию агрессивно)
        return "web"

    @staticmethod
    def _safe_fallback() -> dict:
        return {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source": {"ip": ""},
            "http": {
                "request": {"method": "", "uri": "/"},
                "response": {"status_code": 0},
            },
            "user_agent": {"original": ""},
            "event": {
                "category": "web",
                "action": "parse_error",
            },
        }