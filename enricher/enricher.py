#!/usr/bin/env python3

import ipaddress
from pathlib import Path
from typing import Optional

try:
    import geoip2.database
    _GEOIP2_AVAILABLE = True
except ImportError:
    _GEOIP2_AVAILABLE = False


GEOIP_DB_PATH = Path("/configs/geoip/GeoLite2-City.mmdb")

_INTERNAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

_ALLOWLIST: set[str] = set()


def _is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _INTERNAL_NETWORKS)
    except Exception:
        return False


def _is_allowlisted(ip: str) -> bool:
    return ip in _ALLOWLIST


def _safe_str(value: object, fallback: str = "unknown") -> str:
    return str(value) if value else fallback


def _compute_risk(
    *,
    is_internal: bool,
    is_allowlisted: bool,
    country: str,
    action: str,
    status_code: int,
) -> int:
    if is_allowlisted:
        return 0

    score = 10 if is_internal else 40

    if country in {"unknown", ""}:
        score += 15

    if action in {"login_failed", "invalid_user"}:
        score += 30

    if status_code in {401, 403}:
        score += 20
    elif status_code == 404:
        score += 10

    return min(score, 100)


class Enricher:
    def __init__(self, db_path: Path = GEOIP_DB_PATH) -> None:
        self._reader: Optional[object] = None

        if _GEOIP2_AVAILABLE and db_path.exists():
            try:
                self._reader = geoip2.database.Reader(str(db_path))
            except Exception:
                self._reader = None

    def _lookup_geo(self, ip: str) -> tuple[str, str, str]:
        if not ip:
            return "unknown", "unknown", "unknown"

        if _is_internal(ip):
            return "internal", "internal", "internal"

        if not self._reader:
            return "unknown", "unknown", "unknown"

        try:
            r = self._reader.city(ip)
            return (
                _safe_str(r.country.name),
                _safe_str(r.city.name),
                "unknown",
            )
        except Exception:
            return "unknown", "unknown", "unknown"

    def enrich(self, ecs_event: dict) -> dict:
        if not isinstance(ecs_event, dict):
            return self._fallback()

        event = dict(ecs_event)

        ip = str(event.get("source", {}).get("ip", ""))
        action = str(event.get("event", {}).get("action", "unknown"))
        status_code = int(
            event.get("http", {}).get("response", {}).get("status_code", 0) or 0
        )

        is_internal = _is_internal(ip)
        is_allowlisted = _is_allowlisted(ip)

        country, city, asn = self._lookup_geo(ip)

        risk = _compute_risk(
            is_internal=is_internal,
            is_allowlisted=is_allowlisted,
            country=country,
            action=action,
            status_code=status_code,
        )

        event["network"] = {
            "geo": {"country": country, "city": city},
            "asn": asn,
        }

        event["threat"] = {
            "is_internal": is_internal,
            "is_allowlisted": is_allowlisted,
            "risk_score": risk,
        }

        return event

    @staticmethod
    def _fallback() -> dict:
        return {
            "network": {
                "geo": {"country": "unknown", "city": "unknown"},
                "asn": "unknown",
            },
            "threat": {
                "is_internal": False,
                "is_allowlisted": False,
                "risk_score": 0,
            },
        }

    def close(self) -> None:
        if self._reader:
            self._reader.close()
            self._reader = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()