import ipaddress
from pathlib import Path

try:
    import geoip2.database
    import geoip2.errors
    _GEOIP2_AVAILABLE = True
except ImportError:
    _GEOIP2_AVAILABLE = False

_GEOIP_DB_PATH = Path("/configs/geoip/GeoLite2-City.mmdb")

_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def _compute_risk_score(is_internal: bool, country: str, action: str) -> int:
    if is_internal:
        return 10

    score = 40

    high_risk_actions = {"login_failed", "invalid_user", "brute_force"}
    if action in high_risk_actions:
        score += 40

    if not country or country == "unknown":
        score += 20

    return min(score, 100)


class Enricher:
    def __init__(self, db_path: str | Path = _GEOIP_DB_PATH) -> None:
        self._reader = None

        if _GEOIP2_AVAILABLE and Path(db_path).exists():
            try:
                self._reader = geoip2.database.Reader(str(db_path))
            except Exception:
                pass

    def enrich(self, ecs_event: dict) -> dict:
        try:
            return self._enrich(ecs_event)
        except Exception:
            return self._attach_fallback(ecs_event)

    def _enrich(self, event: dict) -> dict:
        enriched = {**event}

        ip = enriched.get("source", {}).get("ip", "")
        action = enriched.get("event", {}).get("action", "")

        is_internal = _is_private(ip)
        country, city, asn = self._geo_lookup(ip)
        risk_score = _compute_risk_score(is_internal, country, action)

        enriched["network"] = {
            "geo": {
                "country": country,
                "city": city,
            },
            "asn": asn,
        }

        enriched["threat"] = {
            "is_internal": is_internal,
            "risk_score": risk_score,
        }

        return enriched

    def _geo_lookup(self, ip: str) -> tuple[str, str, str]:
        if not ip or _is_private(ip) or self._reader is None:
            return ("internal" if _is_private(ip) else "unknown", "unknown", "unknown")

        try:
            record = self._reader.city(ip)
            country = record.country.name or "unknown"
            city = record.city.name or "unknown"
            asn = str(record.traits.autonomous_system_number or "unknown")
            return country, city, asn
        except Exception:
            return "unknown", "unknown", "unknown"

    @staticmethod
    def _attach_fallback(event: dict) -> dict:
        fallback = {**event}
        fallback["network"] = {
            "geo": {"country": "unknown", "city": "unknown"},
            "asn": "unknown",
        }
        fallback["threat"] = {
            "is_internal": False,
            "risk_score": 0,
        }
        return fallback

    def close(self) -> None:
        if self._reader:
            self._reader.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()