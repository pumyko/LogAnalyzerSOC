import logging
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Any

logger = logging.getLogger(__name__)

CHAIN_WINDOW = timedelta(minutes=15)


def _is_recon(event: dict) -> bool:
    status = event.get("http", {}).get("response", {}).get("status_code", 0)
    return status in {404, 403, 400, 410}


def _is_auth_fail(event: dict) -> bool:
    return event.get("event", {}).get("action", "") in {"login_failed", "invalid_user"}


def _is_auth_success(event: dict) -> bool:
    return event.get("event", {}).get("action", "") == "login_success"


def _is_error_spike(event: dict) -> bool:
    return event.get("http", {}).get("response", {}).get("status_code", 0) >= 500


def _parse_ts(ts: str) -> datetime:
    try:
        dt = datetime.fromisoformat(ts.rstrip("Z"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except Exception:
        return datetime.fromtimestamp(0, tz=timezone.utc)


class AttackCorrelator:
    def correlate(self, events: list[dict]) -> list[dict]:
        if not events:
            return []

        by_ip: dict[str, list[dict]] = defaultdict(list)
        for ev in events:
            by_ip[ev.get("source", {}).get("ip", "unknown")].append(ev)

        chains = []
        for ip, ip_events in by_ip.items():
            ip_events.sort(key=lambda e: _parse_ts(e.get("timestamp", "")))
            chains.extend(self._detect_chains(ip, ip_events))

        return chains

    def _detect_chains(self, ip: str, events: list[dict]) -> list[dict]:
        chains = []

        recon = [e for e in events if _is_recon(e)]
        fails = [e for e in events if _is_auth_fail(e)]
        wins = [e for e in events if _is_auth_success(e)]
        errors = [e for e in events if _is_error_spike(e)]

        if recon and fails:
            recon_ts = _parse_ts(recon[0].get("timestamp", ""))

            fail_chain = [
                e for e in fails
                if recon_ts <= _parse_ts(e.get("timestamp", "")) <= recon_ts + CHAIN_WINDOW
            ]

            if fail_chain:
                stages = ["recon", "initial_access_attempt"]
                stage_events = {
                    "recon": recon,
                    "initial_access_attempt": fail_chain,
                }

                if wins:
                    last_fail_ts = _parse_ts(fail_chain[-1].get("timestamp", ""))
                    win_chain = [
                        e for e in wins
                        if _parse_ts(e.get("timestamp", "")) >= last_fail_ts
                    ]
                    if win_chain:
                        stages.append("initial_access_success")
                        stage_events["initial_access_success"] = win_chain

                chains.append(self._build_chain(
                    ip,
                    "recon_to_auth",
                    stages,
                    stage_events,
                    recon + fail_chain,
                ))

        if recon and errors:
            recon_ts = _parse_ts(recon[0].get("timestamp", ""))

            error_chain = [
                e for e in errors
                if recon_ts <= _parse_ts(e.get("timestamp", "")) <= recon_ts + CHAIN_WINDOW
            ]

            if error_chain:
                chains.append(self._build_chain(
                    ip,
                    "recon_to_exploitation",
                    ["recon", "exploitation"],
                    {
                        "recon": recon,
                        "exploitation": error_chain,
                    },
                    recon + error_chain,
                ))

        return chains

    @staticmethod
    def _build_chain(
        ip: str,
        chain_type: str,
        stages: list[str],
        stage_events: dict[str, list[dict]],
        all_events: list[dict],
    ) -> dict[str, Any]:

        ts_sorted = sorted(
            _parse_ts(e.get("timestamp", "")) for e in all_events
        )

        return {
            "chain_type": chain_type,
            "source_ip": ip,
            "stages": stages,
            "stage_events": {k: len(v) for k, v in stage_events.items()},
            "first_seen": ts_sorted[0].isoformat().replace("+00:00", "Z") if ts_sorted else "",
            "last_seen": ts_sorted[-1].isoformat().replace("+00:00", "Z") if ts_sorted else "",
            "total_events": len(all_events),
            "severity": "high" if "initial_access_success" in stages else "medium",
        }