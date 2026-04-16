#!/usr/bin/env python3

from datetime import datetime, timezone, timedelta
from collections import defaultdict
from typing import Any

WINDOW_MINUTES = 5
STEP_MINUTES = 1


def _parse_ts(ts_str: str) -> datetime:
    try:
        clean = ts_str.rstrip("Z")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return datetime(1970, 1, 1, tzinfo=timezone.utc)


def _to_bucket_id(dt: datetime, step_seconds: int) -> int:
    return int(dt.timestamp()) // step_seconds


def _from_bucket_id(bucket_id: int, step_seconds: int) -> datetime:
    return datetime.fromtimestamp(bucket_id * step_seconds, tz=timezone.utc)


class WindowAggregator:
    def __init__(
        self,
        window_minutes: int = WINDOW_MINUTES,
        step_minutes: int = STEP_MINUTES,
    ) -> None:
        self._window = timedelta(minutes=window_minutes)
        self._step = timedelta(minutes=step_minutes)

    def aggregate(self, events: list[dict]) -> list[dict]:
        if not events:
            return []

        timed_events: list[tuple[datetime, dict]] = []

        for ev in events:
            try:
                ts = _parse_ts(ev.get("timestamp", ""))
                timed_events.append((ts, ev))
            except Exception:
                continue

        if not timed_events:
            return []

        timed_events.sort(key=lambda x: x[0])

        earliest = timed_events[0][0]
        latest = timed_events[-1][0]

        step_seconds = int(self._step.total_seconds())
        bucket_map: dict[int, list[tuple[datetime, dict]]] = defaultdict(list)

        for ts, ev in timed_events:
            bucket_id = _to_bucket_id(ts, step_seconds)
            bucket_map[bucket_id].append((ts, ev))

        windows: list[dict] = []

        start_bucket = _to_bucket_id(earliest, step_seconds)
        end_bucket = _to_bucket_id(latest, step_seconds)
        window_span = int(self._window.total_seconds()) // step_seconds

        current_bucket = start_bucket

        while current_bucket <= end_bucket:
            window_start = _from_bucket_id(current_bucket, step_seconds)
            window_end = window_start + self._window

            start_ts = int(window_start.timestamp())
            end_ts = int(window_end.timestamp())

            groups: dict[str, dict[str, Any]] = defaultdict(
                lambda: {"events": [], "count": 0}
            )

            for b in range(current_bucket, current_bucket + window_span + 1):
                if b not in bucket_map:
                    continue

                for ts, ev in bucket_map[b]:
                    ts_int = int(ts.timestamp())
                    if start_ts <= ts_int < end_ts:
                        ip = ev.get("source", {}).get("ip", "unknown")
                        groups[ip]["events"].append(ev)
                        groups[ip]["count"] += 1

            if groups:
                windows.append({
                    "window_start": window_start.isoformat().replace("+00:00", "Z"),
                    "window_end": window_end.isoformat().replace("+00:00", "Z"),
                    "groups": dict(groups),
                })

            current_bucket += 1

        return windows