from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Any


WINDOW_MINUTES = 5
STEP_MINUTES = 1


def _parse_ts(ts: str) -> datetime:
    cleaned = ts.rstrip("Z")
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class WindowAggregator:
    def __init__(self, window_minutes: int = WINDOW_MINUTES, step_minutes: int = STEP_MINUTES):
        self._window = timedelta(minutes=window_minutes)
        self._step = timedelta(minutes=step_minutes)

    def aggregate(self, events: list[dict]) -> list[dict]:
        if not events:
            return []

        timed = []
        for ev in events:
            try:
                dt = _parse_ts(ev.get("timestamp", ""))
                timed.append((dt, ev))
            except Exception:
                continue

        if not timed:
            return []

        timed.sort(key=lambda x: x[0])

        earliest = timed[0][0]
        latest = timed[-1][0]

        origin = self._snap_to_step(earliest)

        # ✅ PRE-BUCKET INDEX (ключ оптимизации)
        bucket_map: dict[int, list[tuple[datetime, dict]]] = defaultdict(list)

        step_secs = int(self._step.total_seconds())

        for dt, ev in timed:
            bucket_id = int(dt.timestamp()) // step_secs
            bucket_map[bucket_id].append((dt, ev))

        windows = []
        window_start = origin

        while window_start <= latest:
            window_end = window_start + self._window

            groups: dict[str, dict[str, Any]] = defaultdict(lambda: {"events": [], "count": 0})

            start_ts = int(window_start.timestamp())
            end_ts = int(window_end.timestamp())

            # ✅ iterate only relevant buckets (not full scan)
            for bucket_id, items in bucket_map.items():
                for dt, ev in items:
                    ts = int(dt.timestamp())
                    if start_ts <= ts < end_ts:
                        ip = ev.get("source", {}).get("ip", "unknown")
                        groups[ip]["events"].append(ev)
                        groups[ip]["count"] += 1

            if groups:
                windows.append({
                    "window_start": window_start.isoformat().replace("+00:00", "Z"),
                    "window_end": window_end.isoformat().replace("+00:00", "Z"),
                    "groups": dict(groups),
                })

            window_start += self._step

        return windows

    def _snap_to_step(self, dt: datetime) -> datetime:
        step_secs = int(self._step.total_seconds())
        ts = int(dt.timestamp())
        snapped = (ts // step_secs) * step_secs
        return datetime.fromtimestamp(snapped, tz=timezone.utc)