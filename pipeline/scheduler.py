import logging
import time

logger = logging.getLogger("siem.scheduler")


class CycleScheduler:
    def __init__(
        self,
        batch_size: int = 200,
        interval_sec: float = 30.0,
    ) -> None:
        self._batch_size = batch_size
        self._interval = interval_sec
        self._last_fire = time.monotonic()

    def should_fire(self, queue_len: int) -> bool:
        now = time.monotonic()

        return (
            queue_len >= self._batch_size
            or (now - self._last_fire) >= self._interval
        )

    def mark_fired(self) -> None:
        self._last_fire = time.monotonic()