from collections import deque


class EventQueue:
    def __init__(self, maxlen: int = 10_000) -> None:
        self._q: deque[dict] = deque(maxlen=maxlen)

    def push(self, event: dict) -> None:
        self._q.append(event)

    def drain(self) -> list[dict]:
        items = list(self._q)
        self._q.clear()
        return items

    def peek(self) -> list[dict]:
        return list(self._q)

    def extend(self, events: list[dict]) -> None:
        self._q.extend(events)

    def __len__(self) -> int:
        return len(self._q)