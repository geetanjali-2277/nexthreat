import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import HTTPException


class RateLimiter:
    """Allows `max_events` events per key inside `window_seconds`. Lives in memory, so it
    resets when the server restarts and is per process. Good enough for one small server."""

    def __init__(self, max_events: int, window_seconds: int, message: str):
        self.max_events = max_events
        self.window_seconds = window_seconds
        self.message = message
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._events[key]
        while q and now - q[0] > self.window_seconds:
            q.popleft()
        if not q:
            self._events.pop(key, None)       # do not keep empty keys around forever
        return q

    def check(self, key: str) -> None:
        """Raise 429 if the key is already at its limit."""
        now = time.monotonic()
        with self._lock:
            q = self._prune(key, now)
            if len(q) >= self.max_events:
                wait = int(self.window_seconds - (now - q[0])) + 1
                raise HTTPException(429, self.message, headers={"Retry-After": str(wait)})

    def hit(self, key: str) -> None:
        with self._lock:
            self._events[key].append(time.monotonic())

    def reset(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


# 5 wrong passwords per 5 minutes for one username from one address
login_limiter = RateLimiter(5, 300, "Too many failed logins. Try again later.")
# 10 scan starts per 10 minutes per user
scan_limiter = RateLimiter(10, 600, "Too many scans started. Try again later.")