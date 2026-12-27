import math
import threading
import time

MAX_TRACKED = 10_000


class LoginLimiter:
    """In-process failure counter. Per instance, so it is not shared between servers."""

    def __init__(self, max_failures: int, window_seconds: int, now_fn=time.monotonic):
        self._max = max_failures
        self._window = window_seconds
        self._now = now_fn
        self._lock = threading.Lock()
        self._failures: dict[tuple, list[float]] = {}

    def _recent(self, key: tuple, now: float) -> list[float]:
        recent = [t for t in self._failures.get(key, []) if t > now - self._window]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        return recent

    def blocked_for(self, key: tuple) -> int:
        """Seconds until another attempt is allowed, or 0 if allowed now."""
        with self._lock:
            now = self._now()
            recent = self._recent(key, now)
            if len(recent) < self._max:
                return 0
            return max(1, math.ceil(recent[-self._max] + self._window - now))

    def record_failure(self, key: tuple) -> None:
        with self._lock:
            now = self._now()
            self._failures.setdefault(key, []).append(now)
            if len(self._failures) > MAX_TRACKED:
                stale = [k for k, v in self._failures.items() if not v or v[-1] <= now - self._window]
                for k in stale:
                    del self._failures[k]

    def reset(self, key: tuple) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._failures.clear()