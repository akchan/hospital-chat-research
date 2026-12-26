"""回数の制限。メモリ上で数え、プロセスを再起動すると0に戻る。"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta
from threading import Lock


class FailureThrottle:
    def __init__(self, limit: int, window: timedelta) -> None:
        self._limit = limit
        self._window = window
        self._failures: dict[str, deque[datetime]] = {}
        self._blocked: dict[str, datetime] = {}
        self._lock = Lock()

    def blocked(self, key: str, now: datetime) -> bool:
        with self._lock:
            until = self._blocked.get(key)
            if until is None:
                return False
            if until <= now:
                del self._blocked[key]
                return False
            return True

    def fail(self, key: str, now: datetime) -> bool:
        """失敗を数える。この失敗で上限に達したらTrueを返す。"""
        with self._lock:
            times = self._failures.setdefault(key, deque())
            times.append(now)
            while times and times[0] <= now - self._window:
                times.popleft()
            if len(times) < self._limit:
                return False
            del self._failures[key]
            self._blocked[key] = now + self._window
            return True

    def cleanup(self, now: datetime) -> None:
        with self._lock:
            for key in [k for k, v in self._failures.items() if v[-1] <= now - self._window]:
                del self._failures[key]
            for key in [k for k, until in self._blocked.items() if until <= now]:
                del self._blocked[key]


class RecentlySeen:
    """同じ組み合わせが一定時間内に続いたかを判定する。"""

    def __init__(self, window: timedelta) -> None:
        self._window = window
        self._seen: dict[tuple[int, str], datetime] = {}
        self._lock = Lock()

    def check(self, key: tuple[int, str], now: datetime) -> bool:
        with self._lock:
            last = self._seen.get(key)
            if last is not None and now - last < self._window:
                return True
            self._seen[key] = now
            return False

    def cleanup(self, now: datetime) -> None:
        with self._lock:
            for key in [k for k, v in self._seen.items() if v <= now - self._window]:
                del self._seen[key]


class RateCounter:
    """一定時間内の回数を数える。上限を超えた瞬間だけTrueを返す。"""

    def __init__(self, limit: int, window: timedelta) -> None:
        self._limit = limit
        self._window = window
        self._times: dict[int, deque[datetime]] = {}
        self._lock = Lock()

    def hit(self, key: int, now: datetime) -> bool:
        with self._lock:
            times = self._times.setdefault(key, deque())
            while times and times[0] <= now - self._window:
                times.popleft()
            times.append(now)
            if len(times) <= self._limit:
                return False
            times.clear()
            return True

    def cleanup(self, now: datetime) -> None:
        with self._lock:
            for key in [k for k, v in self._times.items() if not v or v[-1] <= now - self._window]:
                del self._times[key]


class Quota:
    """一定時間内の合計に上限を設ける。上限を超える操作は、数えずに断る。"""

    def __init__(self, limit: int, window: timedelta) -> None:
        self.limit = limit
        self._window = window
        self._used: dict[int, deque[tuple[datetime, int]]] = {}
        self._lock = Lock()

    def allows(self, key: int, now: datetime, amount: int = 1) -> bool:
        with self._lock:
            used = self._used.get(key, ())
            current = sum(count for at, count in used if at > now - self._window)
            return current + amount <= self.limit

    def add(self, key: int, now: datetime, amount: int = 1) -> None:
        if amount == 0:
            return
        with self._lock:
            self._used.setdefault(key, deque()).append((now, amount))

    def cleanup(self, now: datetime) -> None:
        with self._lock:
            for key, used in list(self._used.items()):
                while used and used[0][0] <= now - self._window:
                    used.popleft()
                if not used:
                    del self._used[key]
