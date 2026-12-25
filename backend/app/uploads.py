"""同時に進むアップロードの数と、使うディスクの量を抑える。"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from threading import Lock

from fastapi import HTTPException

from app.config import Settings
from app.storage import free_bytes


class UploadGate:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._active: Counter[int] = Counter()
        self._reserved = 0
        self._lock = Lock()

    @contextmanager
    def enter(self, user_id: int, size: int) -> Iterator[None]:
        """受信が終わるまでの間、必要な容量を予約する。"""
        with self._lock:
            if self._active[user_id] >= self._settings.uploads_per_user:
                raise HTTPException(429, "他のファイルのアップロードが終わってから送ってください")
            free = free_bytes(self._settings) - self._reserved - size
            if free < self._settings.min_free_bytes:
                raise HTTPException(
                    507, "サーバの空き容量が不足しているため、ファイルを受け付けられません"
                )
            self._active[user_id] += 1
            self._reserved += size
        try:
            yield
        finally:
            with self._lock:
                self._reserved -= size
                self._active[user_id] -= 1
                if not self._active[user_id]:
                    del self._active[user_id]
