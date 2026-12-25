"""SSEの接続を管理し、更新があったことと既読の人数だけを通知する。本文は送らない。"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from dataclasses import dataclass, field
from threading import Lock
from typing import Any

MAX_STREAMS_PER_USER = 10
READ_INTERVAL = 3.0
RECONNECT = {"type": "reconnect"}


@dataclass(eq=False)
class Subscriber:
    user_id: int
    session_id: int
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[dict[str, Any] | None] = field(
        default_factory=lambda: asyncio.Queue(maxsize=200)
    )

    def push(self, item: dict[str, Any] | None) -> None:
        self.loop.call_soon_threadsafe(self._put, item)

    def _put(self, item: dict[str, Any] | None) -> None:
        if self.queue.full():
            # 溜まりすぎたら破棄し、画面にすべて取り直させる
            while not self.queue.empty():
                self.queue.get_nowait()
            self.queue.put_nowait({"type": "resync"})
            if item is not None:
                return
        self.queue.put_nowait(item)


class Hub:
    def __init__(self) -> None:
        self._subscribers: dict[int, list[Subscriber]] = {}
        self._pending_reads: set[int] = set()
        self._lock = Lock()

    def subscribe(self, user_id: int, session_id: int) -> Subscriber:
        subscriber = Subscriber(user_id, session_id, asyncio.get_running_loop())
        with self._lock:
            current = self._subscribers.setdefault(user_id, [])
            current.append(subscriber)
            oldest = current.pop(0) if len(current) > MAX_STREAMS_PER_USER else None
        if oldest is not None:
            oldest.push(None)
        return subscriber

    def unsubscribe(self, subscriber: Subscriber) -> None:
        with self._lock:
            current = self._subscribers.get(subscriber.user_id, [])
            if subscriber in current:
                current.remove(subscriber)
            if not current:
                self._subscribers.pop(subscriber.user_id, None)

    def publish(self, user_ids: Iterable[int], item: dict[str, Any]) -> None:
        with self._lock:
            targets = [s for user_id in user_ids for s in self._subscribers.get(user_id, [])]
        for subscriber in targets:
            subscriber.push(item)

    def mark_read(self, channel_id: int) -> None:
        """既読は回数が多いので、チャンネルごとに一定時間分をまとめて通知する。"""
        with self._lock:
            self._pending_reads.add(channel_id)

    def take_reads(self) -> set[int]:
        with self._lock:
            pending, self._pending_reads = self._pending_reads, set()
        return pending

    def close(
        self,
        *,
        user_id: int | None = None,
        session_id: int | None = None,
        renewed_session_id: int | None = None,
    ) -> None:
        """条件に合う接続を切る。どちらも指定しなければすべて切る。

        renewed_session_idの接続には、ログアウトではなく新しいCookieでの再接続を求める。
        """
        with self._lock:
            targets = [
                s
                for current in self._subscribers.values()
                for s in current
                if (user_id is None or s.user_id == user_id)
                and (session_id is None or s.session_id == session_id)
            ]
        for subscriber in targets:
            subscriber.push(RECONNECT if subscriber.session_id == renewed_session_id else None)
