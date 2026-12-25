"""チャンネルの閲覧記録。開いてから離れるまでを監査ログ1件にまとめる。

閲覧のたびにDBへ書き込むと負荷が高いため、数秒分をメモリにためてからまとめて書く。
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import Lock
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.models import ChannelView

if TYPE_CHECKING:
    from app.context import Context

IDLE = timedelta(minutes=5)
FLUSH_INTERVAL = 5.0

# ユーザ、チャンネル、接続元IP
type Key = tuple[int, int, str]


@dataclass
class Pending:
    opened_at: datetime
    last_at: datetime
    min_id: int
    max_id: int


class ViewBuffer:
    def __init__(self) -> None:
        self._pending: dict[Key, Pending] = {}
        self._lock = Lock()

    def touch(
        self, now: datetime, user_id: int, channel_id: int, ip: str, ids: Sequence[int]
    ) -> None:
        if not ids:
            return
        with self._lock:
            view = self._pending.get((user_id, channel_id, ip))
            if view is None:
                self._pending[(user_id, channel_id, ip)] = Pending(now, now, min(ids), max(ids))
            else:
                view.last_at = now
                view.min_id = min(view.min_id, *ids)
                view.max_id = max(view.max_id, *ids)

    def take(self) -> dict[Key, Pending]:
        with self._lock:
            taken, self._pending = self._pending, {}
            return taken


def _store(ctx: Context, db: Session, pending: dict[Key, Pending]) -> None:
    for key, new in pending.items():
        user_id, channel_id, ip = key
        view = db.get(ChannelView, key)
        if view is not None and new.opened_at - view.last_at > IDLE:
            _finish(ctx, db, view)
            view = None
        if view is None:
            db.add(
                ChannelView(
                    user_id=user_id,
                    channel_id=channel_id,
                    ip=ip,
                    opened_at=new.opened_at,
                    last_at=new.last_at,
                    min_id=new.min_id,
                    max_id=new.max_id,
                )
            )
        else:
            view.last_at = new.last_at
            view.min_id = min(view.min_id, new.min_id)
            view.max_id = max(view.max_id, new.max_id)
    db.flush()


def _finish(ctx: Context, db: Session, view: ChannelView) -> None:
    audit.record(
        db,
        ctx.now(),
        "channel.viewed",
        actor_id=view.user_id,
        ip=view.ip,
        target=f"channel:{view.channel_id}",
        opened_at=view.opened_at.isoformat(),
        last_at=view.last_at.isoformat(),
        first_message=view.min_id,
        last_message=view.max_id,
    )
    db.delete(view)
    db.flush()


def close(ctx: Context, db: Session, user_id: int, channel_id: int, ip: str | None = None) -> None:
    """閲覧を終える。接続元を指定しなければ、すべての端末の分を終える。"""
    _store(ctx, db, ctx.views.take())
    query = select(ChannelView).where(
        ChannelView.user_id == user_id, ChannelView.channel_id == channel_id
    )
    if ip is not None:
        query = query.where(ChannelView.ip == ip)
    for view in db.scalars(query):
        _finish(ctx, db, view)


def flush(ctx: Context) -> None:
    pending = ctx.views.take()
    if pending:
        with ctx.db.write() as db:
            _store(ctx, db, pending)


def close_idle(ctx: Context, db: Session) -> None:
    _store(ctx, db, ctx.views.take())
    for view in db.scalars(select(ChannelView).where(ChannelView.last_at < ctx.now() - IDLE)):
        _finish(ctx, db, view)
