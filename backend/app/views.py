"""チャンネルの閲覧記録。開いてから離れるまでを監査ログ1件にまとめる。"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.context import Context
from app.models import ChannelView

IDLE = timedelta(minutes=5)


def touch(
    ctx: Context, db: Session, user_id: int, channel_id: int, ip: str, ids: Sequence[int]
) -> None:
    if not ids:
        return
    now = ctx.now()
    view = db.get(ChannelView, (user_id, channel_id))
    if view is not None and now - view.last_at > IDLE:
        finish(ctx, db, view)
        view = None
    if view is None:
        db.add(
            ChannelView(
                user_id=user_id,
                channel_id=channel_id,
                ip=ip,
                opened_at=now,
                last_at=now,
                min_id=min(ids),
                max_id=max(ids),
            )
        )
        return
    view.last_at = now
    view.min_id = min(view.min_id, *ids)
    view.max_id = max(view.max_id, *ids)


def finish(ctx: Context, db: Session, view: ChannelView) -> None:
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


def close(ctx: Context, db: Session, user_id: int, channel_id: int) -> None:
    view = db.get(ChannelView, (user_id, channel_id))
    if view is not None:
        finish(ctx, db, view)


def close_idle(ctx: Context, db: Session) -> None:
    for view in db.scalars(select(ChannelView).where(ChannelView.last_at < ctx.now() - IDLE)):
        finish(ctx, db, view)
