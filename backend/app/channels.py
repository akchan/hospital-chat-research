"""チャンネルの参加状態と、見られる範囲の判定。"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.context import Context
from app.models import Membership, Message, Reaction, StoredFile, User

MAX_MEMBERS = 500
REACTIONS = {"like", "heart", "eyes", "pray", "tada"}
NOT_FOUND = "見つからないか、見る権限がありません"


def membership(db: Session, channel_id: int, user_id: int) -> Membership:
    """参加中でなければ、チャンネルの有無も分からないように404を返す。"""
    found = db.scalar(
        select(Membership).where(
            Membership.channel_id == channel_id,
            Membership.user_id == user_id,
            Membership.left_at.is_(None),
        )
    )
    if found is None:
        raise HTTPException(404, NOT_FOUND)
    return found


def visible_message(db: Session, message_id: int, user_id: int) -> tuple[Message, Membership]:
    message = db.get(Message, message_id)
    if message is None:
        raise HTTPException(404, NOT_FOUND)
    member = membership(db, message.channel_id, user_id)
    if message.id < member.visible_from:
        raise HTTPException(404, NOT_FOUND)
    return message, member


def member_ids(db: Session, channel_id: int) -> list[int]:
    return list(
        db.scalars(
            select(Membership.user_id).where(
                Membership.channel_id == channel_id, Membership.left_at.is_(None)
            )
        )
    )


def notify(ctx: Context, user_ids: Iterable[int], channel_id: int) -> None:
    ctx.hub.publish(user_ids, {"type": "channel", "channel_id": channel_id})


def approved_users(db: Session, user_ids: Sequence[int]) -> list[User]:
    wanted = set(user_ids)
    users = list(db.scalars(select(User).where(User.id.in_(wanted), User.status == "approved")))
    if len(users) != len(wanted):
        raise HTTPException(400, "招待できないユーザが含まれています")
    return users


def add_members(
    ctx: Context, db: Session, channel_id: int, users: Sequence[User], visible_from: int
) -> None:
    current = len(member_ids(db, channel_id))
    if current + len(users) > MAX_MEMBERS:
        raise HTTPException(400, f"チャンネルに参加できるのは{MAX_MEMBERS}人までです")
    for user in users:
        db.add(
            Membership(
                channel_id=channel_id,
                user_id=user.id,
                joined_at=ctx.now(),
                visible_from=visible_from,
                last_read_id=0,
            )
        )


def post_event(
    ctx: Context,
    db: Session,
    channel_id: int,
    kind: str,
    author_id: int,
    target_id: int | None = None,
    body: str = "",
) -> Message:
    message = Message(
        channel_id=channel_id,
        author_id=author_id,
        kind=kind,
        body=body,
        target_id=target_id,
        created_at=ctx.now(),
    )
    db.add(message)
    db.flush()
    return message


def leave(ctx: Context, db: Session, member: Membership) -> None:
    member.left_at = ctx.now()
    post_event(ctx, db, member.channel_id, "left", member.user_id)


def person(user: User) -> dict[str, Any]:
    """他のユーザに見せる項目。職員番号は含めない。"""
    return {
        "id": user.id,
        "name": user.display_name,
        "department": user.department,
        "active": user.status == "approved",
    }


def serialize(db: Session, messages: Sequence[Message], me: Membership) -> list[dict[str, Any]]:
    if not messages:
        return []
    ids = [message.id for message in messages]
    user_ids = {m.author_id for m in messages} | {m.target_id for m in messages if m.target_id}
    users = {u.id: person(u) for u in db.scalars(select(User).where(User.id.in_(user_ids)))}

    files: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for file in db.scalars(
        select(StoredFile).where(StoredFile.message_id.in_(ids)).order_by(StoredFile.created_at)
    ):
        assert file.message_id is not None
        files[file.message_id].append(file_dict(file))

    counts: dict[int, dict[str, int]] = defaultdict(dict)
    for message_id, kind, count in db.execute(
        select(Reaction.message_id, Reaction.kind, func.count())
        .where(Reaction.message_id.in_(ids))
        .group_by(Reaction.message_id, Reaction.kind)
    ):
        counts[message_id][kind] = count
    mine = set(
        db.execute(
            select(Reaction.message_id, Reaction.kind).where(
                Reaction.message_id.in_(ids), Reaction.user_id == me.user_id
            )
        )
    )
    readers = list(
        db.execute(
            select(Membership.user_id, Membership.visible_from, Membership.last_read_id).where(
                Membership.channel_id == me.channel_id, Membership.left_at.is_(None)
            )
        )
    )
    return [
        {
            "id": message.id,
            "kind": message.kind,
            "author": users[message.author_id],
            "target": users[message.target_id] if message.target_id else None,
            "body": message.body,
            "created_at": message.created_at.isoformat(),
            "deleted": message.deleted_at is not None,
            "mine": message.author_id == me.user_id,
            "files": files[message.id],
            "reactions": [
                {"kind": kind, "count": count, "mine": (message.id, kind) in mine}
                for kind, count in counts[message.id].items()
            ],
            # 誰が読んだかは返さず、人数だけを返す
            "read_count": sum(
                1
                for user_id, visible_from, last_read in readers
                if user_id != message.author_id and visible_from <= message.id <= last_read
            ),
        }
        for message in messages
    ]


def file_dict(file: StoredFile) -> dict[str, Any]:
    return {
        "id": file.id,
        "name": file.name,
        "size": file.size,
        "preview": file.preview_type.split("/")[0] if file.preview_type else None,
        "warning": file.warning,
    }
