"""チャンネルの参加状態と、見られる範囲の判定。"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterable, Sequence
from itertools import accumulate
from typing import Any

from fastapi import HTTPException
from sqlalchemy import func, literal_column, select
from sqlalchemy.orm import Session

from app import audit
from app.context import Context
from app.deps import Auth
from app.models import (
    Channel,
    Membership,
    Message,
    Reaction,
    RemovedFile,
    StoredFile,
    User,
)

MAX_MEMBERS = 500
READ_COUNT_MESSAGES = 50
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


def notify(ctx: Context, user_ids: Iterable[int], channel_id: int, kind: str = "channel") -> None:
    ctx.hub.publish(user_ids, {"type": kind, "channel_id": channel_id})


def publish_reads(ctx: Context) -> None:
    """既読の人数を数え直して送る。参加者がそれぞれ取得するより、計算が1回で終わる。"""
    for channel_id in ctx.hub.take_reads():
        with ctx.db.read() as db:
            messages = [
                (row.id, row.author_id)
                for row in db.execute(
                    select(Message.id, Message.author_id)
                    .where(Message.channel_id == channel_id)
                    .order_by(Message.id.desc())
                    .limit(READ_COUNT_MESSAGES)
                )
            ]
            ranges = _read_ranges(db, channel_id)
        counts = _read_counts(ranges, messages)
        for user_id, (visible_from, _) in ranges.items():
            visible = {str(id_): n for id_, n in counts.items() if id_ >= visible_from}
            ctx.hub.publish(
                [user_id], {"type": "read", "channel_id": channel_id, "counts": visible}
            )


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


def leave(ctx: Context, db: Session, member: Membership, actor: Auth) -> None:
    """本人の退出、またはアプリの管理者による退出。"""
    member.left_at = ctx.now()
    post_event(ctx, db, member.channel_id, "left", member.user_id)
    ensure_owner(ctx, db, member.channel_id, actor)


def owned_channel(db: Session, channel_id: int, user_id: int) -> Channel:
    membership(db, channel_id, user_id)
    channel = db.get_one(Channel, channel_id)
    if channel.owner_id != user_id:
        raise HTTPException(403, "この操作はチャンネル管理者だけができます")
    return channel


def ensure_owner(ctx: Context, db: Session, channel_id: int, actor: Auth | None) -> None:
    """管理者が退出したり停止されたりしていれば、参加が最も早い人に引き継ぐ。"""
    channel = db.get_one(Channel, channel_id)
    candidates = _active_member_ids(db, channel_id)
    if candidates and channel.owner_id not in candidates:
        _set_owner(ctx, db, channel, candidates[0], actor)


def ensure_owners(
    ctx: Context, db: Session, user_id: int, actor: Auth | None
) -> dict[int, list[int]]:
    """利用の停止や再開に合わせて、参加中の全チャンネルの管理者を引き継ぐ。通知先を返す。"""
    db.flush()
    channel_ids = list(
        db.scalars(
            select(Membership.channel_id).where(
                Membership.user_id == user_id, Membership.left_at.is_(None)
            )
        )
    )
    for channel_id in channel_ids:
        ensure_owner(ctx, db, channel_id, actor)
    return {channel_id: member_ids(db, channel_id) for channel_id in channel_ids}


def transfer_owner(ctx: Context, db: Session, channel: Channel, user_id: int, actor: Auth) -> None:
    if user_id not in _active_member_ids(db, channel.id):
        raise HTTPException(400, "参加中で、利用できる人を選んでください")
    if channel.owner_id != user_id:
        _set_owner(ctx, db, channel, user_id, actor)


def _active_member_ids(db: Session, channel_id: int) -> list[int]:
    return list(
        db.scalars(
            select(Membership.user_id)
            .join(User, User.id == Membership.user_id)
            .where(
                Membership.channel_id == channel_id,
                Membership.left_at.is_(None),
                User.status == "approved",
            )
            .order_by(Membership.id)
        )
    )


def _set_owner(
    ctx: Context, db: Session, channel: Channel, user_id: int, actor: Auth | None
) -> None:
    channel.owner_id = user_id
    # アプリの管理者の操作で変わることもあるため、操作した人は表示用のデータに含めない
    post_event(ctx, db, channel.id, "owner", user_id, user_id)
    audit.record(
        db,
        ctx.now(),
        "channel.owner_changed",
        actor_id=actor.user_id if actor else None,
        ip=actor.ip if actor else None,
        target=f"channel:{channel.id}",
        user=user_id,
    )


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
    # 古い順に削除するので、削除したものを先に、記録した順で並べると元の順になる
    for removed in db.scalars(
        select(RemovedFile).where(RemovedFile.message_id.in_(ids)).order_by(literal_column("rowid"))
    ):
        files[removed.message_id].append(file_dict(removed))
    for file in db.scalars(
        select(StoredFile).where(StoredFile.message_id.in_(ids)).order_by(StoredFile.created_at)
    ):
        assert file.message_id is not None
        files[file.message_id].append(file_dict(file))

    # 誰が付けたかは返さず、人数と、自分が付けたかどうかだけを返す
    reactions: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for message_id, kind, count, mine in db.execute(
        select(
            Reaction.message_id,
            Reaction.kind,
            func.count(),
            func.max(Reaction.user_id == me.user_id),
        )
        .where(Reaction.message_id.in_(ids))
        .group_by(Reaction.message_id, Reaction.kind)
    ):
        reactions[message_id].append({"kind": kind, "count": count, "mine": bool(mine)})
    read_counts = _read_counts(
        _read_ranges(db, me.channel_id), [(m.id, m.author_id) for m in messages]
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
            "reactions": reactions[message.id],
            # 誰が読んだかは返さず、人数だけを返す
            "read_count": read_counts[message.id],
        }
        for message in messages
    ]


def _read_ranges(db: Session, channel_id: int) -> dict[int, tuple[int, int]]:
    """参加者ごとの、見られる最初のメッセージと、最後に読んだメッセージ。"""
    return {
        user_id: (visible_from, last_read)
        for user_id, visible_from, last_read in db.execute(
            select(Membership.user_id, Membership.visible_from, Membership.last_read_id).where(
                Membership.channel_id == channel_id, Membership.left_at.is_(None)
            )
        )
    }


def _read_counts(
    ranges: dict[int, tuple[int, int]], messages: Sequence[tuple[int, int]]
) -> dict[int, int]:
    """メッセージごとに、投稿者を除いて読んだ人数を数える。"""
    ids = sorted(message_id for message_id, _ in messages)
    # 参加者とメッセージの組み合わせを全て調べる代わりに、読んだ範囲の始まりと終わりだけを数える
    changes = [0] * (len(ids) + 1)
    for visible_from, last_read in ranges.values():
        start, end = bisect_left(ids, visible_from), bisect_right(ids, last_read)
        if start < end:
            changes[start] += 1
            changes[end] -= 1
    counts = dict(zip(ids, accumulate(changes), strict=False))
    for message_id, author_id in messages:
        visible_from, last_read = ranges.get(author_id, (0, -1))
        if visible_from <= message_id <= last_read:
            counts[message_id] -= 1
    return counts


def file_dict(file: StoredFile | RemovedFile) -> dict[str, Any]:
    kept = file if isinstance(file, StoredFile) else None
    preview = kept.preview_type if kept else None
    return {
        "id": file.id,
        "name": file.name,
        "size": file.size,
        "preview": preview.split("/")[0] if preview else None,
        "warning": kept.warning if kept else None,
        "removed": kept is None,
    }
