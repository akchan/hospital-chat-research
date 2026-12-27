"""チャンネル、メッセージ、リアクション、既読、SSE。"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import delete, func, literal, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased

from app import audit, views
from app.channels import (
    REACTIONS,
    add_members,
    approved_users,
    leave,
    member_ids,
    membership,
    notify,
    owned_channel,
    person,
    post_event,
    serialize,
    transfer_owner,
    visible_message,
)
from app.context import Context
from app.deps import COOKIE, Auth, Ctx, Ready, find_session
from app.hub import RECONNECT
from app.models import (
    Channel,
    Membership,
    Message,
    Reaction,
    RemovedFile,
    StoredFile,
    User,
)
from app.quota import make_room
from app.schemas import (
    ChannelBody,
    Id,
    InviteBody,
    LeaveBody,
    MemberBody,
    MessageBody,
    ReadBody,
    RenameBody,
    UserSearchBody,
    clean_line,
)
from app.storage import remove_stored

router = APIRouter(prefix="/api")

PAGE = 50
USER_PAGE = 20
HEARTBEAT = 15
# 画面では99件を超えると「99+」と表示する。何万件も放置されていても、数えるのはここまでにする
MAX_UNREAD = 100
# 表示の向きを変える文字。本文に残すと、リンクの文字列を逆順にして別のURLに見せかけられる
BIDI_CONTROLS = re.compile("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def like_pattern(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def optional_name(value: str) -> str | None:
    if not value.strip():
        return None
    try:
        return clean_line(value)
    except ValueError as error:
        raise HTTPException(400, f"チャンネル名: {error}") from error


@router.post("/users")
def search_users(body: UserSearchBody, ctx: Ctx, auth: Ready) -> dict[str, Any]:
    """招待する相手の検索。職員番号では検索できず、結果にも含めない。"""
    query = select(User).where(User.status == "approved", User.id != auth.user_id)
    for word in body.q.split():
        pattern = like_pattern(word)
        query = query.where(
            or_(
                User.display_name.like(pattern, escape="\\"),
                User.department.like(pattern, escape="\\"),
            )
        )
    with ctx.db.read() as db:
        if body.exclude_channel is not None:
            membership(db, body.exclude_channel, auth.user_id)
            query = query.where(User.id.not_in(member_ids(db, body.exclude_channel)))
        rows = list(
            db.scalars(
                query.order_by(User.department, User.display_name, User.id)
                .offset((body.page - 1) * USER_PAGE)
                .limit(USER_PAGE + 1)
            )
        )
    return {"users": [person(user) for user in rows[:USER_PAGE]], "more": len(rows) > USER_PAGE}


@router.get("/channels")
def list_channels(ctx: Ctx, auth: Ready) -> list[dict[str, Any]]:
    member = aliased(Membership)
    # 未読は自分の投稿、削除済み、参加前のものを除いて数える
    unread = (
        select(literal(1))
        .where(
            Message.channel_id == Channel.id,
            Message.id > Membership.last_read_id,
            Message.id >= Membership.visible_from,
            Message.kind == "user",
            Message.deleted_at.is_(None),
            Message.author_id != auth.user_id,
        )
        .limit(MAX_UNREAD)
        .correlate(Channel, Membership)
        .subquery()
    )
    member_count = select(func.count()).where(
        member.channel_id == Channel.id, member.left_at.is_(None)
    )
    last_at = (
        select(Message.created_at)
        .where(Message.channel_id == Channel.id)
        .order_by(Message.id.desc())
        .limit(1)
    )
    with ctx.db.read() as db:
        rows = db.execute(
            select(
                Channel.id,
                Channel.name,
                Membership.last_read_id,
                select(func.count()).select_from(unread).scalar_subquery(),
                member_count.correlate(Channel).scalar_subquery(),
                last_at.correlate(Channel).scalar_subquery(),
            )
            .join(Membership, Membership.channel_id == Channel.id)
            .where(Membership.user_id == auth.user_id, Membership.left_at.is_(None))
        ).all()
        unnamed = [channel_id for channel_id, name, *_ in rows if name is None]
        names = _first_names(db, unnamed, auth.user_id)
    result = [
        {
            "id": channel_id,
            "name": name,
            "title": name or _title(names.get(channel_id, []), members),
            "member_count": members,
            "unread": waiting,
            # 招待されてから、まだ1度も開いていない
            "is_new": last_read_id == 0,
            "last_at": at.isoformat(),
        }
        for channel_id, name, last_read_id, waiting, members, at in rows
    ]
    return sorted(result, key=lambda item: str(item["last_at"]), reverse=True)


def _first_names(db: Session, channel_ids: list[int], me: int) -> dict[int, list[str]]:
    """チャンネルごとに、自分を除いて参加の早い順に4人までの氏名。"""
    member = aliased(Membership)
    # 大人数のチャンネルで全員を読み込まないよう、チャンネルごとに件数を絞る
    first = (
        select(member.id)
        .where(member.channel_id == Channel.id, member.left_at.is_(None), member.user_id != me)
        .order_by(member.id)
        .limit(4)
        .correlate(Channel)
    )
    names: dict[int, list[str]] = {}
    for channel_id, name in db.execute(
        select(Channel.id, User.display_name)
        .select_from(Channel)
        .join(Membership, Membership.id.in_(first))
        .join(User, User.id == Membership.user_id)
        .where(Channel.id.in_(channel_ids))
        .order_by(Membership.id)
    ):
        names.setdefault(channel_id, []).append(name)
    return names


def _title(names: list[str], count: int) -> str:
    if not names:
        return "（参加者は自分だけ）"
    rest = count - 1 - len(names)
    return "、".join(names) + (f" ほか{rest}人" if rest > 0 else "")


def _check_quota(ctx: Context, auth: Auth, *, invited: int, creating: bool = False) -> None:
    """招待には承諾が要らないため、1人が他の人の一覧に加えられる量を抑える。"""
    # 導入時に管理者が部署ごとのチャンネルを用意する作業は制限しない
    if auth.is_admin:
        return
    if creating and not ctx.new_channels.allows(auth.user_id, ctx.now()):
        limit = f"チャンネルの作成は、1人につき1時間に{ctx.new_channels.limit}件までです"
    elif not ctx.invitations.allows(auth.user_id, ctx.now(), invited):
        limit = f"招待は、1人につき1時間に延べ{ctx.invitations.limit:,}人までです"
    else:
        return
    raise HTTPException(429, f"{limit}。時間をおいてやり直してください")


def _count_change(ctx: Context, auth: Auth) -> None:
    """通知を受けた参加者全員が取り直すため、1人が起こせる回数を抑える。"""
    if not ctx.channel_changes.allows(auth.user_id, ctx.now()):
        limit = f"リアクションと名前の変更は、合わせて1分間に{ctx.channel_changes.limit}回までです"
        raise HTTPException(429, f"{limit}。時間をおいてやり直してください")
    ctx.channel_changes.add(auth.user_id, ctx.now())


@router.post("/channels", status_code=201)
def create_channel(body: ChannelBody, ctx: Ctx, auth: Ready) -> dict[str, int]:
    name = optional_name(body.name)
    with ctx.db.write() as db:
        users = approved_users(db, [auth.user_id, *body.member_ids])
        invited = len(users) - 1
        _check_quota(ctx, auth, invited=invited, creating=True)
        channel = Channel(
            name=name, created_by=auth.user_id, owner_id=auth.user_id, created_at=ctx.now()
        )
        db.add(channel)
        db.flush()
        first = post_event(ctx, db, channel.id, "created", auth.user_id)
        add_members(ctx, db, channel.id, users, first.id)
        audit.record(
            db,
            ctx.now(),
            "channel.created",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"channel:{channel.id}",
            members=sorted(user.id for user in users),
        )
        # 続けて届いた作成が確認をすり抜けないよう、書き込みのロックを持つ間に数える
        ctx.new_channels.add(auth.user_id, ctx.now())
        ctx.invitations.add(auth.user_id, ctx.now(), invited)
    notify(ctx, [user.id for user in users], channel.id)
    return {"id": channel.id}


@router.get("/channels/{channel_id}")
def get_channel(channel_id: Id, ctx: Ctx, auth: Ready) -> dict[str, Any]:
    with ctx.db.read() as db:
        membership(db, channel_id, auth.user_id)
        channel = db.get_one(Channel, channel_id)
        members = list(
            db.scalars(
                select(User)
                .join(Membership, Membership.user_id == User.id)
                .where(Membership.channel_id == channel_id, Membership.left_at.is_(None))
                .order_by(User.department, User.display_name)
            )
        )
    names = [user.display_name for user in members if user.id != auth.user_id]
    return {
        "id": channel.id,
        "name": channel.name,
        "title": channel.name or _title(names[:4], len(members)),
        "owner_id": channel.owner_id,
        "members": [person(user) for user in members],
    }


@router.patch("/channels/{channel_id}")
def rename_channel(
    channel_id: Id, body: RenameBody, ctx: Ctx, auth: Ready
) -> dict[str, str | None]:
    name = optional_name(body.name)
    with ctx.db.write() as db:
        membership(db, channel_id, auth.user_id)
        channel = db.get_one(Channel, channel_id)
        if name == channel.name:
            return {"name": name}
        _count_change(ctx, auth)
        channel.name = name
        # 名前に患者情報を書いても変え直して消せるよう、履歴には名前を残さない
        post_event(ctx, db, channel_id, "renamed", auth.user_id)
        audit.record(
            db,
            ctx.now(),
            "channel.renamed",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"channel:{channel_id}",
        )
        targets = member_ids(db, channel_id)
    notify(ctx, targets, channel_id)
    return {"name": name}


@router.post("/channels/{channel_id}/invite")
def invite(channel_id: Id, body: InviteBody, ctx: Ctx, auth: Ready) -> dict[str, int]:
    with ctx.db.write() as db:
        membership(db, channel_id, auth.user_id)
        current = set(member_ids(db, channel_id))
        users = [u for u in approved_users(db, body.user_ids) if u.id not in current]
        # 何も変わらないときは、参加者に一覧などを取り直させない
        if not users:
            return {"invited": 0}
        _check_quota(ctx, auth, invited=len(users))
        for user in users:
            event = post_event(ctx, db, channel_id, "invited", auth.user_id, user.id)
            # 招待された時点以降だけを見られるようにする
            add_members(ctx, db, channel_id, [user], event.id)
            db.flush()
            audit.record(
                db,
                ctx.now(),
                "channel.invited",
                actor_id=auth.user_id,
                ip=auth.ip,
                target=f"channel:{channel_id}",
                user=user.id,
            )
        ctx.invitations.add(auth.user_id, ctx.now(), len(users))
        targets = member_ids(db, channel_id)
    notify(ctx, targets, channel_id)
    return {"invited": len(users)}


@router.post("/channels/{channel_id}/leave")
def leave_channel(
    channel_id: Id, ctx: Ctx, auth: Ready, body: LeaveBody | None = None
) -> dict[str, bool]:
    views.flush(ctx)
    with ctx.db.write() as db:
        member = membership(db, channel_id, auth.user_id)
        if body is not None and body.successor_id is not None:
            if body.successor_id == auth.user_id:
                raise HTTPException(400, "自分以外の人を選んでください")
            channel = owned_channel(db, channel_id, auth.user_id)
            transfer_owner(ctx, db, channel, body.successor_id, auth)
        leave(ctx, db, member, auth)
        views.close(ctx, db, auth.user_id, channel_id)
        audit.record(
            db,
            ctx.now(),
            "channel.left",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"channel:{channel_id}",
        )
        targets = member_ids(db, channel_id)
    notify(ctx, [*targets, auth.user_id], channel_id)
    return {"ok": True}


@router.post("/channels/{channel_id}/owner")
def change_owner(channel_id: Id, body: MemberBody, ctx: Ctx, auth: Ready) -> dict[str, bool]:
    with ctx.db.write() as db:
        channel = owned_channel(db, channel_id, auth.user_id)
        # 何も変わらないときは、参加者に一覧などを取り直させない
        if body.user_id == channel.owner_id:
            return {"ok": True}
        transfer_owner(ctx, db, channel, body.user_id, auth)
        targets = member_ids(db, channel_id)
    notify(ctx, targets, channel_id)
    return {"ok": True}


@router.post("/channels/{channel_id}/remove")
def remove_member(channel_id: Id, body: MemberBody, ctx: Ctx, auth: Ready) -> dict[str, bool]:
    views.flush(ctx)
    with ctx.db.write() as db:
        owned_channel(db, channel_id, auth.user_id)
        if body.user_id == auth.user_id:
            raise HTTPException(400, "自分が抜けるときは「退出」を使ってください")
        member = membership(db, channel_id, body.user_id)
        member.left_at = ctx.now()
        post_event(ctx, db, channel_id, "removed", auth.user_id, body.user_id)
        views.close(ctx, db, body.user_id, channel_id)
        audit.record(
            db,
            ctx.now(),
            "channel.removed",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"channel:{channel_id}",
            user=body.user_id,
        )
        targets = member_ids(db, channel_id)
    notify(ctx, [*targets, body.user_id], channel_id)
    return {"ok": True}


@router.get("/channels/{channel_id}/messages")
def list_messages(
    channel_id: Id,
    ctx: Ctx,
    auth: Ready,
    before: Id | None = None,
    after: Id | None = None,
) -> dict[str, Any]:
    with ctx.db.read() as db:
        member = membership(db, channel_id, auth.user_id)
        query = select(Message).where(
            Message.channel_id == channel_id, Message.id >= member.visible_from
        )
        if before is not None:
            query = query.where(Message.id < before)
        if after is not None:
            query = query.where(Message.id > after)
        rows = list(db.scalars(query.order_by(Message.id.desc()).limit(PAGE + 1)))
        page = rows[:PAGE]
        items = serialize(db, page, member)
    ctx.views.touch(ctx.now(), auth.user_id, channel_id, auth.ip, [m.id for m in page])
    return {"messages": items, "more": len(rows) > PAGE}


@router.post("/channels/{channel_id}/messages", status_code=201)
def post_message(channel_id: Id, body: MessageBody, ctx: Ctx, auth: Ready) -> dict[str, int]:
    text = BIDI_CONTROLS.sub("", body.body.replace("\r\n", "\n").replace("\0", "")).strip()
    if not text and not body.file_ids:
        raise HTTPException(400, "メッセージを入力してください")
    if len(set(body.file_ids)) != len(body.file_ids):
        raise HTTPException(400, "同じファイルが重複しています")
    try:
        with ctx.db.write() as db:
            membership(db, channel_id, auth.user_id)
            message = Message(
                channel_id=channel_id,
                author_id=auth.user_id,
                kind="user",
                body=text,
                client_id=body.client_id,
                created_at=ctx.now(),
            )
            db.add(message)
            db.flush()
            for file_id in body.file_ids:
                file = db.get(StoredFile, file_id)
                if (
                    file is None
                    or file.uploader_id != auth.user_id
                    or file.channel_id != channel_id
                    or file.message_id is not None
                ):
                    raise HTTPException(400, "添付できないファイルが含まれています")
                file.message_id = message.id
            audit.record(
                db,
                ctx.now(),
                "message.posted",
                actor_id=auth.user_id,
                ip=auth.ip,
                target=f"message:{message.id}",
                channel=channel_id,
                files=body.file_ids,
            )
            # アップロードの取り消しで失わないよう、投稿済みのファイルは投稿が決まってから削除する
            removed = make_room(ctx, db, auth, posting=message.id) if body.file_ids else []
            targets = member_ids(db, channel_id)
            trimmed = {i: member_ids(db, i) for i in {file.channel_id for file in removed}}
    except IntegrityError:
        # 通信が途切れて同じ投稿が再送された場合は、登録済みのものを返す
        with ctx.db.read() as db:
            existing = db.scalar(
                select(Message.id).where(
                    Message.author_id == auth.user_id,
                    Message.client_id == body.client_id,
                    Message.channel_id == channel_id,
                )
            )
        if existing is None:
            raise HTTPException(409, "投稿できませんでした") from None
        return {"id": existing}
    for file in removed:
        remove_stored(ctx.settings, file.storage_name)
    # 「posted」では新しい投稿だけを読み足すため、古い添付を削除した場合は全体を取り直させる
    notify(ctx, targets, channel_id, "channel" if trimmed.pop(channel_id, None) else "posted")
    for other, members in trimmed.items():
        notify(ctx, members, other)
    return {"id": message.id}


@router.delete("/messages/{message_id}")
def delete_message(message_id: Id, ctx: Ctx, auth: Ready) -> dict[str, bool]:
    with ctx.db.write() as db:
        message, _ = visible_message(db, message_id, auth.user_id)
        if message.author_id != auth.user_id or message.kind != "user":
            raise HTTPException(403, "自分のメッセージだけを削除できます")
        if message.deleted_at is not None:
            return {"ok": True}
        message.body = ""
        message.deleted_at = ctx.now()
        db.execute(delete(Reaction).where(Reaction.message_id == message_id))
        files = list(db.scalars(select(StoredFile).where(StoredFile.message_id == message_id)))
        for file in files:
            db.delete(file)
        # 容量の超過で削除したファイルも、名前を残さない
        db.execute(delete(RemovedFile).where(RemovedFile.message_id == message_id))
        audit.record(
            db,
            ctx.now(),
            "message.deleted",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"message:{message_id}",
            channel=message.channel_id,
            files=[file.id for file in files],
        )
        targets = member_ids(db, message.channel_id)
    for file in files:
        remove_stored(ctx.settings, file.storage_name)
    ctx.db.request_purge()
    ctx.db.purge_wal()
    notify(ctx, targets, message.channel_id)
    return {"ok": True}


@router.put("/messages/{message_id}/reactions/{kind}")
def add_reaction(message_id: Id, kind: str, ctx: Ctx, auth: Ready) -> dict[str, bool]:
    return _react(ctx, auth, message_id, kind, on=True)


@router.delete("/messages/{message_id}/reactions/{kind}")
def remove_reaction(message_id: Id, kind: str, ctx: Ctx, auth: Ready) -> dict[str, bool]:
    return _react(ctx, auth, message_id, kind, on=False)


def _react(ctx: Ctx, auth: Ready, message_id: int, kind: str, *, on: bool) -> dict[str, bool]:
    if kind not in REACTIONS:
        raise HTTPException(400, "使用できないリアクションです")
    with ctx.db.write() as db:
        message, _ = visible_message(db, message_id, auth.user_id)
        if message.kind != "user" or message.deleted_at is not None:
            raise HTTPException(400, "このメッセージにはリアクションを付けられません")
        if on and message.author_id == auth.user_id:
            raise HTTPException(400, "自分の投稿にはリアクションを付けられません")
        current = db.get(Reaction, (message_id, auth.user_id, kind))
        if on == (current is not None):
            return {"ok": True}
        _count_change(ctx, auth)
        if current is None:
            db.add(Reaction(message_id=message_id, user_id=auth.user_id, kind=kind))
        else:
            db.delete(current)
        targets = member_ids(db, message.channel_id)
    # 一覧や参加者は変わらないため、画面にはメッセージだけを取り直させる
    notify(ctx, targets, message.channel_id, "updated")
    return {"ok": True}


@router.post("/channels/{channel_id}/read")
def mark_read(channel_id: Id, body: ReadBody, ctx: Ctx, auth: Ready) -> dict[str, bool]:
    with ctx.db.write() as db:
        member = membership(db, channel_id, auth.user_id)
        latest = db.scalar(select(func.max(Message.id)).where(Message.channel_id == channel_id))
        position = min(body.message_id, latest or 0)
        if position <= member.last_read_id:
            return {"ok": True}
        member.last_read_id = position
    ctx.hub.mark_read(channel_id)
    return {"ok": True}


@router.post("/channels/{channel_id}/close")
def close_view(channel_id: Id, ctx: Ctx, auth: Ready) -> dict[str, bool]:
    views.flush(ctx)
    with ctx.db.write() as db:
        views.close(ctx, db, auth.user_id, channel_id, auth.ip)
    return {"ok": True}


@router.get("/events")
async def events(request: Request, ctx: Ctx, auth: Ready) -> StreamingResponse:
    token = request.cookies.get(COOKIE, "")
    subscriber = ctx.hub.subscribe(auth.user_id, auth.session_id)

    def still_valid() -> bool:
        with ctx.db.read() as db:
            found = find_session(ctx, db, token)
        return found is not None and found[2] == "ready"

    async def stream() -> AsyncIterator[str]:
        try:
            # 認証の確認から登録までの間に失効した場合に備える
            if not await asyncio.to_thread(still_valid):
                yield 'data: {"type": "logout"}\n\n'
                return
            yield 'data: {"type": "resync"}\n\n'
            checked = time.monotonic()
            while True:
                item: dict[str, Any] | None
                try:
                    item = await asyncio.wait_for(subscriber.queue.get(), HEARTBEAT)
                    chunk = f"data: {json.dumps(item)}\n\n"
                except TimeoutError:
                    item, chunk = {}, ": ping\n\n"
                if item is not None and time.monotonic() - checked >= HEARTBEAT:
                    checked = time.monotonic()
                    if not await asyncio.to_thread(still_valid):
                        item = None
                if item is None:
                    yield 'data: {"type": "logout"}\n\n'
                    return
                if item is RECONNECT:
                    # 応答を終えると、ブラウザが自動で接続し直す
                    return
                yield chunk
        finally:
            ctx.hub.unsubscribe(subscriber)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"X-Accel-Buffering": "no", "Cache-Control": "no-store"},
    )
