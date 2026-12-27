"""利用者ごとの添付ファイルの保存容量。超える分は古いものから削除する。"""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.context import Context
from app.deps import Auth
from app.models import Membership, RemovedFile, StoredFile


def make_room(
    ctx: Context, db: Session, auth: Auth, *, adding: int = 0, posting: int | None = None
) -> list[StoredFile]:
    """本人のファイルが上限を超える分を削除し、削除したものを返す。実体はコミット後に削除する。

    postingに投稿中のメッセージIDを指定すると、投稿済みのファイルを対象にする。
    この投稿の添付は削除しない。指定しなければ、未投稿のファイルを対象にする。
    addingは、これから追加する大きさ。
    """
    posted = posting is not None
    owned = [
        StoredFile.uploader_id == auth.user_id,
        StoredFile.message_id.is_not(None) if posted else StoredFile.message_id.is_(None),
    ]
    total = db.scalar(select(func.sum(StoredFile.size)).where(*owned)) or 0
    excess = total + adding - ctx.settings.storage_bytes_per_user
    if excess <= 0:
        return []
    query = select(StoredFile).where(*owned).order_by(StoredFile.message_id, StoredFile.created_at)
    if posting is not None:
        query = query.where(StoredFile.message_id != posting)
    removed: list[StoredFile] = []
    for file in list(db.scalars(query)):
        if excess <= 0:
            break
        # 投稿済みの場合は、何が削除されたかを画面に表示できるように残す
        if file.message_id is not None:
            db.add(
                RemovedFile(
                    id=file.id,
                    message_id=file.message_id,
                    name=file.name,
                    size=file.size,
                    removed_at=ctx.now(),
                )
            )
        db.delete(file)
        # 退出などで本人が見られない投稿の添付は、直接は削除できないため、「要確認」にする
        no_access = file.message_id is not None and not _can_view(
            db, auth.user_id, file.channel_id, file.message_id
        )
        audit.record(
            db,
            ctx.now(),
            "file.removed_over_quota",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"file:{file.id}",
            channel=file.channel_id,
            posted=posted,
            attention=no_access,
            **({"no_access": True} if no_access else {}),
        )
        removed.append(file)
        excess -= file.size
    return removed


def _can_view(db: Session, user_id: int, channel_id: int, message_id: int) -> bool:
    """投稿済みのファイルを、本人が今も見られるか。"""
    visible_from = db.scalar(
        select(Membership.visible_from).where(
            Membership.channel_id == channel_id,
            Membership.user_id == user_id,
            Membership.left_at.is_(None),
        )
    )
    return visible_from is not None and message_id >= visible_from
