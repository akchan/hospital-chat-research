"""DBのテーブル定義。"""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Date,
    DateTime,
    Dialect,
    ForeignKey,
    Index,
    String,
    Text,
    TypeDecorator,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class UtcDateTime(TypeDecorator[datetime]):
    """UTCで保存し、タイムゾーン付きで返す。"""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("タイムゾーンのない日時は保存できません")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        return None if value is None else value.replace(tzinfo=UTC)


class Base(DeclarativeBase):
    type_annotation_map = {  # noqa: RUF012
        datetime: UtcDateTime,
        date: Date,
        dict[str, Any]: JSON,
    }


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        # 却下した申請は記録として残し、同じIDで再申請できるようにする
        Index(
            "uq_users_login_id",
            "login_id",
            unique=True,
            sqlite_where=text("status != 'rejected'"),
        ),
        Index("ix_users_status_department", "status", "department"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    login_id: Mapped[str] = mapped_column(String(32))
    display_name: Mapped[str] = mapped_column(String(50))
    department: Mapped[str] = mapped_column(String(50))
    password_hash: Mapped[str] = mapped_column(String(255))
    # pending / approved / rejected / suspended
    status: Mapped[str] = mapped_column(String(16))
    is_admin: Mapped[bool] = mapped_column(default=False)
    must_change_password: Mapped[bool] = mapped_column(default=False)
    temp_password_expires_at: Mapped[datetime | None]
    totp_secret: Mapped[str | None] = mapped_column(String(255))
    totp_last_step: Mapped[int] = mapped_column(default=0)
    failed_count: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None]
    created_at: Mapped[datetime]
    decided_at: Mapped[datetime | None]
    decided_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    last_login_at: Mapped[datetime | None]


class LoginSession(Base):
    __tablename__ = "sessions"
    # 終わったセッションの番号を、別の人のセッションに割り当てない
    __table_args__ = {"sqlite_autoincrement": True}  # noqa: RUF012

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    totp_verified: Mapped[bool] = mapped_column(default=False)
    # 登録が終わるまでの仮の秘密鍵
    totp_pending: Mapped[str | None] = mapped_column(String(255))


class TokenBatch(Base):
    __tablename__ = "token_batches"

    id: Mapped[int] = mapped_column(primary_key=True)
    issued_at: Mapped[datetime]
    issued_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]


class RegistrationToken(Base):
    """登録用トークン。どの申請に使われたかは意図的に記録しない。"""

    __tablename__ = "registration_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    batch_id: Mapped[int] = mapped_column(ForeignKey("token_batches.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    # 申請の日時と突き合わせられないよう、日付だけを残す
    used_on: Mapped[date | None]


class Channel(Base):
    __tablename__ = "channels"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str | None] = mapped_column(String(50))
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime]
    # チャンネル管理者。利用できる参加者がいる間は、必ずその中の1人になる
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))


class Membership(Base):
    """チャンネルへの参加。再参加すると新しい行になる。"""

    __tablename__ = "memberships"
    __table_args__ = (
        Index(
            "uq_memberships_active",
            "channel_id",
            "user_id",
            unique=True,
            sqlite_where=text("left_at IS NULL"),
        ),
        Index("ix_memberships_user", "user_id", "left_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("channels.id"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    joined_at: Mapped[datetime]
    left_at: Mapped[datetime | None]
    # このID以降のメッセージだけを見られる
    visible_from: Mapped[int]
    last_read_id: Mapped[int] = mapped_column(default=0)


class Message(Base):
    __tablename__ = "messages"
    __table_args__ = (
        Index("ix_messages_channel", "channel_id", "id"),
        Index("uq_messages_client_id", "author_id", "client_id", unique=True),
        # 削除後もIDを再利用しない（閲覧範囲をIDで判定するため）
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("channels.id"))
    author_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    # user / created / invited / left / removed / owner / renamed
    kind: Mapped[str] = mapped_column(String(16))
    body: Mapped[str] = mapped_column(Text, default="")
    target_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    client_id: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime]
    deleted_at: Mapped[datetime | None]


class Reaction(Base):
    __tablename__ = "reactions"

    message_id: Mapped[int] = mapped_column(ForeignKey("messages.id"), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(8), primary_key=True)


class StoredFile(Base):
    __tablename__ = "files"
    __table_args__ = (Index("ix_files_uploader", "uploader_id", "message_id"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    storage_name: Mapped[str] = mapped_column(String(64), unique=True)
    uploader_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    channel_id: Mapped[int] = mapped_column(ForeignKey("channels.id"))
    message_id: Mapped[int | None] = mapped_column(ForeignKey("messages.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    size: Mapped[int]
    # 内容のSHA-256。バックアップと復元で照合する。この列がなかったころのファイルは値がない
    sha256: Mapped[str | None] = mapped_column(String(64))
    # 検証に通った画像・音声だけが値を持つ
    preview_type: Mapped[str | None] = mapped_column(String(32))
    # executable / macro / unscannable
    warning: Mapped[str | None] = mapped_column(String(16))
    created_at: Mapped[datetime]


class RemovedFile(Base):
    """保存容量の上限を超えて削除した添付ファイル。画面に表示する名前と大きさだけを残す。"""

    __tablename__ = "removed_files"

    # 元のファイルのID
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    message_id: Mapped[int] = mapped_column(ForeignKey("messages.id"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    size: Mapped[int]
    removed_at: Mapped[datetime]


class ChannelView(Base):
    """閲覧中のチャンネル。終わった時点で監査ログに1件として追加する。"""

    __tablename__ = "channel_views"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("channels.id"), primary_key=True)
    # 同じ人が別の端末から見た場合は、別の閲覧として記録する
    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    opened_at: Mapped[datetime]
    last_at: Mapped[datetime]
    min_id: Mapped[int]
    max_id: Mapped[int]


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_at", "at"),
        Index("ix_audit_actor", "actor_id", "at"),
        Index("ix_audit_action", "action", "at"),
        # 「要確認」はごく一部なので、その行だけを索引に入れる
        Index("ix_audit_attention", "id", sqlite_where=text("attention IS 1")),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime]
    actor_id: Mapped[int | None]
    action: Mapped[str] = mapped_column(String(40))
    target: Mapped[str | None] = mapped_column(String(80))
    ip: Mapped[str | None] = mapped_column(String(45))
    detail: Mapped[dict[str, Any]]
    attention: Mapped[bool] = mapped_column(default=False)


class SyslogState(Base):
    __tablename__ = "syslog_state"

    id: Mapped[int] = mapped_column(primary_key=True)
    last_sent_id: Mapped[int]


# 監査ログは追加だけを許す
AUDIT_TRIGGERS = (
    "CREATE TRIGGER audit_logs_no_update BEFORE UPDATE ON audit_logs "
    "BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END",
    "CREATE TRIGGER audit_logs_no_delete BEFORE DELETE ON audit_logs "
    "BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END",
)
