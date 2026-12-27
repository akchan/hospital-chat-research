"""管理者用の機能。参加していないチャンネルの名前や内容は返さない。"""

from __future__ import annotations

import csv
import io
import json
import unicodedata
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, Response
from sqlalchemy import ColumnElement, Select, and_, func, or_, select
from sqlalchemy.orm import Session, aliased

from app import audit, security, views
from app.channels import ensure_owners, leave, member_ids, notify
from app.context import Context
from app.deps import Admin, Auth, Ctx, end_sessions, own_session
from app.models import AuditLog, Membership, RegistrationToken, TokenBatch, User
from app.routers.chat import like_pattern
from app.schemas import (
    AdminFlagBody,
    AuditFilterBody,
    AuditListBody,
    ConfirmationBody,
    DecideBody,
    Id,
    ProfileBody,
    SuspendBody,
    TokenIssueBody,
    UserFilterBody,
    UserListBody,
)
from app.verification import reauthenticated
from app.workers import heavy_query, uses_password_hash

router = APIRouter(prefix="/api/admin")

PAGE = 50
INACTIVE = timedelta(days=90)
CSV_LIMIT = 100_000
# 全チャンネルからの退出は、syslogで1件が大きくなりすぎないように分けて記録する
LEFT_PER_RECORD = 500


def csv_response(filename: str, header: list[str], rows: Iterable[list[Any]]) -> Response:
    """Excelで文字化けしないようBOMを付け、数式として実行される値を無害化する。"""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    for row in rows:
        writer.writerow([_safe_cell(value) for value in row])
    return Response(
        buffer.getvalue().encode("utf-8-sig"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _safe_cell(value: Any) -> str:
    """Excelは先頭の空白や全角の記号も数式の始まりとして扱うことがある。"""
    text = "" if value is None else str(value)
    head = unicodedata.normalize("NFKC", text).lstrip()[:1]
    return f"'{text}" if head and head in "=+-@" else text


def _check_operator(db: Session, auth: Auth) -> None:
    """書き込みのロックを取った後に、操作者が今も利用できる管理者かを調べ直す。

    認証は別のトランザクションなので、その後に停止や権限の解除が行われているかもしれない。
    """
    own_session(db, auth)
    operator = db.get_one(User, auth.user_id)
    if operator.status != "approved" or not operator.is_admin:
        raise HTTPException(403, "管理者だけが利用できます")


# ---- 登録用トークン ----


@router.get("/token-batches")
def list_batches(ctx: Ctx, auth: Admin) -> list[dict[str, Any]]:
    used = func.count(RegistrationToken.used_on)
    with ctx.db.read() as db:
        rows = db.execute(
            select(TokenBatch, User.display_name, func.count(), used)
            .join(RegistrationToken, RegistrationToken.batch_id == TokenBatch.id)
            .join(User, User.id == TokenBatch.issued_by)
            .group_by(TokenBatch.id)
            .order_by(TokenBatch.id.desc())
            .limit(200)
        ).all()
    return [
        {
            "id": batch.id,
            "issued_at": batch.issued_at.isoformat(),
            "issued_by": issuer,
            "expires_at": batch.expires_at.isoformat(),
            "revoked": batch.revoked_at is not None,
            "expired": batch.expires_at <= ctx.now(),
            "count": count,
            "used": used_count,
        }
        for batch, issuer, count, used_count in rows
    ]


@router.post("/token-batches", status_code=201)
@uses_password_hash
def issue_tokens(body: TokenIssueBody, ctx: Ctx, auth: Admin) -> dict[str, Any]:
    tokens = [security.new_registration_token() for _ in range(body.count)]
    now = ctx.now()
    with reauthenticated(ctx, auth, body.credential) as db:
        batch = TokenBatch(
            issued_at=now, issued_by=auth.user_id, expires_at=now + ctx.settings.token_ttl
        )
        db.add(batch)
        db.flush()
        for token in tokens:
            normalized = security.normalize_registration_token(token)
            db.add(RegistrationToken(batch_id=batch.id, token_hash=security.digest(normalized)))
        audit.record(
            db,
            now,
            "token.issued",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"token_batch:{batch.id}",
            count=body.count,
        )
    return {"id": batch.id, "expires_at": batch.expires_at.isoformat(), "tokens": tokens}


@router.post("/token-batches/{batch_id}/revoke")
def revoke_batch(batch_id: Id, ctx: Ctx, auth: Admin) -> dict[str, bool]:
    with ctx.db.write() as db:
        _check_operator(db, auth)
        batch = db.get(TokenBatch, batch_id)
        if batch is None:
            raise HTTPException(404, "発行番号が見つかりません")
        if batch.revoked_at is None:
            batch.revoked_at = ctx.now()
            audit.record(
                db,
                ctx.now(),
                "token.revoked",
                actor_id=auth.user_id,
                ip=auth.ip,
                target=f"token_batch:{batch_id}",
            )
    return {"ok": True}


# ---- ユーザ ----


def _user_dict(ctx: Context, user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "login_id": user.login_id,
        "display_name": user.display_name,
        "department": user.department,
        "status": user.status,
        "is_admin": user.is_admin,
        "created_at": user.created_at.isoformat(),
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "locked": user.locked_until is not None and user.locked_until > ctx.now(),
        "totp": user.totp_secret is not None,
    }


def _user_filter(
    ctx: Context, status: str, q: str, department: str, inactive: bool
) -> Select[User]:
    query = select(User)
    if status == "registered":
        query = query.where(User.status.in_(["approved", "suspended"]))
    elif status in {"pending", "approved", "rejected", "suspended"}:
        query = query.where(User.status == status)
    else:
        raise HTTPException(400, "状態の指定が正しくありません")
    for word in q.split():
        pattern = like_pattern(word)
        query = query.where(
            or_(
                User.display_name.like(pattern, escape="\\"),
                User.department.like(pattern, escape="\\"),
                User.login_id.like(pattern, escape="\\"),
            )
        )
    if department:
        query = query.where(User.department == department)
    if inactive:
        query = query.where(
            func.coalesce(User.last_login_at, User.created_at) < ctx.now() - INACTIVE
        )
    return query


@router.post("/users")
@heavy_query
def list_users(body: UserListBody, ctx: Ctx, auth: Admin) -> dict[str, Any]:
    status, page = body.status, body.page
    query = _user_filter(ctx, status, body.q, body.department, body.inactive)
    with ctx.db.read() as db:
        total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
        rows = db.scalars(
            query.order_by(User.department, User.display_name, User.id)
            .offset((page - 1) * PAGE)
            .limit(PAGE)
        )
        users = [_user_dict(ctx, user) for user in rows]
        departments = list(
            db.scalars(
                select(User.department)
                .where(User.status == status if status != "registered" else User.id > 0)
                .distinct()
                .order_by(User.department)
            )
        )
    return {"users": users, "total": total, "page_size": PAGE, "departments": departments}


@router.post("/users.csv")
@heavy_query
def export_users(body: UserFilterBody, ctx: Ctx, auth: Admin) -> Response:
    found = _user_filter(ctx, body.status, body.q, body.department, body.inactive)
    query = found.order_by(User.login_id)
    with ctx.db.write() as db:
        rows = [_user_dict(ctx, user) for user in db.scalars(query.limit(CSV_LIMIT))]
        audit.record(
            db, ctx.now(), "users.exported", actor_id=auth.user_id, ip=auth.ip, count=len(rows)
        )
    return csv_response(
        "users.csv",
        ["職員番号", "氏名", "所属", "状態", "管理者", "登録日時(UTC)", "最終ログイン(UTC)"],
        [
            [
                row["login_id"],
                row["display_name"],
                row["department"],
                row["status"],
                "はい" if row["is_admin"] else "いいえ",
                row["created_at"],
                row["last_login_at"],
            ]
            for row in rows
        ],
    )


@router.post("/applications/decide")
def decide(body: DecideBody, ctx: Ctx, auth: Admin) -> dict[str, int]:
    ids = set(body.user_ids)
    with ctx.db.write() as db:
        _check_operator(db, auth)
        users = list(db.scalars(select(User).where(User.id.in_(ids), User.status == "pending")))
        if len(users) != len(ids):
            raise HTTPException(409, "処理済みの申請が含まれています。一覧を更新してください")
        for user in users:
            user.status = "approved" if body.approve else "rejected"
            user.decided_at = ctx.now()
            user.decided_by = auth.user_id
            if not body.approve:
                user.password_hash = ""
            end_sessions(db, user.id)
            audit.record(
                db,
                ctx.now(),
                "registration.approved" if body.approve else "registration.rejected",
                actor_id=auth.user_id,
                ip=auth.ip,
                target=f"user:{user.id}",
            )
    return {"count": len(users)}


def _change(
    ctx: Context, auth: Auth, user_id: int, action: str,
    apply: Callable[[Session, User], dict[str, Any] | None],
    credential: str | None = None, **detail: Any,
) -> None:  # fmt: skip
    """credentialを渡すと、操作者の本人確認をしてから変更する。

    applyが返した項目は、監査ログのdetailに加える。
    """
    opened = ctx.db.write() if credential is None else reauthenticated(ctx, auth, credential)
    with opened as db:
        # 本人確認をする場合は、reauthenticatedの中で調べ直している
        if credential is None:
            _check_operator(db, auth)
        user = db.get(User, user_id)
        if user is None or user.status not in {"approved", "suspended"}:
            raise HTTPException(404, "ユーザが見つかりません")
        applied = apply(db, user) or {}
        audit.record(
            db,
            ctx.now(),
            action,
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"user:{user_id}",
            **detail,
            **applied,
        )


def _keep_one_admin(db: Session, user: User) -> None:
    others = db.scalar(
        select(func.count()).where(
            User.is_admin.is_(True), User.status == "approved", User.id != user.id
        )
    )
    if user.is_admin and user.status == "approved" and not others:
        raise HTTPException(409, "最後の管理者は、停止も権限の解除もできません")


@router.post("/users/{user_id}/suspend")
@uses_password_hash
def suspend(user_id: Id, ctx: Ctx, auth: Admin, body: SuspendBody | None = None) -> dict[str, bool]:
    credential = body.credential if body else None

    def apply(db: Session, user: User) -> dict[str, Any] | None:
        _keep_one_admin(db, user)
        # 停止は権限も外すため、対象が管理者のときは、権限の解除と同じく本人確認を求める
        admin_removed = user.is_admin
        if admin_removed and credential is None:
            raise HTTPException(
                400, "管理者を停止するには本人確認が必要です。画面を読み込み直してください"
            )
        user.status = "suspended"
        # 再開は本人確認なしでできるため、権限を残さない
        user.is_admin = False
        end_sessions(db, user.id)
        channels.update(_leave_channels(ctx, db, auth, user.id))
        return {"admin_removed": True} if admin_removed else None

    channels: dict[int, list[int]] = {}
    views.flush(ctx)
    _change(ctx, auth, user_id, "user.suspended", apply, credential)
    ctx.hub.close(user_id=user_id)
    for channel_id, user_ids in channels.items():
        notify(ctx, user_ids, channel_id)
    return {"ok": True}


@router.post("/users/{user_id}/resume")
def resume(user_id: Id, ctx: Ctx, auth: Admin) -> dict[str, bool]:
    def apply(db: Session, user: User) -> None:
        if user.status != "suspended":
            raise HTTPException(409, "停止中の利用者だけを再開できます")
        user.status = "approved"
        # 停止で権限を外す前のバージョンで停止した人は、権限が残っている
        user.is_admin = False
        # 停止時に退出させる前のバージョンで停止した人は、参加したままになっている
        channels.update(ensure_owners(ctx, db, user.id, auth))

    channels: dict[int, list[int]] = {}
    _change(ctx, auth, user_id, "user.resumed", apply)
    for channel_id, user_ids in channels.items():
        notify(ctx, user_ids, channel_id)
    return {"ok": True}


@router.patch("/users/{user_id}")
def update_profile(user_id: Id, body: ProfileBody, ctx: Ctx, auth: Admin) -> dict[str, bool]:
    def apply(db: Session, user: User) -> None:
        # 投稿者や操作者の名前は今の値で表示するため、変更前の値は監査ログにだけ残る
        before.update(display_name=user.display_name, department=user.department)
        after.update(display_name=body.display_name, department=body.department)
        user.display_name = body.display_name
        user.department = body.department

    before: dict[str, str] = {}
    after: dict[str, str] = {}
    _change(ctx, auth, user_id, "user.profile_changed", apply, before=before, after=after)
    return {"ok": True}


@router.post("/users/{user_id}/admin")
@uses_password_hash
def set_admin(user_id: Id, body: AdminFlagBody, ctx: Ctx, auth: Admin) -> dict[str, bool]:
    granted = False

    def apply(db: Session, user: User) -> None:
        nonlocal granted
        if not body.is_admin:
            _keep_one_admin(db, user)
        granted = body.is_admin and not user.is_admin
        user.is_admin = body.is_admin
        if granted:
            # 付与の前に作られたCookieに、そのまま権限を持たせない
            end_sessions(db, user.id)

    action = "admin.granted" if body.is_admin else "admin.revoked"
    _change(ctx, auth, user_id, action, apply, body.credential)
    if granted:
        ctx.hub.close(user_id=user_id)
    return {"ok": True}


@router.post("/users/{user_id}/unlock")
def unlock(user_id: Id, ctx: Ctx, auth: Admin) -> dict[str, bool]:
    def apply(db: Session, user: User) -> None:
        user.locked_until = None
        user.failed_count = 0

    _change(ctx, auth, user_id, "login.unlocked", apply)
    return {"ok": True}


@router.post("/users/{user_id}/logout-all")
def logout_user(user_id: Id, ctx: Ctx, auth: Admin) -> dict[str, bool]:
    _change(ctx, auth, user_id, "logout.all", lambda db, user: end_sessions(db, user.id))
    ctx.hub.close(user_id=user_id)
    return {"ok": True}


def _reject_self(auth: Auth, user_id: int, message: str) -> None:
    if user_id == auth.user_id:
        raise HTTPException(409, message)


@router.post("/users/{user_id}/reset-password")
@uses_password_hash
def reset_password(user_id: Id, body: ConfirmationBody, ctx: Ctx, auth: Admin) -> dict[str, str]:
    _reject_self(auth, user_id, "自分のパスワードは、自分の氏名を押して開く画面で変更してください")
    password = security.new_temp_password()
    password_hash = security.hash_password(password)
    expires = ctx.now() + ctx.settings.temp_password_ttl

    def apply(db: Session, user: User) -> None:
        user.password_hash = password_hash
        user.must_change_password = True
        user.temp_password_expires_at = expires
        user.failed_count = 0
        user.locked_until = None
        end_sessions(db, user.id)

    _change(
        ctx, auth, user_id, "password.reset", apply, body.credential, confirmation=body.confirmation
    )
    ctx.hub.close(user_id=user_id)
    return {"password": password, "expires_at": expires.isoformat()}


@router.post("/users/{user_id}/reset-totp")
@uses_password_hash
def reset_totp(user_id: Id, body: ConfirmationBody, ctx: Ctx, auth: Admin) -> dict[str, bool]:
    _reject_self(
        auth,
        user_id,
        "自分の二要素認証は解除できません。他の管理者に依頼するか、"
        "サーバで復旧コマンド（recover-admin）を実行してください",
    )

    def apply(db: Session, user: User) -> None:
        user.totp_secret = None
        user.totp_last_step = 0
        end_sessions(db, user.id)

    _change(
        ctx, auth, user_id, "totp.reset", apply, body.credential, confirmation=body.confirmation
    )
    ctx.hub.close(user_id=user_id)
    return {"ok": True}


@router.get("/users/{user_id}/channel-count")
def channel_count(user_id: Id, ctx: Ctx, auth: Admin) -> dict[str, int]:
    with ctx.db.read() as db:
        count = db.scalar(
            select(func.count()).where(Membership.user_id == user_id, Membership.left_at.is_(None))
        )
    return {"count": count or 0}


@router.post("/users/{user_id}/leave-all")
def leave_all(user_id: Id, ctx: Ctx, auth: Admin) -> dict[str, int]:
    views.flush(ctx)
    with ctx.db.write() as db:
        _check_operator(db, auth)
        user = db.get(User, user_id)
        if user is None or user.status not in {"approved", "suspended"}:
            raise HTTPException(404, "ユーザが見つかりません")
        targets = _leave_channels(ctx, db, auth, user_id)
    for channel_id, user_ids in targets.items():
        notify(ctx, user_ids, channel_id)
    return {"count": len(targets)}


def _leave_channels(ctx: Context, db: Session, auth: Auth, user_id: int) -> dict[int, list[int]]:
    """参加中の全チャンネルから退出させ、チャンネルごとの通知先を返す。"""
    targets: dict[int, list[int]] = {}
    active = Membership.user_id == user_id, Membership.left_at.is_(None)
    for member in list(db.scalars(select(Membership).where(*active))):
        leave(ctx, db, member, auth)
        views.close(ctx, db, user_id, member.channel_id)
        targets[member.channel_id] = [*member_ids(db, member.channel_id), user_id]
    left = sorted(targets)
    # 参加中のチャンネルがなくても、操作したことを1件は残す
    for start in range(0, max(len(left), 1), LEFT_PER_RECORD):
        audit.record(
            db,
            ctx.now(),
            "user.left_all",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"user:{user_id}",
            channels=left[start : start + LEFT_PER_RECORD],
        )
    return targets


# ---- 監査ログ ----


def _audit_filter(
    actor: str, action: str, attention: bool, since: datetime | None, until: datetime | None
) -> ColumnElement[bool]:
    conditions: list[ColumnElement[bool]] = [AuditLog.id > 0]
    if since is not None:
        conditions.append(AuditLog.at >= _aware(since))
    if until is not None:
        conditions.append(AuditLog.at < _aware(until))
    if action:
        conditions.append(AuditLog.action == action)
    if attention:
        conditions.append(AuditLog.attention.is_(True))
    if actor:
        pattern = like_pattern(actor)
        conditions.append(
            AuditLog.actor_id.in_(
                select(User.id).where(
                    or_(
                        User.login_id == actor.lower(),
                        User.display_name.like(pattern, escape="\\"),
                    )
                )
            )
        )
    return and_(*conditions)


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise HTTPException(400, "日時にはタイムゾーンが必要です")
    try:
        return value.astimezone(UTC)
    except OverflowError as error:
        raise HTTPException(400, "日時の指定が正しくありません") from error


def _audit_rows(
    db: Session, where: ColumnElement[bool], offset: int, limit: int
) -> list[dict[str, Any]]:
    actor = aliased(User)
    rows = db.execute(
        select(AuditLog, actor.login_id, actor.display_name)
        .outerjoin(actor, actor.id == AuditLog.actor_id)
        .where(where)
        .order_by(AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return [
        {**audit.as_dict(entry), "actor_login_id": login_id, "actor_name": name}
        for entry, login_id, name in rows
    ]


def _audit_actions(db: Session) -> list[str]:
    """記録されている操作の種類。全件を調べず、索引をたどって次の種類へ飛びながら集める。"""
    found = select(func.min(AuditLog.action).label("action")).cte(recursive=True)
    following = select(func.min(AuditLog.action)).where(AuditLog.action > found.c.action)
    found = found.union_all(select(following.scalar_subquery()).where(found.c.action.is_not(None)))
    return list(db.scalars(select(found.c.action).where(found.c.action.is_not(None))))


@router.post("/audit")
@heavy_query
def list_audit(body: AuditListBody, ctx: Ctx, auth: Admin) -> dict[str, Any]:
    page = body.page
    where = _audit_filter(body.actor.strip(), body.action, body.attention, body.since, body.until)
    # 検索の間、投稿などの書き込みを待たせないよう、読み取りを先に済ませる
    with ctx.db.read() as db:
        rows = _audit_rows(db, where, (page - 1) * PAGE, PAGE + 1)
        actions = _audit_actions(db)
    with ctx.db.write() as db:
        audit.record(db, ctx.now(), "audit.viewed", actor_id=auth.user_id, ip=auth.ip, page=page)
    return {"entries": rows[:PAGE], "more": len(rows) > PAGE, "actions": actions}


@router.post("/audit.csv")
@heavy_query
def export_audit(body: AuditFilterBody, ctx: Ctx, auth: Admin) -> Response:
    actor, action, attention = body.actor, body.action, body.attention
    since, until = body.since, body.until
    where = _audit_filter(actor.strip(), action, attention, since, until)
    with ctx.db.read() as db:
        # 打ち切ったファイルは全件に見えるため、超える場合は出力しない
        rows = _audit_rows(db, where, 0, CSV_LIMIT + 1)
    if len(rows) > CSV_LIMIT:
        raise HTTPException(
            400, f"{CSV_LIMIT:,}件を超えるため、保存できません。期間を絞ってください"
        )
    filters = {
        "actor": actor.strip(),
        "action": action,
        "attention": attention,
        "since": since.isoformat() if since else None,
        "until": until.isoformat() if until else None,
    }
    with ctx.db.write() as db:
        audit.record(
            db,
            ctx.now(),
            "audit.exported",
            actor_id=auth.user_id,
            ip=auth.ip,
            count=len(rows),
            filters={key: value for key, value in filters.items() if value},
        )
    return csv_response(
        "audit.csv",
        ["番号", "日時(UTC)", "職員番号", "氏名", "操作", "対象", "接続元IP", "要確認", "詳細"],
        [
            [
                row["id"],
                row["at"],
                row["actor_login_id"],
                row["actor_name"],
                row["action"],
                row["target"],
                row["ip"],
                "はい" if row["attention"] else "",
                json.dumps(row["detail"], ensure_ascii=False),
            ]
            for row in rows
        ],
    )
