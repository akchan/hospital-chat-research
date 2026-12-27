"""登録申請、ログイン、二要素認証、パスワードの変更。"""

from __future__ import annotations

from typing import Any

import segno
from fastapi import APIRouter, HTTPException, Response
from sqlalchemy import delete, exists, select, text
from sqlalchemy.orm import Session

from app import audit, security
from app.context import Context
from app.deps import (
    AnySession,
    Auth,
    ClientIp,
    Ctx,
    clear_cookie,
    end_sessions,
    next_step,
    own_session,
    rotate_session,
    set_cookie,
    start_session,
)
from app.models import LoginSession, RegistrationToken, TokenBatch, User
from app.schemas import CodeBody, LoginBody, PasswordBody, RegisterBody
from app.verification import match_code, user_context
from app.workers import uses_password_hash

router = APIRouter(prefix="/api")

LOGIN_FAILED = "職員番号かパスワードが正しくないか、一時的にログインできない状態です"
CODE_FAILED = "コードが正しくありません"
IP_BLOCKED = "失敗が続いたため、しばらく受け付けられません。15分ほど待ってからやり直してください"


TOO_MANY_CHECKS = "試した回数が多すぎます。15分ほど待ってからやり直してください"
# パスワードの確認まで済み、コードの入力を待つセッションを、1人につき何件まで残すか
CODE_WAITING_LIMIT = 5


def _allow_password_check(ctx: Context, key: str) -> bool:
    if ctx.password_checks.blocked(key, ctx.now()):
        return False
    ctx.password_checks.fail(key, ctx.now())
    return True


def _ip_failure(ctx: Context, ip: str, kind: str) -> None:
    throttle = ctx.login_throttle if kind == "login" else ctx.token_throttle
    if throttle.fail(ip, ctx.now()):
        with ctx.db.write() as db:
            audit.record(db, ctx.now(), "login.ip_blocked", actor_id=None, ip=ip, kind=kind)


@router.post("/register", status_code=201)
@uses_password_hash
def register(body: RegisterBody, ctx: Ctx, ip: ClientIp) -> dict[str, str]:
    if ctx.token_throttle.blocked(ip, ctx.now()):
        raise HTTPException(429, IP_BLOCKED)
    token_hash = security.digest(security.normalize_registration_token(body.token))
    with ctx.db.read() as db:
        usable = _find_token(ctx, db, token_hash) is not None
    if not usable:
        _ip_failure(ctx, ip, "registration")
        raise HTTPException(400, "登録用トークンが正しくないか、使用済みか、期限が切れています")
    # 登録済みの職員番号を何度も調べられないようにする
    if ctx.registration_conflicts.blocked(token_hash, ctx.now()):
        raise HTTPException(429, TOO_MANY_CHECKS)
    # 強さの判定は計算量が多いため、同じトークンで何度も実行させない
    if not _allow_password_check(ctx, f"token:{token_hash}"):
        raise HTTPException(429, TOO_MANY_CHECKS)
    problem = security.password_problem(
        body.password,
        body.login_id,
        body.display_name,
        (body.department, *ctx.settings.password_deny_words),
    )
    if problem:
        raise HTTPException(400, problem)
    password_hash = security.hash_password(body.password)
    with ctx.db.write() as db:
        token = _find_token(ctx, db, token_hash)
        # 同時に送られても上限を超えないよう、書き込みのロックを取った後に調べ直す。
        # ロックは最初の問い合わせで取るため、_find_tokenより後に調べる
        if ctx.registration_conflicts.blocked(token_hash, ctx.now()):
            raise HTTPException(429, TOO_MANY_CHECKS)
        if token is None:
            raise HTTPException(400, "登録用トークンが正しくないか、使用済みか、期限が切れています")
        taken = db.scalar(
            select(exists().where(User.login_id == body.login_id, User.status != "rejected"))
        )
        if taken:
            ctx.registration_conflicts.fail(token_hash, ctx.now())
            audit.record(db, ctx.now(), "registration.conflict", actor_id=None, ip=ip)
        else:
            token.used_on = ctx.now().date()
            user = User(
                login_id=body.login_id,
                display_name=body.display_name,
                department=body.department,
                password_hash=password_hash,
                status="pending",
                created_at=ctx.now(),
            )
            db.add(user)
            db.flush()
            # どのトークンが使われたかは残さない
            audit.record(
                db,
                ctx.now(),
                "registration.submitted",
                actor_id=user.id,
                ip=ip,
                target=f"user:{user.id}",
            )
    if taken:
        _ip_failure(ctx, ip, "registration")
        raise HTTPException(
            409, "この職員番号は登録済みか申請中です。心当たりがなければ管理者に連絡してください"
        )
    return {"status": "pending"}


def _find_token(ctx: Context, db: Session, token_hash: str) -> RegistrationToken | None:
    return db.scalar(
        select(RegistrationToken)
        .join(TokenBatch, TokenBatch.id == RegistrationToken.batch_id)
        .where(
            RegistrationToken.token_hash == token_hash,
            RegistrationToken.used_on.is_(None),
            TokenBatch.revoked_at.is_(None),
            TokenBatch.expires_at > ctx.now(),
        )
    )


def _reserve_attempt(ctx: Context, user_id: int, ip: str) -> bool:
    """検証の前に失敗として数えておく。同時に大量に試しても上限を超えられない。"""
    with ctx.db.write() as db:
        user = db.get_one(User, user_id)
        now = ctx.now()
        if user.locked_until is not None:
            if user.locked_until > now:
                return False
            user.locked_until = None
            user.failed_count = 0
        if user.failed_count >= ctx.settings.account_failure_limit:
            _lock(ctx, db, user, ip)
            return False
        user.failed_count += 1
        return True


def _lock(ctx: Context, db: Session, user: User, ip: str) -> None:
    user.locked_until = ctx.now() + ctx.settings.lock_duration
    user.failed_count = 0
    audit.record(db, ctx.now(), "login.locked", actor_id=user.id, ip=ip, target=f"user:{user.id}")


def _write_without_change(ctx: Context) -> None:
    """失敗回数を書き込まない場合も、同じ回数の書き込みをして、応答時間の差をなくす。

    値が変わらないUPDATEはディスクに書かれないため、DBのヘッダーを同じ値で書き直す。
    """
    with ctx.db.write() as db:
        version = db.execute(text("PRAGMA user_version")).scalar_one()
        db.execute(text(f"PRAGMA user_version = {int(version)}"))


def _attempt_failed(ctx: Context, user_id: int, ip: str, reason: str) -> None:
    with ctx.db.write() as db:
        user = db.get_one(User, user_id)
        audit.record(
            db,
            ctx.now(),
            "login.failed",
            actor_id=user_id,
            ip=ip,
            target=f"user:{user_id}",
            reason=reason,
        )
        if user.locked_until is None and user.failed_count >= ctx.settings.account_failure_limit:
            _lock(ctx, db, user, ip)
            if ctx.settings.totp_required and user.totp_secret:
                _end_unverified(db, user_id)
    _ip_failure(ctx, ip, "login")


def _trim_code_waiting(db: Session, user_id: int) -> None:
    """コードの入力待ちのセッションは、新しいものだけを残す。"""
    older = (
        select(LoginSession.id)
        .where(LoginSession.user_id == user_id, LoginSession.totp_verified.is_(False))
        .order_by(LoginSession.id.desc())
        .offset(CODE_WAITING_LIMIT)
    )
    db.execute(delete(LoginSession).where(LoginSession.id.in_(older)))


def _end_unverified(db: Session, user_id: int) -> None:
    """コードの入力待ちのログインだけを取り消す。ログイン済みのセッションには影響しない。"""
    for session in db.scalars(
        select(LoginSession).where(
            LoginSession.user_id == user_id, LoginSession.totp_verified.is_(False)
        )
    ):
        db.delete(session)


@router.post("/auth/login")
@uses_password_hash
def login(body: LoginBody, response: Response, ctx: Ctx, ip: ClientIp) -> dict[str, str]:
    if ctx.login_throttle.blocked(ip, ctx.now()):
        raise HTTPException(429, IP_BLOCKED)
    with ctx.db.read() as db:
        user = db.scalar(
            select(User).where(
                User.login_id == body.login_id.strip().lower(), User.status != "rejected"
            )
        )
    allowed = user is not None and _reserve_attempt(ctx, user.id, ip)
    if not allowed:
        _write_without_change(ctx)
    matched = security.verify_password(
        user.password_hash if user is not None and allowed else None, body.password
    )
    if user is None:
        with ctx.db.write() as db:
            # IDの欄にパスワードを入力する誤りがあるため、入力値は記録しない
            audit.record(db, ctx.now(), "login.failed", actor_id=None, ip=ip, reason="unknown_id")
        _ip_failure(ctx, ip, "login")
        raise HTTPException(401, LOGIN_FAILED)
    if not allowed or not matched:
        _attempt_failed(ctx, user.id, ip, "password" if allowed else "locked")
        raise HTTPException(401, LOGIN_FAILED)

    failure: str | None = None
    with ctx.db.write() as db:
        current = db.get_one(User, user.id)
        now = ctx.now()
        if current.status not in {"pending", "approved"}:
            failure = "status"
        elif current.temp_password_expires_at and current.temp_password_expires_at <= now:
            failure = "temp_password_expired"
        elif current.locked_until or current.password_hash != user.password_hash:
            failure = "changed"
        else:
            token, session = start_session(ctx, db, current.id)
            step = next_step(ctx, current, session)
            if step == "totp":
                # 予約した1回分だけ戻す。0に戻すのはコードの確認が済んでから
                current.failed_count = max(0, current.failed_count - 1)
                _trim_code_waiting(db, current.id)
                # パスワードが当たったことは、コードの入力まで進まなくても残す
                audit.record(
                    db,
                    now,
                    "login.password_accepted",
                    actor_id=current.id,
                    ip=ip,
                    target=f"user:{current.id}",
                )
            else:
                _login_succeeded(ctx, db, current, ip)
    if failure is not None:
        _attempt_failed(ctx, user.id, ip, failure)
        raise HTTPException(401, LOGIN_FAILED)
    set_cookie(ctx, response, token)
    return {"step": step}


def _login_succeeded(ctx: Context, db: Session, user: User, ip: str) -> None:
    user.failed_count = 0
    user.locked_until = None
    user.last_login_at = ctx.now()
    audit.record(
        db, ctx.now(), "login.succeeded", actor_id=user.id, ip=ip, target=f"user:{user.id}"
    )


@router.post("/auth/totp")
def verify_totp(body: CodeBody, response: Response, ctx: Ctx, auth: AnySession) -> dict[str, str]:
    if auth.step != "totp":
        raise HTTPException(403, "この操作はまだ利用できません")
    if ctx.login_throttle.blocked(auth.ip, ctx.now()):
        raise HTTPException(429, IP_BLOCKED)
    if not _reserve_attempt(ctx, auth.user_id, auth.ip):
        raise HTTPException(401, LOGIN_FAILED)
    token: str | None = None
    with ctx.db.write() as db:
        session = own_session(db, auth)
        user = db.get_one(User, auth.user_id)
        step = match_code(ctx, user, body.code)
        if step is not None:
            user.totp_last_step = step
            token = rotate_session(ctx, db, session, totp_verified=True)
            _login_succeeded(ctx, db, user, auth.ip)
            must_change = user.must_change_password
    if token is None:
        _attempt_failed(ctx, auth.user_id, auth.ip, "totp")
        raise HTTPException(400, CODE_FAILED)
    set_cookie(ctx, response, token)
    return {"step": "change_password" if must_change else "ready"}


@router.post("/auth/totp/setup")
def setup_totp(ctx: Ctx, auth: AnySession) -> dict[str, str]:
    if auth.step != "enroll_totp":
        raise HTTPException(403, "この操作はまだ利用できません")
    with ctx.db.write() as db:
        user = db.get_one(User, auth.user_id)
        session = own_session(db, auth)
        if session.totp_pending:
            # 画面を開き直しても、認証アプリに登録済みのキーを使えるようにする
            secret = ctx.box.decrypt(session.totp_pending, f"pending:{session.id}")
        else:
            secret = security.new_totp_secret()
            session.totp_pending = ctx.box.encrypt(secret, f"pending:{session.id}")
    uri = security.totp_uri(secret, user.login_id)
    qr = segno.make(uri, error="m").svg_data_uri(scale=5, border=4, light="#fff")
    return {"secret": secret, "uri": uri, "qr": qr}


@router.post("/auth/totp/activate")
def activate_totp(body: CodeBody, response: Response, ctx: Ctx, auth: AnySession) -> dict[str, str]:
    if auth.step != "enroll_totp":
        raise HTTPException(403, "この操作はまだ利用できません")
    with ctx.db.write() as db:
        user = db.get_one(User, auth.user_id)
        session = own_session(db, auth)
        if user.totp_secret or not session.totp_pending:
            raise HTTPException(409, "登録をやり直してください")
        secret = ctx.box.decrypt(session.totp_pending, f"pending:{session.id}")
        step = security.match_totp(secret, body.code.strip(), ctx.now().timestamp(), 0)
        if step is None:
            raise HTTPException(400, CODE_FAILED)
        user.totp_secret = ctx.box.encrypt(secret, user_context(user.id))
        user.totp_last_step = step
        # 登録前から残っている他のログインは使えなくする
        others = LoginSession.user_id == user.id, LoginSession.id != session.id
        for other in db.scalars(select(LoginSession).where(*others)):
            db.delete(other)
        token = rotate_session(ctx, db, session, totp_verified=True)
        audit.record(
            db,
            ctx.now(),
            "totp.enrolled",
            actor_id=user.id,
            ip=auth.ip,
            target=f"user:{user.id}",
        )
    set_cookie(ctx, response, token)
    return {"step": "ready"}


def _check_change_blocked(ctx: Context, key: str) -> None:
    if ctx.password_change_throttle.blocked(key, ctx.now()):
        raise HTTPException(429, "失敗が続いたため、しばらく変更できません")


def _settle_password_check(ctx: Context, auth: Auth, key: str, matched: bool) -> None:
    """現在のパスワードの照合結果を確定する。誤りは数えて記録する。"""
    with ctx.db.write() as db:
        # 同時に大量に試しても上限を超えないよう、書き込みのロックを取った後に調べ直す。
        # 上限に達していれば、当たっていても結果を返さない。
        # ロックは最初の問い合わせで取るため、own_sessionより後に調べる
        own_session(db, auth)
        _check_change_blocked(ctx, key)
        if matched:
            return
        now = ctx.now()
        target = f"user:{auth.user_id}"
        audit.record(
            db,
            now,
            "login.failed",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=target,
            reason="password_change",
        )
        if ctx.password_change_throttle.fail(key, now):
            audit.record(
                db,
                now,
                "password.change_blocked",
                actor_id=auth.user_id,
                ip=auth.ip,
                target=target,
            )
    # 接続元の失敗回数はロックの外で数える。_ip_failureが別の書き込みをするため
    _ip_failure(ctx, auth.ip, "login")


@router.post("/auth/password")
@uses_password_hash
def change_password(
    body: PasswordBody, response: Response, ctx: Ctx, auth: AnySession
) -> dict[str, str]:
    if auth.step not in {"change_password", "ready"}:
        raise HTTPException(403, "この操作はまだ利用できません")
    if not _allow_password_check(ctx, f"user:{auth.user_id}"):
        raise HTTPException(429, TOO_MANY_CHECKS)
    # ログインの失敗とは分けて数える。職員番号を知る人がログインにわざと失敗しても、
    # ログイン済みの本人はパスワードを変更できる
    key = str(auth.user_id)
    _check_change_blocked(ctx, key)
    with ctx.db.read() as db:
        user = db.get_one(User, auth.user_id)
    matched = security.verify_password(user.password_hash, body.current_password)
    _settle_password_check(ctx, auth, key, matched)
    if not matched:
        raise HTTPException(400, "現在のパスワードが正しくありません")
    if body.new_password == body.current_password:
        problem: str | None = "現在と異なるパスワードにしてください"
    else:
        problem = security.password_problem(
            body.new_password,
            user.login_id,
            user.display_name,
            (user.department, *ctx.settings.password_deny_words),
        )
    if problem:
        raise HTTPException(400, problem)
    new_hash = security.hash_password(body.new_password)
    with ctx.db.write() as db:
        current = db.get_one(User, auth.user_id)
        if current.password_hash != user.password_hash:
            raise HTTPException(409, "パスワードが変更されています。ログインし直してください")
        verified = own_session(db, auth).totp_verified
        current.password_hash = new_hash
        current.must_change_password = False
        current.temp_password_expires_at = None
        end_sessions(db, current.id)
        token, fresh = start_session(ctx, db, current.id, totp_verified=verified)
        step = next_step(ctx, current, fresh)
        audit.record(
            db,
            ctx.now(),
            "password.changed",
            actor_id=current.id,
            ip=auth.ip,
            target=f"user:{current.id}",
        )
    ctx.hub.close(user_id=auth.user_id, renewed_session_id=auth.session_id)
    set_cookie(ctx, response, token)
    return {"step": step}


@router.post("/auth/logout")
def logout(response: Response, ctx: Ctx, auth: AnySession) -> dict[str, str]:
    with ctx.db.write() as db:
        db.execute(delete(LoginSession).where(LoginSession.token_hash == auth.token_hash))
        audit.record(db, ctx.now(), "logout", actor_id=auth.user_id, ip=auth.ip)
    ctx.hub.close(session_id=auth.session_id)
    clear_cookie(ctx, response)
    return {"step": "login"}


@router.post("/auth/logout-all")
def logout_all(response: Response, ctx: Ctx, auth: AnySession) -> dict[str, str]:
    if auth.step != "ready":
        raise HTTPException(403, "この操作はまだ利用できません")
    with ctx.db.write() as db:
        end_sessions(db, auth.user_id)
        audit.record(
            db,
            ctx.now(),
            "logout.all",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"user:{auth.user_id}",
        )
    ctx.hub.close(user_id=auth.user_id)
    clear_cookie(ctx, response)
    return {"step": "login"}


@router.get("/me")
def me(ctx: Ctx, auth: AnySession) -> dict[str, Any]:
    with ctx.db.read() as db:
        user = db.get_one(User, auth.user_id)
        waiting = auth.is_admin and db.scalar(select(exists().where(User.status == "pending")))
    return {
        "step": auth.step,
        "id": user.id,
        "login_id": user.login_id,
        "display_name": user.display_name,
        "department": user.department,
        "is_admin": user.is_admin and auth.step == "ready",
        "has_applications": bool(waiting) and auth.step == "ready",
        # 管理者の重要な操作で、本人確認のために入力するもの
        "reauth": "code" if ctx.settings.totp_required else "password",
    }
