"""セッションの確認と、APIごとの利用条件。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from ipaddress import ip_address
from typing import Annotated, cast

from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import bindparam, delete, select, update
from sqlalchemy.orm import Session

from app import security
from app.context import Context
from app.models import LoginSession, User

COOKIE = "session"
TOUCH_INTERVAL = timedelta(minutes=1)


async def get_context(request: Request) -> Context:
    return cast(Context, request.app.state.context)


# スレッドの切り替えを減らすため、待ちのない判定はasyncにする
Ctx = Annotated[Context, Depends(get_context)]


async def client_ip(request: Request) -> str:
    """nginxが上書きしたヘッダーを使う。APIのポートにはnginxしか接続できない。"""
    peer = request.client.host if request.client else "unknown"
    try:
        return str(ip_address(request.headers.get("x-real-ip", "")))
    except ValueError:
        return peer


ClientIp = Annotated[str, Depends(client_ip)]


@dataclass(frozen=True)
class Auth:
    user_id: int
    session_id: int
    # 認証に使ったCookieのハッシュ
    token_hash: str
    step: str
    is_admin: bool
    ip: str


def next_step(ctx: Context, user: User, session: LoginSession) -> str:
    """ログイン後に必要な手続き。readyになるまで他の機能は使えない。"""
    if user.status == "pending":
        return "pending"
    if ctx.settings.totp_required and user.totp_secret and not session.totp_verified:
        return "totp"
    if user.must_change_password:
        return "change_password"
    if ctx.settings.totp_required and not user.totp_secret:
        return "enroll_totp"
    return "ready"


# すべてのリクエストで実行するため、組み立て済みのものを使い回す
FIND_SESSION = (
    select(LoginSession, User)
    .join(User, User.id == LoginSession.user_id)
    .where(LoginSession.token_hash == bindparam("token_hash"))
)


def find_session(ctx: Context, db: Session, token: str) -> tuple[LoginSession, User, str] | None:
    row = db.execute(FIND_SESSION, {"token_hash": security.digest(token)}).first()
    if row is None:
        return None
    session, user = row
    if user.status not in {"pending", "approved"}:
        return None
    now = ctx.now()
    age = now - session.created_at
    if age > ctx.settings.session_max or now - session.last_seen_at > ctx.settings.session_idle:
        return None
    step = next_step(ctx, user, session)
    if step == "totp" and age > ctx.settings.totp_step_max:
        return None
    if step not in {"totp", "ready"} and age > ctx.settings.setup_step_max:
        return None
    return session, user, step


def extends_session(request: Request) -> bool:
    """利用者の操作による通信かを返す。自動の通信だけでは、無操作の期限を延ばさない。"""
    path = request.url.path
    # SSEの接続の維持、画面に出た添付の読み込み、閲覧の終了の通知は、操作がなくても送られる
    if path == "/api/events" or path.endswith("/close"):
        return False
    if request.method == "GET" and path.startswith("/api/files/"):
        return False
    # 直前に操作がない画面は、このヘッダーを付ける（frontend/src/lib/api.ts）
    return request.headers.get("x-idle") != "1"


def any_session(request: Request, ctx: Ctx, ip: ClientIp) -> Auth:
    token = request.cookies.get(COOKIE)
    if not token:
        raise HTTPException(401, "ログインしてください")
    with ctx.db.read() as db:
        found = find_session(ctx, db, token)
    if found is None:
        raise HTTPException(401, "ログインしてください")
    session, user, step = found
    if extends_session(request) and ctx.now() - session.last_seen_at > TOUCH_INTERVAL:
        with ctx.db.write() as db:
            db.execute(
                update(LoginSession)
                .where(LoginSession.token_hash == session.token_hash)
                .values(last_seen_at=ctx.now())
            )
    return Auth(user.id, session.id, session.token_hash, step, user.is_admin, ip)


async def ready(auth: Annotated[Auth, Depends(any_session)]) -> Auth:
    if auth.step != "ready":
        raise HTTPException(403, "この操作はまだ利用できません")
    return auth


async def admin(auth: Annotated[Auth, Depends(ready)]) -> Auth:
    if not auth.is_admin:
        raise HTTPException(403, "管理者だけが利用できます")
    return auth


AnySession = Annotated[Auth, Depends(any_session)]
Ready = Annotated[Auth, Depends(ready)]
Admin = Annotated[Auth, Depends(admin)]


def start_session(
    ctx: Context, db: Session, user_id: int, *, totp_verified: bool = False
) -> tuple[str, LoginSession]:
    token = security.new_session_token()
    session = LoginSession(
        token_hash=security.digest(token),
        user_id=user_id,
        created_at=ctx.now(),
        last_seen_at=ctx.now(),
        totp_verified=totp_verified,
    )
    db.add(session)
    db.flush()
    return token, session


def own_session(db: Session, auth: Auth) -> LoginSession:
    """認証に使ったセッションを取り出す。認証の後に失効していれば401にする。

    番号だけで探すと、その間に別の人のセッションに置き換わっていても気付けない。
    """
    session = db.scalar(select(LoginSession).where(LoginSession.token_hash == auth.token_hash))
    if session is None or session.user_id != auth.user_id:
        raise HTTPException(401, "ログインしてください")
    return session


def rotate_session(ctx: Context, db: Session, session: LoginSession, *, totp_verified: bool) -> str:
    """権限が変わるときはIDを作り直し、以前のIDを使えなくする。"""
    user_id = session.user_id
    db.delete(session)
    db.flush()
    token, _ = start_session(ctx, db, user_id, totp_verified=totp_verified)
    return token


def end_sessions(db: Session, user_id: int) -> None:
    db.execute(delete(LoginSession).where(LoginSession.user_id == user_id))


def set_cookie(ctx: Context, response: Response, token: str) -> None:
    response.set_cookie(
        COOKIE,
        token,
        max_age=int(ctx.settings.session_max.total_seconds()),
        path="/api",
        httponly=True,
        samesite="strict",
        secure=ctx.settings.cookie_secure,
    )


def clear_cookie(ctx: Context, response: Response) -> None:
    response.delete_cookie(
        COOKIE, path="/api", httponly=True, samesite="strict", secure=ctx.settings.cookie_secure
    )
