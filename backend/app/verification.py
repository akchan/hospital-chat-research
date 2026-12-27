"""認証アプリのコードの照合と、管理者が重要な操作をするときの本人確認。"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app import audit, security
from app.context import Context
from app.deps import Auth, end_sessions, own_session
from app.models import User

BLOCKED = (
    "本人確認の失敗が続いたため、しばらく受け付けられません。15分ほど待ってからやり直してください"
)
CODE_FAILED = (
    "コードが正しくないか、使用済みです。"
    "認証アプリに次のコードが表示されるのを待って、入力し直してください"
)
PASSWORD_FAILED = "あなたのパスワードが正しくありません"  # noqa: S105


def user_context(user_id: int) -> str:
    return f"totp:{user_id}"


def match_code(ctx: Context, user: User, code: str) -> int | None:
    """登録済みの認証アプリのコードと照合し、一致した時間枠の番号を返す。"""
    if not user.totp_secret:
        return None
    secret = ctx.box.decrypt(user.totp_secret, user_context(user.id))
    return security.match_totp(secret, code.strip(), ctx.now().timestamp(), user.totp_last_step)


@contextmanager
def reauthenticated(ctx: Context, auth: Auth, credential: str) -> Iterator[Session]:
    """操作者本人を確認し、コードを使用済みにするのと同じトランザクションで操作を行わせる。

    操作が失敗したときは操作だけを取り消し、コードは使用済みにする。
    失敗の回数はログインの失敗と分けて数える。職員番号を知る人がログインにわざと失敗しても、
    ログイン済みの管理者の操作は妨げられない。
    1日の失敗が上限に達したら、その管理者のセッションをすべて終了する。
    """
    by_code = ctx.settings.totp_required
    accepted = False
    ended = False
    step: int | None = None
    _check_blocked(ctx, auth)
    if not by_code:
        with ctx.db.read() as db:
            password_hash = db.get_one(User, auth.user_id).password_hash
        # この後にパスワードが変わった場合は、セッションも終わるためown_sessionで401になる
        accepted = security.verify_password(password_hash, credential)
    try:
        with ctx.db.write() as db:
            own_session(db, auth)
            # 書き込みのロックを取った後に調べ直すので、同時に大量に試しても上限を超えない
            _check_blocked(ctx, auth)
            user = db.get_one(User, auth.user_id)
            # 認証の後に、他の管理者が権限を解除しているかもしれない
            if not user.is_admin:
                raise HTTPException(403, "管理者だけが利用できます")
            if by_code:
                step = match_code(ctx, user, credential)
                accepted = step is not None
            if accepted:
                user.totp_last_step = step or user.totp_last_step
                yield db
            else:
                ended = _record_failure(ctx, db, auth)
    except Exception:
        if step is not None:
            with ctx.db.write() as db:
                user = db.get_one(User, auth.user_id)
                user.totp_last_step = max(user.totp_last_step, step)
        raise
    if ended:
        ctx.hub.close(user_id=auth.user_id)
    if not accepted:
        raise HTTPException(400, CODE_FAILED if by_code else PASSWORD_FAILED)


def _check_blocked(ctx: Context, auth: Auth) -> None:
    if ctx.reauth_throttle.blocked(str(auth.user_id), ctx.now()):
        raise HTTPException(429, BLOCKED)


def _record_failure(ctx: Context, db: Session, auth: Auth) -> bool:
    """失敗を数えて記録する。セッションを終了した場合はTrueを返す。"""
    key, now = str(auth.user_id), ctx.now()
    audit.record(db, now, "reauth.failed", actor_id=auth.user_id, ip=auth.ip)
    blocked = ctx.reauth_throttle.fail(key, now)
    # 15分ごとの上限より少なく試し続けても、1日の上限で打ち切る
    ended = ctx.reauth_daily_throttle.fail(key, now)
    if ended:
        end_sessions(db, auth.user_id)
    if blocked or ended:
        audit.record(
            db, now, "reauth.blocked", actor_id=auth.user_id, ip=auth.ip, sessions_ended=ended
        )
    return ended
