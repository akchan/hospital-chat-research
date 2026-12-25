"""動作確認用のユーザとチャンネル。本番の環境では作らない。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

import pyotp
from sqlalchemy import and_, exists, or_, select
from sqlalchemy.orm import Session

from app import audit, security
from app.channels import add_members, post_event
from app.context import Context
from app.models import Channel, Message, User

DEPARTMENT = "テスト部門"
NOT_CREATED = "テスト用のユーザは作成済みか、test0001などの職員番号がすでに使われています"
# 申請から登録されたユーザには、承認した管理者が必ず記録されている
IS_TEST_USER = and_(
    User.department.startswith(DEPARTMENT),
    User.status.in_(["approved", "suspended"]),
    User.decided_by.is_(None),
    User.is_admin.is_(False),
)


@dataclass(frozen=True)
class Created:
    first: str
    last: str
    password: str


def create_users(ctx: Context, count: int) -> Created | None:
    """ユーザと、10人ずつのチャンネルを作る。

    作成済みか、使う職員番号が登録されている場合は、何もせずNoneを返す。
    """
    login_ids = [f"test{n:04}" for n in range(1, count + 1)]
    with ctx.db.read() as db:
        taken = and_(User.login_id.in_(login_ids), User.status != "rejected")
        if db.scalar(select(exists().where(or_(IS_TEST_USER, taken)))):
            return None
    password = security.new_temp_password()
    password_hash = security.hash_password(password)
    with ctx.db.write() as db:
        users = [
            User(
                login_id=login_id,
                display_name=f"テスト 職員{n}",
                department=f"{DEPARTMENT}{n % 5 + 1}",
                password_hash=password_hash,
                status="approved",
                created_at=ctx.now(),
                decided_at=ctx.now(),
            )
            for n, login_id in enumerate(login_ids, start=1)
        ]
        db.add_all(users)
        db.flush()
        for user in users:
            user.totp_secret = ctx.box.encrypt(security.new_totp_secret(), f"totp:{user.id}")
        for start in range(0, count, 10):
            _create_channel(ctx, db, start // 10 + 1, users[start : start + 10])
        audit.record(db, ctx.now(), "users.seeded", actor_id=None, ip=None, count=count)
        return Created(login_ids[0], login_ids[-1], password)


def _create_channel(ctx: Context, db: Session, number: int, members: list[User]) -> None:
    owner = members[0].id
    channel = Channel(
        name=f"テスト用 {number}", created_by=owner, owner_id=owner, created_at=ctx.now()
    )
    db.add(channel)
    db.flush()
    first = post_event(ctx, db, channel.id, "created", owner)
    add_members(ctx, db, channel.id, members, first.id)
    for n in range(20):
        db.add(
            Message(
                channel_id=channel.id,
                author_id=members[n % len(members)].id,
                kind="user",
                body=f"テスト用の投稿 {n + 1}",
                client_id=f"seed-{channel.id}-{n}",
                created_at=ctx.now() + timedelta(milliseconds=n),
            )
        )


def announce(created: Created) -> None:
    print(
        "\n"
        "==================================================\n"
        " テスト用のユーザを作成しました\n"
        f"   職員番号（ID）      : {created.first} 〜 {created.last}\n"
        f"   全員共通のパスワード: {created.password}\n"
        " 二要素認証のコードは、次のコマンドで表示します\n"
        "   docker compose exec api python -m app.cli test-code\n"
        "==================================================\n",
        flush=True,
    )


def find_users(ctx: Context, login_id: str | None) -> list[User]:
    query = select(User).where(IS_TEST_USER, User.totp_secret.is_not(None)).order_by(User.login_id)
    if login_id is not None:
        query = query.where(User.login_id == login_id.lower())
    with ctx.db.read() as db:
        return list(db.scalars(query))


def usable_code(ctx: Context, user: User) -> tuple[str | None, int]:
    """使用済みを避けてコードを返す。使い切っていればNoneと、次に使えるまでの秒数を返す。"""
    now = int(ctx.now().timestamp())
    current = now // security.TOTP_PERIOD
    step = max(current, user.totp_last_step + 1)
    # サーバは1つ先の時間枠まで受け付ける
    if step > current + 1:
        return None, (step - 1) * security.TOTP_PERIOD - now
    secret = ctx.box.decrypt(user.totp_secret or "", f"totp:{user.id}")
    return pyotp.TOTP(secret).generate_otp(step), (step + 2) * security.TOTP_PERIOD - now
