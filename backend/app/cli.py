"""運用で使うコマンド。python -m app.cli <コマンド> で実行する。"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import timedelta

import pyotp
from sqlalchemy import select

from app import audit, backup, security
from app.bootstrap import build_context
from app.channels import add_members, post_event
from app.clock import SystemClock
from app.config import Settings
from app.context import Context
from app.deps import end_sessions
from app.models import Channel, Message, User

SEED_DEPARTMENT = "テスト部門"
SEED_PASSWORD_NOTE = "全員共通のパスワード"  # noqa: S105


def recover_admin(ctx: Context, login_id: str) -> None:
    password = security.new_temp_password()
    password_hash = security.hash_password(password)
    with ctx.db.write() as db:
        user = db.scalar(
            select(User).where(
                User.login_id == login_id.lower(), User.status.in_(["approved", "suspended"])
            )
        )
        if user is None or not user.is_admin:
            sys.exit(f"管理者が見つかりません: {login_id}")
        user.status = "approved"
        user.password_hash = password_hash
        user.must_change_password = True
        user.temp_password_expires_at = ctx.now() + ctx.settings.temp_password_ttl
        user.totp_secret = None
        user.totp_last_step = 0
        user.failed_count = 0
        user.locked_until = None
        end_sessions(db, user.id)
        audit.record(
            db, ctx.now(), "admin.recovered", actor_id=None, ip=None, target=f"user:{user.id}"
        )
    print(f"仮パスワード: {password}")
    print("24時間以内にログインし、パスワードの変更と二要素認証の登録をしてください")


def seed(ctx: Context, count: int) -> None:
    """動作確認用のユーザとチャンネルを作る。本番の環境では実行しない。"""
    password = security.new_temp_password()
    password_hash = security.hash_password(password)
    secrets: list[tuple[str, str]] = []
    with ctx.db.write() as db:
        if db.scalar(select(User.id).where(User.department.startswith(SEED_DEPARTMENT)).limit(1)):
            sys.exit("テスト用のユーザは作成済みです")
        users: list[User] = []
        for n in range(1, count + 1):
            user = User(
                login_id=f"test{n:04}",
                display_name=f"テスト 職員{n}",
                department=f"{SEED_DEPARTMENT}{n % 5 + 1}",
                password_hash=password_hash,
                status="approved",
                created_at=ctx.now(),
                decided_at=ctx.now(),
            )
            db.add(user)
            users.append(user)
        db.flush()
        for user in users:
            secret = security.new_totp_secret()
            user.totp_secret = ctx.box.encrypt(secret, f"totp:{user.id}")
            secrets.append((user.login_id, secret))
        for start in range(0, count, 10):
            members = users[start : start + 10]
            channel = Channel(
                name=f"テスト用 {start // 10 + 1}",
                created_by=members[0].id,
                created_at=ctx.now(),
            )
            db.add(channel)
            db.flush()
            first = post_event(ctx, db, channel.id, "created", members[0].id)
            add_members(ctx, db, channel.id, members, first.id)
            for n in range(20):
                author = members[n % len(members)]
                db.add(
                    Message(
                        channel_id=channel.id,
                        author_id=author.id,
                        kind="user",
                        body=f"テスト用の投稿 {n + 1}",
                        client_id=f"seed-{channel.id}-{n}",
                        created_at=ctx.now() + timedelta(milliseconds=n),
                    )
                )
        audit.record(db, ctx.now(), "users.seeded", actor_id=None, ip=None, count=count)
    print(f"職員番号: {secrets[0][0]} 〜 {secrets[-1][0]}")
    print(f"{SEED_PASSWORD_NOTE}: {password}")
    print("二要素認証のコードは次のコマンドで表示します: python -m app.cli test-code test0001")


def test_code(ctx: Context, login_id: str) -> None:
    """seedで作ったユーザに限り、現在のコードを表示する。"""
    with ctx.db.read() as db:
        user = db.scalar(select(User).where(User.login_id == login_id.lower()))
    # 申請から登録されたユーザには、承認した管理者が必ず記録されている
    if (
        user is None
        or user.is_admin
        or user.decided_by is not None
        or not user.department.startswith(SEED_DEPARTMENT)
        or not user.totp_secret
    ):
        sys.exit("テスト用のユーザではありません")
    secret = ctx.box.decrypt(user.totp_secret, f"totp:{user.id}")
    print(pyotp.TOTP(secret).at(ctx.now()))


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    recover = commands.add_parser("recover-admin", help="管理者の仮パスワードを発行する")
    recover.add_argument("login_id")
    commands.add_parser("backup", help="バックアップを作る")
    commands.add_parser("list-backups", help="バックアップの一覧")
    restoring = commands.add_parser("restore", help="バックアップから戻す（API停止中のみ）")
    restoring.add_argument("name")
    seeding = commands.add_parser("seed", help="テスト用のユーザを作る")
    seeding.add_argument("--users", type=int, default=20)
    code = commands.add_parser("test-code", help="テスト用のユーザの6桁コードを表示する")
    code.add_argument("login_id")
    options = parser.parse_args(argv)

    settings = Settings.from_env()
    if options.command == "restore":
        try:
            differences = backup.restore(settings, options.name, SystemClock().now())
        except backup.BackupError as error:
            sys.exit(str(error))
        print("復元しました。全員のログインを解除し、登録用トークンをすべて失効させました")
        if differences:
            print("復元前との違いは次のとおりです。APIを起動する前に対応を決めてください")
            print("\n".join(f"  {line}" for line in differences))
        return
    if options.command == "list-backups":
        for path in backup.list_backups(settings):
            print(path.name)
        return
    ctx = build_context(settings)
    try:
        if options.command == "recover-admin":
            recover_admin(ctx, options.login_id)
        elif options.command == "seed":
            seed(ctx, options.users)
        elif options.command == "test-code":
            test_code(ctx, options.login_id)
        else:
            try:
                print(backup.backup(settings, ctx.now()).name)
            except backup.BackupError as error:
                sys.exit(str(error))
    finally:
        ctx.db.close()


if __name__ == "__main__":
    main()
