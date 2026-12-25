"""運用で使うコマンド。python -m app.cli <コマンド> で実行する。"""

from __future__ import annotations

import argparse
import logging
import sys

from sqlalchemy import select

from app import audit, backup, security, testdata
from app.bootstrap import build_context
from app.channels import ensure_owners
from app.clock import SystemClock
from app.config import Settings
from app.context import Context
from app.deps import end_sessions
from app.models import User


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
        ensure_owners(ctx, db, user.id, None)
        audit.record(
            db, ctx.now(), "admin.recovered", actor_id=None, ip=None, target=f"user:{user.id}"
        )
    print(f"仮パスワード: {password}")
    print("24時間以内にログインし、パスワードの変更と二要素認証の登録をしてください")


def seed(ctx: Context, count: int) -> None:
    created = testdata.create_users(ctx, count)
    if created is None:
        sys.exit(testdata.NOT_CREATED)
    testdata.announce(created)


def test_code(ctx: Context, login_id: str | None) -> None:
    """テスト用のユーザに限り、いま使えるコードを表示する。省略時は全員分を表示する。"""
    users = testdata.find_users(ctx, login_id)
    if not users:
        sys.exit("テスト用のユーザではありません" if login_id else "テスト用のユーザがいません")
    for user in users:
        code, seconds = testdata.usable_code(ctx, user)
        if code:
            print(f"{user.login_id}  {code}  （あと{seconds}秒使えます）")
        else:
            print(
                f"{user.login_id}  コードを使い切りました。{seconds}秒後にもう一度実行してください"
            )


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
    code.add_argument("login_id", nargs="?", help="省略すると全員分を表示する")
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
