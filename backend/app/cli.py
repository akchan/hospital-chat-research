"""運用で使うコマンド。python -m app.cli <コマンド> で実行する。"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import datetime

from sqlalchemy import delete, exists, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import audit, backup, logsafe, security, testdata
from app.bootstrap import build_context, migrate
from app.channels import ensure_owners
from app.clock import SystemClock
from app.config import Settings
from app.context import Context
from app.db import Database
from app.deps import end_sessions
from app.models import LoginSession, User
from app.verification import user_context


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


def replace_key(settings: Settings, now: datetime) -> int:
    """二要素認証の暗号化の鍵を新しくし、登録済みの認証アプリを使えなくする。APIの停止中に実行する。

    登録を消すと、パスワードを知る他人が先に認証アプリを登録できてしまう。
    本人確認をしてから1人ずつ解除できるよう、誰も知らない秘密鍵に差し替えて、登録済みのままにする。
    途中で失敗しても、もう一度実行すればよい。
    """
    if not settings.db_path.exists():
        raise backup.BackupError(f"DBがありません: {settings.db_path}")
    backup.refuse_while_running(settings)
    backup.check_schema(settings.db_path)
    incoming = settings.key_path.with_name("totp.key.new")
    incoming.unlink(missing_ok=True)
    box = security.SecretBox(security.create_key(incoming))
    database = Database(settings.db_path)
    try:
        migrate(database)
        with database.write() as db:
            users = list(db.scalars(select(User).where(User.totp_secret.is_not(None))))
            for user in users:
                user.totp_secret = box.encrypt(security.new_totp_secret(), user_context(user.id))
            db.execute(delete(LoginSession))
            audit.record(db, now, "key.replaced", actor_id=None, ip=None, users=len(users))
            _check_no_sessions(db)
        # DBへの書き込みに失敗したときは、元の鍵と登録をそのまま使えるようにする
        os.replace(incoming, settings.key_path)
    except (OSError, SQLAlchemyError) as error:
        raise backup.BackupError(
            f"鍵の交換に失敗しました: {logsafe.reason(error)}\n"
            "APIを起動する前に、もう一度実行してください"
        ) from error
    finally:
        database.close()
    return len(users)


def _check_no_sessions(db: Session) -> None:
    db.flush()
    if db.scalar(select(exists().select_from(LoginSession))):
        raise backup.BackupError("ログインが残っています。DBが書き換えられたおそれがあります")


def end_sessions_of_everyone(settings: Settings, now: datetime, *, disable_passwords: bool) -> None:
    """全員のログインを解除する。APIの停止中に実行する。

    disable_passwordsを指定すると、全員のパスワードも使えなくする。パスワードが漏れた可能性がある
    場合に使う。管理者はrecover-adminで、他の利用者は管理画面のリセットで、仮パスワードを受け取る。
    """
    if not settings.db_path.exists():
        raise backup.BackupError(f"DBがありません: {settings.db_path}")
    backup.refuse_while_running(settings)
    backup.check_schema(settings.db_path)
    database = Database(settings.db_path)
    try:
        migrate(database)
        with database.write() as db:
            if disable_passwords:
                # 誰も知らないパスワードのハッシュに置き換える
                unknown = security.hash_password(security.new_temp_password())
                db.execute(update(User).values(password_hash=unknown))
            db.execute(delete(LoginSession))
            audit.record(
                db,
                now,
                "sessions.ended",
                actor_id=None,
                ip=None,
                passwords_disabled=disable_passwords,
            )
            _check_no_sessions(db)
    except (OSError, SQLAlchemyError) as error:
        raise backup.BackupError(f"失敗しました: {logsafe.reason(error)}") from error
    finally:
        database.close()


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
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    recover = commands.add_parser("recover-admin", help="管理者の仮パスワードを発行する")
    recover.add_argument("login_id")
    commands.add_parser("replace-key", help="二要素認証の暗号化の鍵を交換する（API停止中のみ）")
    ending = commands.add_parser("end-sessions", help="全員のログインを解除する（API停止中のみ）")
    ending.add_argument(
        "--disable-passwords", action="store_true", help="全員のパスワードも使えなくする"
    )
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
    if options.command == "replace-key":
        try:
            count = replace_key(settings, SystemClock().now())
        except backup.BackupError as error:
            sys.exit(str(error))
        print(f"鍵を交換しました。{count}人の認証アプリは、登録し直すまで使えません")
        return
    if options.command == "end-sessions":
        try:
            end_sessions_of_everyone(
                settings, SystemClock().now(), disable_passwords=options.disable_passwords
            )
        except backup.BackupError as error:
            sys.exit(str(error))
        print("全員のログインを解除しました")
        if options.disable_passwords:
            print("全員のパスワードも使えなくしました。管理者はrecover-adminを実行してください")
        return
    if options.command == "list-backups":
        for path in backup.list_backups(settings):
            print(path.name)
        return
    if options.command == "backup":
        # 専用のコンテナには鍵がないため、build_contextを使わない
        try:
            print(backup.backup(settings, SystemClock().now()).name)
        except backup.BackupError as error:
            sys.exit(str(error))
        return
    ctx = build_context(settings)
    try:
        if options.command == "recover-admin":
            recover_admin(ctx, options.login_id)
        elif options.command == "seed":
            seed(ctx, options.users)
        else:
            test_code(ctx, options.login_id)
    finally:
        ctx.db.close()


if __name__ == "__main__":
    logsafe.configure(sys.stderr, logging.WARNING)
    main()
