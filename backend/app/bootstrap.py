"""起動時の準備。DBの更新と、最初の管理者の作成。"""

from __future__ import annotations

import logging
from datetime import timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import exists, select

from app import audit, security, storage
from app.clock import Clock, SystemClock
from app.config import Settings
from app.context import Context
from app.db import Database
from app.hub import Hub
from app.inspector import Inspector, SocketInspector
from app.models import User
from app.scanner import ClamdScanner, Scanner
from app.schemas import clean_login_id
from app.throttle import FailureThrottle, Quota, RateCounter, RecentlySeen
from app.uploads import UploadGate
from app.views import ViewBuffer

logger = logging.getLogger("app")

MIGRATIONS = Path(__file__).parent / "migrations"


def migrate(db: Database) -> None:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    with db.write_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")


def build_context(
    settings: Settings,
    *,
    clock: Clock | None = None,
    scanner: Scanner | None = None,
    inspector: Inspector | None = None,
) -> Context:
    storage.prepare(settings)
    db = Database(settings.db_path)
    migrate(db)
    with db.read() as session:
        has_secrets = bool(session.scalar(select(exists().where(User.totp_secret.is_not(None)))))
    key = security.load_key(settings.key_path, allow_create=not has_secrets)
    return Context(
        settings=settings,
        clock=clock or SystemClock(),
        db=db,
        box=security.SecretBox(key),
        hub=Hub(),
        scanner=scanner or ClamdScanner(settings.clamav_host, settings.clamav_port),
        inspector=inspector or SocketInspector(),
        login_throttle=FailureThrottle(settings.ip_failure_limit, settings.lock_duration),
        reauth_throttle=FailureThrottle(settings.account_failure_limit, settings.lock_duration),
        reauth_daily_throttle=FailureThrottle(30, timedelta(days=1)),
        token_throttle=FailureThrottle(settings.ip_failure_limit, settings.lock_duration),
        password_checks=FailureThrottle(20, settings.lock_duration),
        password_change_throttle=FailureThrottle(
            settings.account_failure_limit, settings.lock_duration
        ),
        registration_conflicts=FailureThrottle(3, settings.lock_duration),
        previews=RateCounter(settings.bulk_preview_limit, settings.bulk_download_window),
        new_channels=Quota(settings.channels_per_hour, timedelta(hours=1)),
        invitations=Quota(settings.invitations_per_hour, timedelta(hours=1)),
        channel_changes=Quota(settings.channel_changes_per_minute, timedelta(minutes=1)),
        uploads=UploadGate(settings),
        downloads=RateCounter(settings.bulk_download_limit, settings.bulk_download_window),
        partial_reads=RecentlySeen(timedelta(minutes=5)),
        views=ViewBuffer(),
    )


def create_first_admin(ctx: Context) -> str | None:
    """ユーザが1人もいなければ管理者を作り、パスワードを返す。"""
    login_id = clean_login_id(ctx.settings.initial_admin_id)
    with ctx.db.read() as db:
        if db.scalar(select(exists().where(User.id > 0))):
            return None
    password = security.new_temp_password()
    password_hash = security.hash_password(password)
    with ctx.db.write() as db:
        user = User(
            login_id=login_id,
            display_name="管理者",
            department="システム管理",
            password_hash=password_hash,
            status="approved",
            is_admin=True,
            must_change_password=True,
            # コンテナログに残るため、使われないまま有効であり続けないようにする
            temp_password_expires_at=ctx.now() + ctx.settings.temp_password_ttl,
            created_at=ctx.now(),
            decided_at=ctx.now(),
        )
        db.add(user)
        db.flush()
        audit.record(
            db, ctx.now(), "admin.created", actor_id=None, ip=None, target=f"user:{user.id}"
        )
    return password


def announce_first_admin(login_id: str, password: str) -> None:
    print(
        "\n"
        "==================================================\n"
        " 最初の管理者を作成しました\n"
        f"   職員番号（ID）: {login_id}\n"
        f"   仮パスワード  : {password}\n"
        " 24時間以内にログインして変更してください。再表示はできません\n"
        "==================================================\n",
        flush=True,
    )
