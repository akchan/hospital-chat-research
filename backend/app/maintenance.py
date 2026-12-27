"""期限切れのデータを片付ける定期処理。"""

from __future__ import annotations

import logging
import time

from sqlalchemy import delete, or_, select

from app import views
from app.context import Context
from app.models import LoginSession, StoredFile
from app.storage import free_bytes, remove_stored

logger = logging.getLogger("app")

STALE_SECONDS = 3600


def run_once(ctx: Context) -> None:
    now = ctx.now()
    views.flush(ctx)
    with ctx.db.write() as db:
        db.execute(
            delete(LoginSession).where(
                or_(
                    LoginSession.created_at < now - ctx.settings.session_max,
                    LoginSession.last_seen_at < now - ctx.settings.session_idle,
                )
            )
        )
        views.close_idle(ctx, db)
        orphans = list(
            db.scalars(
                select(StoredFile).where(
                    StoredFile.message_id.is_(None),
                    StoredFile.created_at < now - ctx.settings.orphan_file_ttl,
                )
            )
        )
        for file in orphans:
            db.delete(file)
    for file in orphans:
        remove_stored(ctx.settings, file.storage_name)
    ctx.db.purge_wal()
    ctx.login_throttle.cleanup(now)
    ctx.reauth_throttle.cleanup(now)
    ctx.reauth_daily_throttle.cleanup(now)
    ctx.token_throttle.cleanup(now)
    ctx.password_checks.cleanup(now)
    ctx.password_change_throttle.cleanup(now)
    ctx.registration_conflicts.cleanup(now)
    ctx.downloads.cleanup(now)
    ctx.previews.cleanup(now)
    ctx.partial_reads.cleanup(now)
    ctx.new_channels.cleanup(now)
    ctx.invitations.cleanup(now)
    ctx.channel_changes.cleanup(now)


def remove_unreferenced(ctx: Context) -> None:
    """途中で処理が終わったときに残った、DBに登録のないファイルを削除する。"""
    limit = time.time() - STALE_SECONDS
    stored = [p for p in ctx.settings.files_dir.iterdir() if p.stat().st_mtime < limit]
    with ctx.db.read() as db:
        known = set(db.scalars(select(StoredFile.storage_name)))
    for path in stored:
        if path.name not in known:
            path.unlink(missing_ok=True)
    for path in ctx.settings.tmp_dir.iterdir():
        if path.stat().st_mtime < limit:
            path.unlink(missing_ok=True)


def log_disk(ctx: Context) -> None:
    free = free_bytes(ctx.settings)
    level = logging.WARNING if free < ctx.settings.min_free_bytes else logging.INFO
    logger.log(level, "ディスクの空き: %d MB", free // 1024 // 1024)
