"""DBと添付ファイルのバックアップと復元。"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

from app.config import Settings

PREFIX = "backup-"
DB_NAME = "chat.sqlite3"


class BackupError(Exception):
    pass


def check_database(path: Path) -> None:
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        result = db.execute("PRAGMA integrity_check").fetchone()[0]
        broken = db.execute("PRAGMA foreign_key_check").fetchone()
    if result != "ok" or broken is not None:
        raise BackupError(f"DBの整合性検査に失敗しました: {path}")


def _stored_files(path: Path) -> list[tuple[str, int]]:
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        return list(db.execute("SELECT storage_name, size FROM files"))


def _check_files(db_path: Path, directory: Path) -> int:
    files = _stored_files(db_path)
    for name, size in files:
        path = directory / name
        if not path.is_file() or path.stat().st_size != size:
            raise BackupError(f"添付ファイルが欠けているか、大きさが一致しません: {name}")
    return len(files)


def backup(settings: Settings, now: datetime) -> Path:
    """稼働中でも実行できる。完成するまでは別名で書き、途中のものを復元に使わせない。"""
    settings.backup_dir.mkdir(parents=True, exist_ok=True)
    destination = settings.backup_dir / f"{PREFIX}{now:%Y%m%dT%H%M%SZ}"
    working = destination.with_name(f"{destination.name}.partial")
    if destination.exists():
        raise BackupError(f"同じ名前のバックアップがあります: {destination.name}")
    shutil.rmtree(working, ignore_errors=True)
    (working / "files").mkdir(parents=True)
    copy = working / DB_NAME
    with (
        closing(sqlite3.connect(f"file:{settings.db_path}?mode=ro", uri=True)) as source,
        closing(sqlite3.connect(copy)) as target,
    ):
        source.backup(target)
        target.execute("PRAGMA journal_mode=DELETE")
    missing = 0
    for name, _ in _stored_files(copy):
        try:
            shutil.copy2(settings.files_dir / name, working / "files" / name)
        except FileNotFoundError:
            # DBを写したあとに投稿が削除された場合。バックアップ側からも登録を消す
            missing += 1
            with closing(sqlite3.connect(copy)) as target, target:
                target.execute("DELETE FROM files WHERE storage_name = ?", (name,))
    check_database(copy)
    count = _check_files(copy, working / "files")
    (working / "manifest.json").write_text(
        json.dumps({"created_at": now.isoformat(), "files": count, "deleted_meanwhile": missing})
    )
    os.replace(working, destination)
    _rotate(settings)
    return destination


def list_backups(settings: Settings) -> list[Path]:
    if not settings.backup_dir.exists():
        return []
    return sorted(
        path
        for path in settings.backup_dir.iterdir()
        if path.is_dir() and path.name.startswith(PREFIX) and path.suffix != ".partial"
    )


def _rotate(settings: Settings) -> None:
    for old in list_backups(settings)[: -max(1, settings.backup_keep)]:
        shutil.rmtree(old)


def restore(settings: Settings, name: str) -> None:
    """APIを停止した状態で実行する。復元後は全員がログインし直す。"""
    source = settings.backup_dir / name
    if source not in list_backups(settings):
        raise BackupError(f"バックアップが見つかりません: {name}")
    check_database(source / DB_NAME)
    _check_files(source / DB_NAME, source / "files")
    _refuse_while_running(settings)

    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    settings.files_dir.mkdir(parents=True, exist_ok=True)
    for path in (source / "files").iterdir():
        temporary = settings.files_dir / f"{path.name}.restoring"
        shutil.copy2(path, temporary)
        os.replace(temporary, settings.files_dir / path.name)
    incoming = settings.db_path.with_name("restoring.sqlite3")
    shutil.copy2(source / DB_NAME, incoming)
    with closing(sqlite3.connect(incoming)) as db, db:
        db.execute("DELETE FROM sessions")
    for suffix in ("-wal", "-shm"):
        settings.db_path.with_name(settings.db_path.name + suffix).unlink(missing_ok=True)
    os.replace(incoming, settings.db_path)
    check_database(settings.db_path)


def _refuse_while_running(settings: Settings) -> None:
    if not settings.db_path.exists():
        return
    try:
        with closing(sqlite3.connect(settings.db_path, timeout=1)) as db:
            # 他の接続が残っていると、排他モードでの書き込みに失敗する
            db.execute("PRAGMA locking_mode=EXCLUSIVE")
            db.execute("BEGIN EXCLUSIVE")
            db.rollback()
            db.execute("PRAGMA journal_mode=DELETE")
    except sqlite3.OperationalError as error:
        raise BackupError("APIが動いています。停止してから復元してください") from error
