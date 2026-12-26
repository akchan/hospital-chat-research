"""DBと添付ファイルのバックアップと復元。"""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import sqlite3
from collections import Counter
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path

from app.config import Settings

PREFIX = "backup-"
DB_NAME = "chat.sqlite3"
LOCK_NAME = ".lock"
MB = 1024 * 1024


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


@contextmanager
def _lock(directory: Path) -> Iterator[None]:
    """cronと手動の実行が重なったとき、作成中のものを後から始めた側に削除させない。"""
    with (directory / LOCK_NAME).open("w") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise BackupError("別のバックアップが実行中です") from error
        yield


def _check_space(settings: Settings) -> None:
    """保存先がDBと同じディスクでも、アプリの書き込みに使う空きを残せる場合だけ始める。"""
    wal = settings.db_path.with_name(f"{settings.db_path.name}-wal")
    needed = settings.min_free_bytes + settings.db_path.stat().st_size
    needed += wal.stat().st_size if wal.exists() else 0
    needed += sum(size for _, size in _stored_files(settings.db_path))
    free = shutil.disk_usage(settings.backup_dir).free
    if free < needed:
        raise BackupError(
            "空き容量が足りないため、バックアップを始めませんでした"
            f"（必要 {-(-needed // MB)}MB、空き {free // MB}MB）"
        )


def backup(settings: Settings, now: datetime) -> Path:
    """稼働中でも実行できる。完成するまでは別名で書き、途中のものを復元に使わせない。"""
    os.umask(0o077)
    try:
        settings.backup_dir.mkdir(parents=True, exist_ok=True)
        settings.backup_dir.chmod(0o700)
        with _lock(settings.backup_dir):
            # 強制終了で残ったもの。空きを調べる前に削除しないと、容量不足から回復できない
            for leftover in settings.backup_dir.glob(f"{PREFIX}*.partial"):
                shutil.rmtree(leftover)
            destination = settings.backup_dir / f"{PREFIX}{now:%Y%m%dT%H%M%SZ}"
            if destination.exists():
                raise BackupError(f"同じ名前のバックアップがあります: {destination.name}")
            _check_space(settings)
            working = destination.with_name(f"{destination.name}.partial")
            try:
                _copy(settings, working, now)
                os.replace(working, destination)
            except BaseException:
                shutil.rmtree(working, ignore_errors=True)
                raise
            _rotate(settings)
    except (OSError, sqlite3.Error) as error:
        raise BackupError(f"バックアップに失敗しました: {error}") from error
    return destination


def _copy(settings: Settings, working: Path, now: datetime) -> None:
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
            shutil.copyfile(settings.files_dir / name, working / "files" / name)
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


def restore(settings: Settings, name: str, now: datetime) -> list[str]:
    """APIを停止した状態で実行する。復元後は全員がログインし直す。

    バックアップより後に行った停止や権限の解除は元に戻るため、差のあるユーザを返す。
    """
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
        shutil.copyfile(path, temporary)
        temporary.chmod(0o644)
        os.replace(temporary, settings.files_dir / path.name)
    incoming = settings.db_path.with_name("restoring.sqlite3")
    shutil.copyfile(source / DB_NAME, incoming)
    incoming.chmod(0o600)
    differences, last_ids = _compare(settings.db_path, incoming)
    stamp = now.strftime("%Y-%m-%d %H:%M:%S.%f")
    with closing(sqlite3.connect(incoming)) as db, db:
        db.execute("DELETE FROM sessions")
        # 配布済みのトークンは使用済みかどうかが分からなくなるため、すべて失効させる
        db.execute("UPDATE token_batches SET revoked_at = ? WHERE revoked_at IS NULL", (stamp,))
        for table, last_id in last_ids.items():
            # 復元前に使った番号を、別の記録に割り当てない
            db.execute(
                "UPDATE sqlite_sequence SET seq = max(seq, ?) WHERE name = ?", (last_id, table)
            )
        db.execute(
            "INSERT INTO audit_logs (at, action, target, attention, detail) VALUES (?, ?, ?, 1, ?)",
            (
                stamp,
                "backup.restored",
                f"backup:{name}",
                json.dumps({"changed_users": len(differences)}),
            ),
        )
    if settings.db_path.exists():
        # バックアップ後の監査ログを失わないよう、復元前のDBを残す
        kept = settings.db_path.with_name(f"before-restore-{now:%Y%m%dT%H%M%SZ}.sqlite3")
        os.replace(settings.db_path, kept)
        kept.chmod(0o600)
    for suffix in ("-wal", "-shm"):
        settings.db_path.with_name(settings.db_path.name + suffix).unlink(missing_ok=True)
    os.replace(incoming, settings.db_path)
    check_database(settings.db_path)
    return differences


USER_COLUMNS = "SELECT id, login_id, status, is_admin, password_hash, totp_secret FROM users"
ACTIVE_MEMBERS = "SELECT channel_id, user_id, visible_from FROM memberships WHERE left_at IS NULL"


def _compare(current: Path, incoming: Path) -> tuple[list[str], dict[str, int]]:
    """復元で状態、管理者権限、認証情報、参加チャンネルが変わるユーザを調べる。"""
    unknown: tuple[list[str], dict[str, int]] = (
        ["現在のDBを読めないため、復元で変わるユーザを調べられませんでした"],
        {},
    )
    if not current.exists():
        return unknown
    try:
        with closing(sqlite3.connect(current)) as db:
            now_users = {row[0]: row for row in db.execute(USER_COLUMNS)}
            now_members = {row[:2]: row[2] for row in db.execute(ACTIVE_MEMBERS)}
            last_ids = dict(db.execute("SELECT name, seq FROM sqlite_sequence"))
    except sqlite3.DatabaseError:
        return unknown
    with closing(sqlite3.connect(incoming)) as db:
        old_users = {row[0]: row for row in db.execute(USER_COLUMNS)}
        old_members = {row[:2]: row[2] for row in db.execute(ACTIVE_MEMBERS)}
    # 退出したチャンネルに戻る場合と、再参加前のメッセージがまた見える場合を数える
    regained = Counter(
        key[1]
        for key, visible_from in old_members.items()
        if key not in now_members or visible_from < now_members[key]
    )
    result = []
    for user_id in sorted(now_users.keys() | old_users.keys()):
        row, old = now_users.get(user_id), old_users.get(user_id)
        if row is None or old is None:
            known = row or old
            assert known is not None
            gone = "登録がなくなります" if old is None else "現在のDBにない登録が戻ります"
            result.append(f"{known[1]}: {gone}")
            continue
        changes = [
            f"状態 {row[2]} → {old[2]}" if row[2] != old[2] else "",
            f"管理者 {bool(row[3])} → {bool(old[3])}" if row[3] != old[3] else "",
            "パスワードか二要素認証が以前のものに戻る" if row[4:] != old[4:] else "",
            f"{regained[user_id]}チャンネルで見られる範囲が広がる" if regained[user_id] else "",
        ]
        if any(changes):
            result.append(f"{row[1]}: " + "、".join(filter(None, changes)))
    return result, last_ids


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
