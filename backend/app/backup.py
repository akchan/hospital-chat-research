"""DBと添付ファイルのバックアップと復元。"""

from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import sqlite3
import stat
from collections import Counter
from collections.abc import Iterator
from contextlib import closing, contextmanager, suppress
from datetime import datetime
from pathlib import Path

from app.config import Settings

PREFIX = "backup-"
DB_NAME = "chat.sqlite3"
LOCK_NAME = ".lock"
MB = 1024 * 1024
# 書き換えられたDBの番号を引き継いで、新しい記録を作れなくなるのを防ぐ
MAX_LAST_ID = 10**12


class BackupError(Exception):
    pass


class NotADatabase(BackupError):
    """DBのファイルが壊れているか、通常のファイルではない。復元は続けられる。"""


def check_database(path: Path) -> None:
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        result = db.execute("PRAGMA integrity_check").fetchone()[0]
        broken = db.execute("PRAGMA foreign_key_check").fetchone()
    if result != "ok" or broken is not None:
        raise BackupError(f"DBの整合性検査に失敗しました: {path}")


def _stored_files(path: Path) -> list[tuple[str, int]]:
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        files = list(db.execute("SELECT storage_name, size FROM files"))
    for name, size in files:
        # apiが乗っ取られてDBを書き換えられても、「../」などで以前のバックアップを上書きさせない
        if not re.fullmatch(r"[0-9a-f]{64}", str(name)):
            raise BackupError(f"DBにある添付ファイルの保存名が正しくありません: {name!r}")
        # 負の値があると、空き容量の確認で必要量が少なく計算される
        if not isinstance(size, int) or size < 0:
            raise BackupError(f"DBにある添付ファイルの大きさが正しくありません: {name}")
    return files


def _check_files(db_path: Path, directory: Path) -> int:
    files = _stored_files(db_path)
    for name, size in files:
        path = directory / name
        if not path.is_file() or path.stat().st_size != size:
            raise BackupError(f"添付ファイルが欠けているか、大きさが一致しません: {name}")
    return len(files)


@contextmanager
def _lock(directory: Path, *, create: bool = True) -> Iterator[None]:
    """cronと手動の実行が重なったとき、作成中や復元中のものを他の実行に削除させない。"""
    path = directory / LOCK_NAME
    if not create and not path.exists():
        # 別のサーバから写したバックアップを、読み取り専用で復元に使う場合
        yield
        return
    with path.open("w" if create else "r") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise BackupError("別のバックアップか復元が実行中です") from error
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
        # apiが書き換えたリンクをたどって、以前のバックアップを写し直さない
        if not _is_regular(settings.db_path) or settings.files_dir.is_symlink():
            raise BackupError(f"DBか添付ファイルの保存先が正しくありません: {settings.data_dir}")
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
    for name, size in _stored_files(copy):
        try:
            _copy_file(settings.files_dir, name, size, working / "files" / name)
        except FileNotFoundError:
            # DBを写したあとに投稿が削除された場合。バックアップ側からも登録を消す
            missing += 1
            with closing(sqlite3.connect(copy)) as target, target:
                _keep_removed_record(settings.db_path, target, name)
                target.execute("DELETE FROM files WHERE storage_name = ?", (name,))
    check_database(copy)
    count = _check_files(copy, working / "files")
    (working / "manifest.json").write_text(
        json.dumps({"created_at": now.isoformat(), "files": count, "deleted_meanwhile": missing})
    )


def _keep_removed_record(db_path: Path, copy: sqlite3.Connection, storage_name: str) -> None:
    """容量超過で削除された場合は、削除したことを表示するための行をバックアップにも入れる。"""
    # 更新前の形式のDBには、removed_filesがない
    if not copy.execute("SELECT 1 FROM sqlite_master WHERE name = 'removed_files'").fetchone():
        return
    file_id = copy.execute(
        "SELECT id FROM files WHERE storage_name = ?", (storage_name,)
    ).fetchone()
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as source:
        row = source.execute(
            "SELECT id, message_id, name, size, removed_at FROM removed_files WHERE id = ?", file_id
        ).fetchone()
    # DBを写したあとの投稿は、バックアップにメッセージがないため入れない
    if row and copy.execute("SELECT 1 FROM messages WHERE id = ?", (row[1],)).fetchone():
        copy.execute(
            "INSERT INTO removed_files (id, message_id, name, size, removed_at)"
            " VALUES (?, ?, ?, ?, ?)",
            row,
        )


def _copy_file(directory: Path, name: str, size: int, target: Path) -> None:
    """稼働中のapiが途中でリンクなどに差し替えても影響を受けないよう、開いたものを調べて写す。"""
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # O_NONBLOCKがないと、名前付きパイプを開いたときに待ち続ける
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, "rb") as source, target.open("xb") as copied:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode) or status.st_size != size:
            raise BackupError(f"添付ファイルが壊れているか、大きさが一致しません: {name}")
        # 空き容量の確認で使った大きさを超えて書き込まない。短くなった場合は_check_filesで失敗する
        while size > 0 and (chunk := source.read(min(MB, size))):
            copied.write(chunk)
            size -= len(chunk)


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
    try:
        # 復元中に別のバックアップが完成し、復元元が古い世代として削除されるのを防ぐ
        with _lock(settings.backup_dir, create=False):
            return _restore(settings, name, now)
    except (OSError, sqlite3.Error) as error:
        raise BackupError(f"復元に失敗しました: {error}") from error


def _restore(settings: Settings, name: str, now: datetime) -> list[str]:
    source = settings.backup_dir / name
    if source not in list_backups(settings):
        raise BackupError(f"バックアップが見つかりません: {name}")
    check_database(source / DB_NAME)
    _check_files(source / DB_NAME, source / "files")
    with suppress(NotADatabase):
        refuse_while_running(settings)

    # 復元先は、乗っ取られたapiが書き込めた場所でもある。
    # 先に置かれたリンクやWALを使わないよう、作業用のフォルダは作り直す
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    if settings.files_dir.is_symlink() or not settings.files_dir.is_dir():
        _remove(settings.files_dir)
    settings.files_dir.mkdir(parents=True, exist_ok=True)
    working_files = _new_directory(settings.files_dir.with_name("restoring"))
    working_db = _new_directory(settings.db_path.with_name("restoring"))
    try:
        for path in (source / "files").iterdir():
            temporary = working_files / path.name
            shutil.copyfile(path, temporary)
            temporary.chmod(0o644)
            target = settings.files_dir / path.name
            if target.is_dir():
                _remove(target)
            os.replace(temporary, target)
        incoming = working_db / DB_NAME
        shutil.copyfile(source / DB_NAME, incoming)
        incoming.chmod(0o600)
        differences = _prepare(settings.db_path, incoming, name, now)
        check_database(incoming)
        # バックアップ後の監査ログを失わないよう、復元前のDBを残す
        kept = settings.db_path.with_name(f"before-restore-{now:%Y%m%dT%H%M%SZ}.sqlite3")
        for suffix in ("", "-wal", "-shm", "-journal"):
            current = settings.db_path.with_name(settings.db_path.name + suffix)
            if _is_regular(current):
                current.chmod(0o600)
                os.replace(current, kept.with_name(kept.name + suffix))
            else:
                _remove(current)
        os.replace(incoming, settings.db_path)
    finally:
        shutil.rmtree(working_files, ignore_errors=True)
        shutil.rmtree(working_db, ignore_errors=True)
    return differences


def _remove(path: Path) -> None:
    """リンクの場合は、リンク先ではなくリンクだけを削除する。"""
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def _new_directory(path: Path) -> Path:
    _remove(path)
    path.mkdir(mode=0o700)
    return path


def _is_regular(path: Path) -> bool:
    """シンボリックリンクは、リンク先が通常のファイルでもFalseにする。"""
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except FileNotFoundError:
        return False


def _prepare(current: Path, incoming: Path, name: str, now: datetime) -> list[str]:
    """復元するDBのログインとトークンを無効にし、復元したことを記録する。"""
    differences, last_ids = _compare(current, incoming)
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
    # 書き換えられたDBの職員番号に含まれる制御文字で、端末の表示を偽装させない
    return ["".join(c if c.isprintable() else "?" for c in line) for line in differences]


USER_COLUMNS = "SELECT id, login_id, status, is_admin, password_hash, totp_secret FROM users"
ACTIVE_MEMBERS = "SELECT channel_id, user_id, visible_from FROM memberships WHERE left_at IS NULL"


def _compare(current: Path, incoming: Path) -> tuple[list[str], dict[str, int]]:
    """復元で状態、管理者権限、認証情報、参加チャンネルが変わるユーザを調べる。"""
    if _is_regular(current):
        # 壊れたDBや、想定外の型の値が入ったDBでも、復元は続ける
        with suppress(sqlite3.DatabaseError, TypeError, ValueError):
            return _differences(current, incoming)
    return ["現在のDBを読めないため、復元で変わるユーザを調べられませんでした"], {}


def _differences(current: Path, incoming: Path) -> tuple[list[str], dict[str, int]]:
    with closing(sqlite3.connect(current)) as db:
        now_users = {row[0]: row for row in db.execute(USER_COLUMNS)}
        now_members = {row[:2]: row[2] for row in db.execute(ACTIVE_MEMBERS)}
        last_ids = {
            table: last_id
            for table, last_id in db.execute("SELECT name, seq FROM sqlite_sequence")
            if isinstance(last_id, int) and last_id <= MAX_LAST_ID
        }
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


def refuse_while_running(settings: Settings) -> None:
    if not settings.db_path.exists():
        return
    if not _is_regular(settings.db_path):
        raise NotADatabase(f"DBが通常のファイルではありません: {settings.db_path}")
    try:
        with closing(sqlite3.connect(settings.db_path, timeout=1)) as db:
            # 他の接続が残っていると、排他モードでの書き込みに失敗する
            db.execute("PRAGMA locking_mode=EXCLUSIVE")
            db.execute("BEGIN EXCLUSIVE")
            db.rollback()
            db.execute("PRAGMA journal_mode=DELETE")
    except sqlite3.DatabaseError as error:
        # 拡張コードの下位8ビットが、エラーの種類を表す
        if error.sqlite_errorcode & 0xFF in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
            raise BackupError("APIが動いています。停止してからやり直してください") from error
        raise NotADatabase(f"DBが壊れているため開けません: {error}") from error
