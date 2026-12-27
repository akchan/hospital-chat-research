"""書き換えられたDBや添付ファイルからの復元と、全員のログインの解除。"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from conftest import MEMBER, PASSWORD, FakeScanner, World
from sqlalchemy import select, text

from app import backup, cli
from app.bootstrap import MIGRATIONS, migrate
from app.config import Settings
from app.db import Database
from app.main import create_app
from app.models import AuditLog, LoginSession, StoredFile

NOW = datetime(2026, 12, 27, 3, 0, tzinfo=UTC)
# apiを乗っ取った人が、ログインの削除を取り消すために置くトリガー
TRIGGER = "CREATE TRIGGER keep BEFORE DELETE ON sessions BEGIN SELECT RAISE(IGNORE); END"
VIEW = "CREATE VIEW extra AS SELECT 1"
# 問い合わせが終わらないビュー
ENDLESS = (
    "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) "
    "SELECT n AS id, n AS login_id, n AS status, n AS is_admin, n AS password_hash,"
    " n AS totp_secret, n AS storage_name, n AS size FROM r"
)


def execute(path: Path, *statements: str) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        for statement in statements:
            db.execute(statement)


def replace_with_view(path: Path, table: str) -> None:
    with closing(sqlite3.connect(path)) as db:
        # 外部キーの参照先の名前を変えないようにする
        db.execute("PRAGMA legacy_alter_table=ON")
        db.execute(f"ALTER TABLE {table} RENAME TO moved")
        db.execute(f"CREATE VIEW {table} AS {ENDLESS}")
        db.commit()


@pytest.mark.parametrize("statement", [TRIGGER, VIEW])
def test_planted_triggers_and_views_stop_restore_and_key_replacement(
    world: World, statement: str
) -> None:
    settings = world.ctx.settings
    world.admin()
    clean = backup.backup(settings, world.ctx.now()).name
    world.clock.advance(minutes=1)
    execute(settings.db_path, statement)
    tainted = backup.backup(settings, world.ctx.now()).name
    world.ctx.db.close()
    key = settings.key_path.read_bytes()
    with pytest.raises(backup.BackupError, match="トリガーかビュー"):
        backup.restore(settings, tainted, world.ctx.now())
    with pytest.raises(backup.BackupError, match="トリガーかビュー"):
        cli.replace_key(settings, world.ctx.now())
    with pytest.raises(backup.BackupError, match="トリガーかビュー"):
        cli.end_sessions_of_everyone(settings, world.ctx.now(), disable_passwords=False)
    assert settings.key_path.read_bytes() == key
    # 書き換えられる前の世代からは、復元できる
    backup.restore(settings, clean, world.ctx.now())
    backup.check_schema(settings.db_path)


def test_sessions_that_survive_deletion_are_noticed(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """トリガーを見逃した場合に備え、削除できたことも確認する。"""
    settings = world.ctx.settings
    world.admin()
    execute(settings.db_path, TRIGGER)
    name = backup.backup(settings, world.ctx.now()).name
    world.ctx.db.close()
    monkeypatch.setattr(backup, "check_schema", lambda _: None)
    with pytest.raises(backup.BackupError, match="残っています"):
        backup.restore(settings, name, world.ctx.now())
    with pytest.raises(backup.BackupError, match="残っています"):
        cli.replace_key(settings, world.ctx.now())
    with pytest.raises(backup.BackupError, match="残っています"):
        cli.end_sessions_of_everyone(settings, world.ctx.now(), disable_passwords=False)


def rewrite_schema(path: Path, column: str, value: str, name: str) -> None:
    """sqlite_masterの値を、SQLiteが読み込める別の書き方に変える。"""
    with closing(sqlite3.connect(path)) as db:
        db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, False)
        db.execute("PRAGMA writable_schema=ON")
        db.execute(f"UPDATE sqlite_master SET {column} = {value} WHERE name = ?", (name,))
        db.commit()


@pytest.mark.parametrize("kind", ["'Trigger'", "CAST('trigger' AS BLOB)"])
def test_triggers_with_a_disguised_type_are_found(world: World, kind: str) -> None:
    path = world.ctx.settings.db_path
    world.admin()
    execute(path, TRIGGER)
    rewrite_schema(path, "type", kind, "keep")
    with pytest.raises(backup.BackupError, match="トリガーかビュー"):
        backup.check_schema(path)


@pytest.mark.parametrize(
    ("column", "value", "table"),
    [
        ("type", "'View'", "users"),
        ("name", "CAST('users' AS BLOB)", "users"),
        ("name", "'users' || char(0) || 'x'", "users"),
        ("type", "'view'", "messages"),
    ],
)
def test_disguised_views_stop_backup(world: World, column: str, value: str, table: str) -> None:
    settings = world.ctx.settings
    world.admin()
    replace_with_view(settings.db_path, table)
    rewrite_schema(settings.db_path, column, value, table)
    with pytest.raises(backup.BackupError, match=f"ビューに置き換えられています: {table}"):
        backup.backup(settings, world.ctx.now())


def test_views_in_the_current_database_do_not_hang_restore(world: World) -> None:
    settings = world.ctx.settings
    world.admin()
    name = backup.backup(settings, world.ctx.now()).name
    world.ctx.db.close()
    replace_with_view(settings.db_path, "users")
    started = time.monotonic()
    differences = backup.restore(settings, name, world.ctx.now())
    assert time.monotonic() - started < 10
    assert "現在のDBを読めない" in differences[0]
    backup.check_schema(settings.db_path)


def test_views_do_not_hang_backup(world: World) -> None:
    settings = world.ctx.settings
    world.admin()
    replace_with_view(settings.db_path, "files")
    with pytest.raises(backup.BackupError, match="ビューに置き換えられています: files"):
        backup.backup(settings, world.ctx.now())
    assert list(settings.backup_dir.glob("backup-*")) == []


def test_queries_on_the_database_have_a_time_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backup, "QUERY_SECONDS", 0.2)
    with (
        closing(backup._connect(tmp_path / "db")) as db,
        pytest.raises(sqlite3.OperationalError, match="interrupted"),
    ):
        db.execute(f"SELECT max(id) FROM ({ENDLESS})").fetchone()


def stored(world: World) -> tuple[Path, str]:
    with world.ctx.db.read() as db:
        file = db.scalars(select(StoredFile)).one()
    assert file.sha256 is not None
    return world.ctx.settings.files_dir / file.storage_name, file.sha256


def test_changed_attachments_and_database_are_detected(world: World) -> None:
    settings, admin = world.ctx.settings, world.admin()
    channel = world.channel(admin)
    world.upload(admin, channel, b"content")
    path, digest = stored(world)
    assert digest == hashlib.sha256(b"content").hexdigest()

    path.chmod(0o600)
    path.write_bytes(b"CONTENT")
    with pytest.raises(backup.BackupError, match="内容が、登録したときと異なります"):
        backup.backup(settings, world.ctx.now())
    assert list(settings.backup_dir.glob("backup-*")) == []
    path.write_bytes(b"content")
    copy = backup.backup(settings, world.ctx.now())
    world.ctx.db.close()

    (copy / "files" / path.name).write_bytes(b"CONTENT")
    with pytest.raises(backup.BackupError, match="内容が、登録したときと異なります"):
        backup.restore(settings, copy.name, world.ctx.now())
    (copy / "files" / path.name).write_bytes(b"content")

    database = copy / backup.DB_NAME
    original = database.read_bytes()
    execute(database, "UPDATE users SET display_name = 'x'")
    with pytest.raises(backup.BackupError, match="DBの内容が"):
        backup.restore(settings, copy.name, world.ctx.now())
    database.write_bytes(original)
    (copy / "manifest.json").write_text("broken")
    with pytest.raises(backup.BackupError, match="manifest"):
        backup.restore(settings, copy.name, world.ctx.now())


def test_data_from_before_the_hash_can_be_backed_up_and_restored(settings: Settings) -> None:
    settings.db_path.parent.mkdir(parents=True)
    settings.files_dir.mkdir(parents=True)
    db = Database(settings.db_path)
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    name = "a" * 64
    with db.write_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0006")
        for statement in [
            "INSERT INTO users (id, login_id, display_name, department, password_hash, status,"
            " is_admin, must_change_password, totp_last_step, failed_count, created_at)"
            " VALUES (1, 'u1', 'n', 'd', 'h', 'approved', 0, 0, 0, 0, '2026-12-25')",
            "INSERT INTO channels (id, created_by, created_at) VALUES (1, 1, '2026-12-25')",
            "INSERT INTO files (id, storage_name, uploader_id, channel_id, name, size, created_at)"
            f" VALUES ('f', '{name}', 1, 1, 'a.txt', 3, '2026-12-25')",
        ]:
            connection.execute(text(statement))
    db.close()
    (settings.files_dir / name).write_bytes(b"old")

    copy = backup.backup(settings, NOW)
    manifest = json.loads((copy / "manifest.json").read_text())
    # 以前のバージョンで取得したバックアップには、DBのハッシュもない
    del manifest["db_sha256"]
    (copy / "manifest.json").write_text(json.dumps(manifest))
    backup.restore(settings, copy.name, NOW)

    db = Database(settings.db_path)
    migrate(db)
    with db.read() as session:
        assert session.scalars(select(StoredFile)).one().sha256 is None
    db.close()
    # 更新した後も、値のないファイルを含めて取得と復元ができる
    later = backup.backup(settings, NOW.replace(hour=4))
    backup.restore(settings, later.name, NOW)


def test_ending_every_session_and_disabling_passwords(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    settings, admin = world.ctx.settings, world.admin()
    member = world.member(admin, MEMBER)
    assert member.get("/api/me").status_code == 200
    with pytest.raises(backup.BackupError, match="停止"):
        cli.end_sessions_of_everyone(settings, world.ctx.now(), disable_passwords=True)
    world.ctx.db.close()
    cli.end_sessions_of_everyone(settings, world.ctx.now(), disable_passwords=False)

    app = create_app(settings, clock=world.clock, scanner=FakeScanner(), background=False)
    after = World(app, world.clock, world.scanner, world.inspector)
    with app.state.context.db.read() as db:
        assert db.scalar(select(LoginSession).limit(1)) is None
    assert after.try_login(after.browser(), MEMBER, PASSWORD).status_code == 200
    app.state.context.db.close()

    cli.end_sessions_of_everyone(settings, world.ctx.now(), disable_passwords=True)
    app = create_app(settings, clock=world.clock, scanner=FakeScanner(), background=False)
    after = World(app, world.clock, world.scanner, world.inspector)
    for login_id in ["admin", MEMBER]:
        assert after.try_login(after.browser(), login_id, PASSWORD).status_code == 401
    with app.state.context.db.read() as db:
        entry = db.scalars(
            select(AuditLog).where(AuditLog.action == "sessions.ended").order_by(AuditLog.id.desc())
        ).first()
        assert entry is not None
        assert entry.detail == {"passwords_disabled": True}
        assert entry.attention is True
    capsys.readouterr()
    cli.recover_admin(app.state.context, "admin")
    assert "仮パスワード" in capsys.readouterr().out
    app.state.context.db.close()
