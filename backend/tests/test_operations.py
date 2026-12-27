from __future__ import annotations

import errno
import os
import re
import shutil
import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import MEMBER, PASSWORD, FakeClock, FakeScanner, World
from fastapi.testclient import TestClient
from sqlalchemy import delete, event, select, update
from sqlalchemy.orm import Session

from app import backup, cli, testdata
from app.main import create_app
from app.models import AuditLog, Channel, LoginSession, Message, StoredFile, TokenBatch, User

IMPOSTOR = "test9999"


def test_backup_and_restore(world: World) -> None:
    settings, admin = world.ctx.settings, world.admin()
    member = world.member(admin, MEMBER)
    channel = world.channel(member, admin)
    file = world.upload(member, channel, b"content").json()["id"]
    world.post(member, channel, "残る投稿", [file])
    name = backup.backup(settings, world.ctx.now()).name
    world.post(member, channel, "失われる投稿")
    unused = world.token(admin)
    admin.post(f"/api/admin/users/{member.user_id}/suspend")
    admin.post(f"/api/channels/{channel}/leave")
    last_audit = len(world.actions())

    with pytest.raises(backup.BackupError, match="停止"):
        backup.restore(settings, name, world.ctx.now())
    world.ctx.db.close()
    for path in settings.files_dir.iterdir():
        path.unlink()
    differences = backup.restore(settings, name, world.ctx.now())
    assert differences == [
        "admin: 1チャンネルで見られる範囲が広がる",
        "n0001: 状態 suspended → approved、1チャンネルで見られる範囲が広がる",
    ]

    app = create_app(settings, clock=FakeClock(), scanner=FakeScanner(), background=False)
    with app.state.context.db.read() as db:
        bodies = list(db.scalars(select(Message.body).where(Message.kind == "user")))
        assert bodies == ["残る投稿"]
        assert db.scalar(select(LoginSession).limit(1)) is None
        stored = db.get_one(StoredFile, file)
        latest = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
        assert (latest.action, latest.attention) == ("backup.restored", True)
        assert latest.id > last_audit
        assert latest.at == world.ctx.now()
        assert all(batch.revoked_at for batch in db.scalars(select(TokenBatch)))
    assert unused
    kept = next(settings.db_path.parent.glob("before-restore-*"))
    assert "user.suspended" in kept.read_bytes().decode("latin-1")
    assert (settings.files_dir / stored.storage_name).read_bytes() == b"content"
    app.state.context.db.close()


def test_damaged_backup_is_refused(world: World) -> None:
    settings, admin = world.ctx.settings, world.admin()
    channel = world.channel(world.member(admin, MEMBER), admin)
    world.upload(admin, channel, b"content")
    path = backup.backup(settings, world.ctx.now())
    world.ctx.db.close()
    next((path / "files").iterdir()).write_bytes(b"short")
    with pytest.raises(backup.BackupError):
        backup.restore(settings, path.name, world.ctx.now())
    with pytest.raises(backup.BackupError):
        backup.restore(settings, "../data", world.ctx.now())


def test_old_backups_are_rotated(world: World) -> None:
    settings = world.ctx.settings
    names = []
    for _ in range(settings.backup_keep + 2):
        world.clock.advance(minutes=1)
        names.append(backup.backup(settings, world.ctx.now()).name)
    assert [p.name for p in backup.list_backups(settings)] == names[2:]


def test_backup_needs_free_space(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, admin = world.ctx.settings, world.admin()
    channel = world.channel(world.member(admin, MEMBER), admin)
    world.upload(admin, channel, b"x" * 300_000)
    wal = settings.db_path.with_name(f"{settings.db_path.name}-wal")
    assert wal.stat().st_size > 0
    data = settings.db_path.stat().st_size + wal.stat().st_size + 300_000
    settings = replace(settings, min_free_bytes=1_000_000)

    usage = shutil.disk_usage(settings.data_dir)
    free = data + settings.min_free_bytes - 1
    monkeypatch.setattr(shutil, "disk_usage", lambda _: usage._replace(free=free))
    with pytest.raises(backup.BackupError, match=r"必要 \d+MB、空き \d+MB"):
        backup.backup(settings, world.ctx.now())
    assert list(settings.backup_dir.glob("backup-*")) == []
    free += 1
    backup.backup(settings, world.ctx.now())


@pytest.mark.parametrize(
    ("cause", "raised"),
    [
        (OSError(errno.ENOSPC, "No space left on device"), backup.BackupError),
        (KeyboardInterrupt(), KeyboardInterrupt),
    ],
)
def test_failed_backup_leaves_nothing(
    world: World,
    monkeypatch: pytest.MonkeyPatch,
    cause: BaseException,
    raised: type[BaseException],
) -> None:
    settings, admin = world.ctx.settings, world.admin()
    channel = world.channel(world.member(admin, MEMBER), admin)
    world.upload(admin, channel, b"content")

    def copy_file(directory: Path, name: str, size: int, digest: str | None, target: Path) -> None:
        target.write_bytes(b"cont")
        raise cause

    monkeypatch.setattr(backup, "_copy_file", copy_file)
    with pytest.raises(raised):
        backup.backup(settings, world.ctx.now())
    assert list(settings.backup_dir.glob("backup-*")) == []


def test_leftovers_are_removed_but_not_a_running_backup(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, admin = world.ctx.settings, world.admin()
    channel = world.channel(world.member(admin, MEMBER), admin)
    world.upload(admin, channel, b"content")
    leftover = settings.backup_dir / "backup-20260101T000000Z.partial"
    (leftover / "files").mkdir(parents=True)
    now, copy_file = world.ctx.now(), backup._copy_file

    def start_another(
        directory: Path, name: str, size: int, digest: str | None, target: Path
    ) -> None:
        with pytest.raises(backup.BackupError, match="実行中"):
            backup.backup(settings, now + timedelta(minutes=1))
        copy_file(directory, name, size, digest, target)

    monkeypatch.setattr(backup, "_copy_file", start_another)
    path = backup.backup(settings, now)
    assert not leftover.exists()
    assert list(settings.backup_dir.glob("backup-*")) == backup.list_backups(settings) == [path]


def test_backup_ignores_paths_outside_the_store(world: World) -> None:
    """apiが乗っ取られても、DBや保存先への細工で以前のバックアップを書き換えられない。"""
    settings, admin = world.ctx.settings, world.admin()
    channel = world.channel(world.member(admin, MEMBER), admin)
    world.upload(admin, channel, b"content")
    first = backup.backup(settings, world.ctx.now())
    before = (first / "chat.sqlite3").read_bytes()
    with world.ctx.db.read() as db:
        name = db.scalars(select(StoredFile.storage_name)).one()
    stored = settings.files_dir / name
    stored.unlink()
    stored.symlink_to(first / "chat.sqlite3")
    with pytest.raises(backup.BackupError, match="バックアップに失敗"):
        backup.backup(settings, world.ctx.now() + timedelta(minutes=1))
    stored.unlink()
    os.mkfifo(stored)
    with pytest.raises(backup.BackupError, match="大きさが一致しません"):
        backup.backup(settings, world.ctx.now() + timedelta(minutes=1))
    stored.unlink()
    stored.write_bytes(b"larger than recorded")
    with pytest.raises(backup.BackupError, match="大きさが一致しません"):
        backup.backup(settings, world.ctx.now() + timedelta(minutes=1))
    with world.ctx.db.write() as db:
        db.execute(update(StoredFile).values(size=-1))
    with pytest.raises(backup.BackupError, match="大きさが正しくありません"):
        backup.backup(settings, world.ctx.now() + timedelta(minutes=1))
    with world.ctx.db.write() as db:
        db.execute(update(StoredFile).values(storage_name=f"../../{first.name}/chat.sqlite3"))
    with pytest.raises(backup.BackupError, match="保存名"):
        backup.backup(settings, world.ctx.now() + timedelta(minutes=2))
    assert backup.list_backups(settings) == [first]
    assert (first / "chat.sqlite3").read_bytes() == before


def test_restore_does_not_trust_the_current_data(world: World, tmp_path: Path) -> None:
    """乗っ取られたapiがDBや添付ファイルの保存先に細工しても、バックアップのとおりに復元する。"""
    settings, admin = world.ctx.settings, world.admin()
    channel = world.channel(world.member(admin, MEMBER), admin)
    world.upload(admin, channel, b"content")
    name = backup.backup(settings, world.ctx.now()).name
    copy = settings.backup_dir / name / "chat.sqlite3"
    stored = settings.files_dir / next((copy.parent / "files").iterdir()).name
    with world.ctx.db.write() as db:
        changes = {"login_id": "\x1b[2Jfake", "is_admin": False}
        db.execute(update(User).where(User.login_id == "admin").values(changes))
        db.connection().exec_driver_sql(f"UPDATE sqlite_sequence SET seq = {2**63 - 1}")
    world.ctx.db.close()

    # 作業用の名前で先に置かれたWALとリンク、フォルダに置き換えられた保存先
    evil = tmp_path / "evil.sqlite3"
    shutil.copyfile(copy, evil)
    with closing(sqlite3.connect(evil)) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("UPDATE users SET password_hash = 'evil'")
        writer.commit()
        planted = settings.db_path.with_name("restoring")
        planted.mkdir()
        shutil.copyfile(f"{evil}-wal", planted / "chat.sqlite3-wal")
    outside = tmp_path / "outside"
    outside.mkdir()
    settings.files_dir.with_name("restoring").symlink_to(outside)
    stored.unlink()
    stored.mkdir()

    differences = backup.restore(settings, name, world.ctx.now())
    assert differences[0].startswith("?[2Jfake: ")
    assert stored.read_bytes() == b"content"
    assert not stored.is_symlink()
    assert outside.exists()
    assert list(outside.iterdir()) == []
    assert not planted.exists()
    with closing(sqlite3.connect(settings.db_path)) as db:
        assert db.execute("SELECT 1 FROM users WHERE password_hash = 'evil'").fetchone() is None
        highest = db.execute("SELECT max(seq) FROM sqlite_sequence").fetchone()[0]
        assert highest < 10_000


@pytest.mark.parametrize("damage", ["garbage", "types", "journal", "link"])
def test_restore_over_a_damaged_database(world: World, tmp_path: Path, damage: str) -> None:
    settings, admin = world.ctx.settings, world.admin()
    world.channel(world.member(admin, MEMBER), admin)
    name = backup.backup(settings, world.ctx.now()).name
    world.ctx.db.close()
    if damage == "garbage":
        settings.db_path.write_bytes(b"garbage" * 1000)
        with pytest.raises(backup.BackupError, match="壊れている"):
            cli.replace_key(settings, world.ctx.now())
    elif damage == "types":
        with closing(sqlite3.connect(settings.db_path)) as db, db:
            db.execute("UPDATE memberships SET visible_from = 'x'")
    elif damage == "journal":
        settings.db_path.with_name("chat.sqlite3-journal").mkdir()
    else:
        settings.db_path.rename(tmp_path / "elsewhere.sqlite3")
        settings.db_path.symlink_to(tmp_path / "elsewhere.sqlite3")
        with pytest.raises(backup.BackupError, match="保存先"):
            backup.backup(settings, world.ctx.now() + timedelta(minutes=1))
    differences = backup.restore(settings, name, world.ctx.now())
    assert "現在のDBを読めない" in differences[0]
    assert not settings.db_path.is_symlink()
    backup.check_database(settings.db_path)


def test_restore_keeps_other_runs_waiting(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, admin = world.ctx.settings, world.admin()
    channel = world.channel(world.member(admin, MEMBER), admin)
    world.upload(admin, channel, b"content")
    now, copyfile = world.ctx.now(), shutil.copyfile
    name = backup.backup(settings, now).name
    world.ctx.db.close()
    attempts = []

    def start_another(source: Path, target: Path) -> None:
        with pytest.raises(backup.BackupError, match="実行中"):
            backup.backup(settings, now + timedelta(minutes=1))
        attempts.append(target)
        copyfile(source, target)

    monkeypatch.setattr(shutil, "copyfile", start_another)
    backup.restore(settings, name, now)
    assert len(attempts) == 2


def test_recover_admin(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    admin = world.admin()
    capsys.readouterr()
    cli.recover_admin(world.ctx, "admin")
    found = re.search(r"仮パスワード: (\S+)", capsys.readouterr().out)
    assert found is not None
    assert admin.get("/api/me").status_code == 401
    assert world.login(world.browser(), "admin", found.group(1)) == "change_password"
    assert "admin.recovered" in world.actions()


def test_replaced_key_requires_new_enrollment(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    settings, admin = world.ctx.settings, world.admin()
    member = world.member(admin, MEMBER)
    # 認証アプリを登録する前の人は、交換した後もそのまま登録に進める
    world.register(admin, "n0002")
    decision = {"user_ids": [world.pending_id("n0002")], "approve": True}
    admin.post("/api/admin/applications/decide", json=decision)
    old_key = settings.key_path.read_bytes()
    with pytest.raises(backup.BackupError, match="停止"):
        cli.replace_key(settings, world.ctx.now())
    assert settings.key_path.read_bytes() == old_key
    world.ctx.db.close()

    # 鍵を戻せない場合と、前回の交換が途中で終わった場合にも実行できる
    settings.key_path.unlink()
    settings.key_path.with_name("totp.key.new").write_bytes(b"leftover")
    assert cli.replace_key(settings, world.ctx.now()) == 2
    assert [path.name for path in settings.key_dir.iterdir()] == ["totp.key"]
    assert settings.key_path.stat().st_mode & 0o777 == 0o600
    assert settings.key_path.read_bytes() != old_key

    app = create_app(settings, clock=world.clock, scanner=FakeScanner(), background=False)
    with TestClient(app):
        after = World(app, world.clock, world.scanner, world.inspector)
        assert "key.replaced" in after.actions()
        with app.state.context.db.read() as db:
            assert db.scalar(select(LoginSession).limit(1)) is None
        # パスワードだけでは、認証アプリの登録に進めない
        browser = after.browser()
        assert after.login(browser, MEMBER) == "totp"
        code = {"code": after.code(member.secret)}
        assert browser.post("/api/auth/totp", json=code).status_code == 400
        assert after.login(after.browser(), "n0002") == "enroll_totp"

        capsys.readouterr()
        cli.recover_admin(app.state.context, "admin")
        found = re.search(r"仮パスワード: (\S+)", capsys.readouterr().out)
        assert found is not None
        browser = after.browser()
        assert after.login(browser, "admin", found.group(1)) == "change_password"
        passwords = {"current_password": found.group(1), "new_password": PASSWORD}
        assert browser.post("/api/auth/password", json=passwords).json() == {"step": "enroll_totp"}
        after.enroll(browser)
        body = {"confirmation": "職員証を確認", **after.reauth(browser)}
        response = browser.post(f"/api/admin/users/{member.user_id}/reset-totp", json=body)
        assert response.status_code == 200, response.text
        assert after.login(after.browser(), MEMBER) == "enroll_totp"


def test_failed_key_replacement_keeps_the_old_key(world: World) -> None:
    settings, admin = world.ctx.settings, world.admin()
    old_key = settings.key_path.read_bytes()
    world.ctx.db.close()

    def fail(_: object) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    # 容量不足は、変更をまとめて書き込むコミットのときに起きる
    event.listen(Session, "before_commit", fail)
    try:
        with pytest.raises(backup.BackupError, match="もう一度"):
            cli.replace_key(settings, world.ctx.now())
    finally:
        event.remove(Session, "before_commit", fail)
    assert settings.key_path.read_bytes() == old_key
    app = create_app(settings, clock=world.clock, scanner=FakeScanner(), background=False)
    with TestClient(app):
        after = World(app, world.clock, world.scanner, world.inspector)
        browser, login_id = after.browser(), "admin"
        assert after.login(browser, login_id) == "totp"
        code = {"code": after.code(admin.secret)}
        assert browser.post("/api/auth/totp", json=code).json() == {"step": "ready"}


def test_recovered_admin_takes_over_channels(world: World) -> None:
    admin = world.admin()
    member, second = world.member(admin, MEMBER), world.member(admin, "n0002")
    # 権限を付与するとセッションが終わるため、先に作る
    channel = world.channel(second, member)
    admin.post(
        f"/api/admin/users/{second.user_id}/admin", json={"is_admin": True, **world.reauth(admin)}
    )
    # 停止しても退出しない、前のバージョンで停止した状態
    with world.ctx.db.write() as db:
        ids = [member.user_id, second.user_id]
        db.execute(update(User).where(User.id.in_(ids)).values(status="suspended"))
        db.execute(update(Channel).values(owner_id=member.user_id))
    cli.recover_admin(world.ctx, "n0002")
    with world.ctx.db.read() as db:
        assert db.get_one(Channel, channel).owner_id == second.user_id


def test_recover_refuses_members(world: World) -> None:
    world.member(world.admin(), MEMBER)
    with pytest.raises(SystemExit):
        cli.recover_admin(world.ctx, MEMBER)


def test_seed_and_test_code(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    admin = world.admin()
    capsys.readouterr()
    cli.seed(world.ctx, 12)
    found = re.search(r"パスワード +: (\S+)", capsys.readouterr().out)
    assert found is not None
    # 使用済みのコードを避けるため、待たずに2回続けてログインできる
    for _ in range(2):
        browser = world.browser()
        assert world.login(browser, "test0001", found.group(1)) == "totp"
        cli.test_code(world.ctx, "TEST0001")
        code = capsys.readouterr().out.split()[1]
        assert browser.post("/api/auth/totp", json={"code": code}).json() == {"step": "ready"}
    assert browser.get("/api/channels").json()[0]["member_count"] == 10
    cli.test_code(world.ctx, "test0001")
    wait = re.search(r"使い切りました。(\d+)秒後", capsys.readouterr().out)
    assert wait is not None
    world.clock.advance(seconds=int(wait.group(1)) - 1)
    cli.test_code(world.ctx, "test0001")
    assert "1秒後" in capsys.readouterr().out
    world.clock.advance(seconds=1)
    cli.test_code(world.ctx, None)
    codes = capsys.readouterr().out.splitlines()
    assert len(codes) == 13
    assert all(re.match(r"test(\d{4}|admin)  \d{6}  ", line) for line in codes)
    tester = world.browser()
    assert world.login(tester, "testadmin", found.group(1)) == "totp"
    code = codes[-1].split()[1]
    assert tester.post("/api/auth/totp", json={"code": code}).json() == {"step": "ready"}
    assert tester.post("/api/admin/users", json={}).status_code == 200
    assert "users.seeded" in world.actions()
    with pytest.raises(SystemExit):
        cli.seed(world.ctx, 12)

    # 所属名を合わせて申請しても、テスト用のユーザとは扱わない
    world.register(admin, IMPOSTOR, department="テスト部門1")
    pending = {"user_ids": [world.pending_id(IMPOSTOR)], "approve": True}
    admin.post("/api/admin/applications/decide", json=pending)
    impostor = world.browser()
    world.login(impostor, IMPOSTOR)
    world.enroll(impostor)
    for login_id in [IMPOSTOR, "admin", "nobody"]:
        with pytest.raises(SystemExit):
            cli.test_code(world.ctx, login_id)


def test_users_are_created_on_startup_only_when_configured(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = replace(world.ctx.settings, test_users=3)
    world.ctx.db.close()
    for expected in [1, 0]:
        app = create_app(settings, clock=FakeClock(), scanner=FakeScanner(), background=False)
        with TestClient(app):
            output = capsys.readouterr().out
        assert output.count("テスト用のユーザを作成しました") == expected
        with app.state.context.db.read() as db:
            ids = list(db.scalars(select(User.login_id).order_by(User.login_id)))
        assert ids == ["admin", "test0001", "test0002", "test0003", "testadmin"]


def test_users_do_not_replace_existing_ones(world: World) -> None:
    world.member(world.admin(), "test0002")
    assert testdata.create_users(world.ctx, 3) is None
    assert testdata.find_users(world.ctx, None) == []


def test_missing_test_admin_is_added(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    cli.seed(world.ctx, 3)
    with world.ctx.db.write() as db:
        db.execute(delete(User).where(User.login_id == "testadmin"))
    created = testdata.create_users(world.ctx, 3)
    assert created is not None
    assert created.login_ids == ["testadmin"]
    testdata.announce(created)
    assert "一般ユーザのID : （作成済み）" in capsys.readouterr().out
    assert testdata.create_users(world.ctx, 3) is None


def test_no_code_or_user_exists_by_default(world: World) -> None:
    with world.ctx.db.read() as db:
        assert list(db.scalars(select(User.login_id))) == ["admin"]


def test_cli_uses_environment(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = world.ctx.settings
    for name, path in [
        ("DATA_DIR", settings.data_dir),
        ("KEY_DIR", settings.key_dir),
        ("BACKUP_DIR", settings.backup_dir),
    ]:
        monkeypatch.setitem(os.environ, name, str(path))
    # バックアップ用のコンテナには鍵を置かない
    settings.key_path.unlink()
    cli.main(["backup"])
    assert len(backup.list_backups(settings)) == 1
    assert not settings.key_path.exists()
