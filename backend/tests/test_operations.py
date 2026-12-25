from __future__ import annotations

import os
import re

import pytest
from conftest import MEMBER, FakeClock, FakeScanner, World
from sqlalchemy import select

from app import backup, cli
from app.main import create_app
from app.models import AuditLog, LoginSession, Message, StoredFile, TokenBatch, User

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
        "n0001: 状態 suspended → approved",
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


def test_recover_admin(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    admin = world.admin()
    capsys.readouterr()
    cli.recover_admin(world.ctx, "admin")
    found = re.search(r"仮パスワード: (\S+)", capsys.readouterr().out)
    assert found is not None
    assert admin.get("/api/me").status_code == 401
    assert world.login(world.browser(), "admin", found.group(1)) == "change_password"
    assert "admin.recovered" in world.actions()


def test_recover_refuses_members(world: World) -> None:
    world.member(world.admin(), MEMBER)
    with pytest.raises(SystemExit):
        cli.recover_admin(world.ctx, MEMBER)


def test_seed_and_test_code(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    admin = world.admin()
    capsys.readouterr()
    cli.seed(world.ctx, 12)
    found = re.search(r"パスワード: (\S+)", capsys.readouterr().out)
    assert found is not None
    browser = world.browser()
    assert world.login(browser, "test0001", found.group(1)) == "totp"
    cli.test_code(world.ctx, "test0001")
    code = capsys.readouterr().out.strip()
    assert browser.post("/api/auth/totp", json={"code": code}).json() == {"step": "ready"}
    assert browser.get("/api/channels").json()[0]["member_count"] == 10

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
    cli.main(["backup"])
    assert len(backup.list_backups(settings)) == 1
