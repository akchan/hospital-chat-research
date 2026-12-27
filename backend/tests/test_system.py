from __future__ import annotations

import asyncio
import errno
import json
import socket
from dataclasses import replace
from pathlib import Path
from threading import Thread

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from argon2 import PasswordHasher
from conftest import MEMBER, Browser, World
from sqlalchemy import select, text

from app import audit, security
from app.bootstrap import MIGRATIONS
from app.channels import notify, publish_reads
from app.config import Settings
from app.db import Database
from app.deps import find_session
from app.hub import RECONNECT, Hub
from app.models import AuditLog, Base, SyslogState
from app.syslog import SyslogForwarder, format_message


def test_production_hash_strength() -> None:
    hasher = PasswordHasher()
    assert hasher.memory_cost >= 64 * 1024
    assert hasher.time_cost >= 3
    assert hasher.type.name == "ID"


def test_missing_key_stops_startup(tmp_path: Path) -> None:
    path = tmp_path / "keys" / "totp.key"
    key = security.load_key(path, allow_create=True)
    assert security.load_key(path, allow_create=False) == key
    assert path.stat().st_mode & 0o777 == 0o600
    path.unlink()
    with pytest.raises(RuntimeError):
        security.load_key(path, allow_create=False)


def test_secret_cannot_be_moved_between_users() -> None:
    box = security.SecretBox(b"k" * 32)
    with pytest.raises(RuntimeError):
        box.decrypt(box.encrypt("secret", "totp:1"), "totp:2")


def test_existing_channels_get_owner(tmp_path: Path) -> None:
    db = Database(tmp_path / "chat.sqlite3")
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    with db.write_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0001")
        for user, status in [(1, "approved"), (2, "suspended"), (3, "approved"), (4, "approved")]:
            connection.execute(
                text(
                    "INSERT INTO users (id, login_id, display_name, department, password_hash,"
                    " status, is_admin, must_change_password, totp_last_step, failed_count,"
                    " created_at) VALUES (:id, 'u' || :id, 'n', 'd', 'h', :status, 0, 0, 0, 0,"
                    " '2026-12-25')"
                ),
                {"id": user, "status": status},
            )
        # チャンネルごとの (参加者, 退出済みか)。作成者はどれも1
        for channel, members in {
            1: [(3, False), (1, False)],
            2: [(1, True), (2, False), (4, False), (3, False)],
            3: [(1, True)],
        }.items():
            connection.execute(
                text("INSERT INTO channels (id, created_by, created_at) VALUES (:id, 1, '2026')"),
                {"id": channel},
            )
            for user, left in members:
                connection.execute(
                    text(
                        "INSERT INTO memberships (channel_id, user_id, joined_at, left_at,"
                        " visible_from, last_read_id) VALUES (:channel, :user, '2026', :left, 1, 0)"
                    ),
                    {"channel": channel, "user": user, "left": "2026" if left else None},
                )
        command.upgrade(config, "head")
        owners = connection.execute(text("SELECT owner_id FROM channels ORDER BY id")).scalars()
        assert list(owners) == [1, 4, None]
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
        command.downgrade(config, "0001")
        assert len(connection.execute(text("SELECT * FROM memberships")).all()) == 7
    db.close()


def test_sessions_survive_the_table_rebuild(tmp_path: Path) -> None:
    db = Database(tmp_path / "chat.sqlite3")
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    with db.write_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0002")
        connection.execute(
            text(
                "INSERT INTO users (id, login_id, display_name, department, password_hash, status,"
                " is_admin, must_change_password, totp_last_step, failed_count, created_at)"
                " VALUES (1, 'u1', 'n', 'd', 'h', 'approved', 0, 0, 0, 0, '2026-12-25')"
            )
        )
        insert = text(
            "INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, totp_verified,"
            " totp_pending) VALUES (:hash, 1, '2026-12-25', '2026-12-25', 1, 'p')"
        )
        for name in ["a", "b"]:
            connection.execute(insert, {"hash": name})
        before = connection.execute(text("SELECT * FROM sessions")).all()
        command.upgrade(config, "head")
        assert connection.execute(text("SELECT * FROM sessions")).all() == before
        connection.execute(text("DELETE FROM sessions"))
        connection.execute(insert, {"hash": "c"})
        assert connection.execute(text("SELECT id FROM sessions")).scalar() == 3
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
        assert not connection.execute(text("PRAGMA foreign_key_check")).all()
        command.downgrade(config, "0002")
        assert connection.execute(text("SELECT token_hash FROM sessions")).scalar() == "c"
    db.close()


def test_hub_delivers_only_to_targets() -> None:
    async def scenario() -> None:
        hub = Hub()
        first, second = hub.subscribe(1, 10), hub.subscribe(2, 20)
        hub.publish([1], {"type": "channel", "channel_id": 5})
        hub.publish([1, 2], {"type": "posted", "channel_id": 5})
        hub.mark_read(5)
        hub.mark_read(5)
        assert hub.take_reads() == {5}
        assert hub.take_reads() == set()
        hub.close(user_id=2)
        await asyncio.sleep(0)
        assert [first.queue.get_nowait() for _ in range(first.queue.qsize())] == [
            {"type": "channel", "channel_id": 5},
            {"type": "posted", "channel_id": 5},
        ]
        assert [second.queue.get_nowait() for _ in range(second.queue.qsize())] == [
            {"type": "posted", "channel_id": 5},
            None,
        ]

    asyncio.run(scenario())


def test_read_counts_are_sent_only_for_visible_messages(world: World, admin: Browser) -> None:
    alice, bob = world.member(admin, "alice"), world.member(admin, "bob")
    channel = world.channel(alice, admin)
    old = world.post(alice, channel, "招待前").json()["id"]
    alice.post(f"/api/channels/{channel}/invite", json={"user_ids": [bob.user_id]})
    new = world.post(alice, channel, "招待後").json()["id"]
    bob.post(f"/api/channels/{channel}/read", json={"message_id": new})

    async def scenario() -> tuple[dict, dict]:
        first = world.ctx.hub.subscribe(alice.user_id, 1)
        second = world.ctx.hub.subscribe(bob.user_id, 2)
        publish_reads(world.ctx)
        await asyncio.sleep(0)
        world.ctx.hub.unsubscribe(first)
        world.ctx.hub.unsubscribe(second)
        return first.queue.get_nowait(), second.queue.get_nowait()

    to_alice, to_bob = asyncio.run(scenario())
    assert to_alice["counts"][str(new)] == 1
    assert to_alice["counts"][str(old)] == 0
    assert str(old) not in to_bob["counts"]
    # 誰が読んだかは送らない
    assert set(to_bob) == {"type", "channel_id", "counts"}


def test_hub_overflow_requests_resync() -> None:
    async def scenario() -> None:
        hub = Hub()
        subscriber = hub.subscribe(1, 1)
        for n in range(201):
            hub.publish([1], {"n": n})
        await asyncio.sleep(0)
        assert subscriber.queue.get_nowait() == {"type": "resync"}

    asyncio.run(scenario())


def test_own_stream_reconnects_after_password_change() -> None:
    async def scenario() -> None:
        hub = Hub()
        own, other = hub.subscribe(1, 10), hub.subscribe(1, 11)
        hub.close(user_id=1, renewed_session_id=10)
        await asyncio.sleep(0)
        assert own.queue.get_nowait() is RECONNECT
        assert other.queue.get_nowait() is None

    asyncio.run(scenario())


def test_session_lookup_is_the_same_for_events(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    token = member.cookies["session"]
    with world.ctx.db.read() as db:
        found = find_session(world.ctx, db, token)
    assert found is not None
    assert found[2] == "ready"
    admin.post(f"/api/admin/users/{member.user_id}/suspend")
    with world.ctx.db.read() as db:
        assert find_session(world.ctx, db, token) is None
    notify(world.ctx, [member.user_id], 1)


def test_syslog_format() -> None:
    item = {"at": "2026-12-25T03:00:00+00:00", "attention": True, "detail": {"reason": "確認"}}
    raw = format_message(item, "api").decode()
    assert raw.startswith("<108>1 2026-12-25T03:00:00+00:00 api hospital-chat - audit - \ufeff{")
    assert json.loads(raw.split("\ufeff")[1]) == item


def test_syslog_resumes_after_disconnection(
    world: World, admin: Browser, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.syslog.CONFIRM_SECONDS", 0)
    server = socket.create_server(("127.0.0.1", 0))
    settings: Settings = replace(
        world.ctx.settings,
        syslog_host="127.0.0.1",
        syslog_port=server.getsockname()[1],
        syslog_protocol="tcp",
    )
    received: list[bytes] = []

    def receive() -> None:
        conn, _ = server.accept()
        with conn:
            while data := conn.recv(65536):
                received.append(data)

    thread = Thread(target=receive)
    thread.start()
    forwarder = SyslogForwarder(settings, world.ctx.db)
    count = forwarder.forward_batch()
    assert count == len(world.actions())
    assert forwarder.forward_batch() == 0
    forwarder.disconnect()
    thread.join(5)
    server.close()
    text = b"".join(received).decode()
    length, rest = text.split(" ", 1)
    assert rest.encode()[: int(length)].endswith(b"}")

    admin.post("/api/admin/audit", json={})
    with pytest.raises(OSError):
        forwarder.forward_batch()
    with world.ctx.db.read() as db:
        assert db.get_one(SyslogState, 1).last_sent_id == count


def test_names_in_old_rename_events_are_erased(tmp_path: Path) -> None:
    db = Database(tmp_path / "chat.sqlite3")
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    with db.write_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0005")
        connection.execute(
            text(
                "INSERT INTO users (id, login_id, display_name, department, password_hash, status,"
                " is_admin, must_change_password, totp_last_step, failed_count, created_at)"
                " VALUES (1, 'u1', 'n', 'd', 'h', 'approved', 0, 0, 0, 0, '2026-12-25')"
            )
        )
        connection.execute(
            text("INSERT INTO channels (id, created_by, created_at) VALUES (1, 1, '2026')")
        )
        for kind, body in [("renamed", "UNIQUE-OLD-CHANNEL-NAME"), ("user", "本文")]:
            connection.execute(
                text(
                    "INSERT INTO messages (channel_id, author_id, kind, body, created_at)"
                    " VALUES (1, 1, :kind, :body, '2026')"
                ),
                {"kind": kind, "body": body},
            )
    with db.write_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        bodies = connection.execute(text("SELECT body FROM messages ORDER BY id")).scalars()
        assert list(bodies) == ["", "本文"]
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []
    # 起動後の定期処理で、WALに残る以前の内容も消える
    assert db.purge_wal()
    db.close()
    for path in tmp_path.iterdir():
        assert b"UNIQUE-OLD-CHANNEL-NAME" not in path.read_bytes()


class FakeTime:
    def __init__(self) -> None:
        self.current = 1000.0

    def monotonic(self) -> float:
        return self.current


class Receiver:
    """1回の接続を受けて、読んだ内容を残すsyslogサーバ。"""

    def __init__(self) -> None:
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        self.received: list[bytes] = []
        self._thread = Thread(target=self._receive)
        self._thread.start()

    def _receive(self) -> None:
        conn, _ = self.server.accept()
        with conn:
            while data := conn.recv(65536):
                self.received.append(data)

    def ids(self) -> list[int]:
        self._thread.join(5)
        self.server.close()
        bodies = b"".join(self.received).decode().split("\ufeff")[1:]
        return [json.JSONDecoder().raw_decode(body)[0]["id"] for body in bodies]


def last_sent(world: World) -> int:
    with world.ctx.db.read() as db:
        state = db.get(SyslogState, 1)
        return state.last_sent_id if state else 0


def test_syslog_marks_records_sent_only_after_a_while(
    world: World, admin: Browser, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = FakeTime()
    monkeypatch.setattr("app.syslog.time", clock)
    count = len(world.actions())
    first = Receiver()
    settings = replace(
        world.ctx.settings, syslog_host="127.0.0.1", syslog_port=first.port, syslog_protocol="tcp"
    )
    forwarder = SyslogForwarder(settings, world.ctx.db)
    assert forwarder.forward_batch() == count
    assert last_sent(world) == 0
    # 同じ接続では、送り直さない
    assert forwarder.forward_batch() == 0
    conn = forwarder._socket
    assert conn is not None
    assert conn.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)

    # 送信済みにする前に切れた場合は、最初から送り直す
    clock.current += 59
    forwarder.disconnect()
    assert first.ids() == list(range(1, count + 1))
    second = Receiver()
    forwarder = SyslogForwarder(replace(settings, syslog_port=second.port), world.ctx.db)
    assert forwarder.forward_batch() == count
    clock.current += 60
    assert forwarder.forward_batch() == 0
    assert last_sent(world) == count
    forwarder.disconnect()
    assert second.ids() == list(range(1, count + 1))


def test_syslog_notices_an_unresponsive_server(world: World) -> None:
    """keepaliveなどの期限切れはTimeoutErrorになるため、読むものがない場合と区別する。"""

    class Expired(socket.socket):
        def recv(self, *_: object) -> bytes:
            raise TimeoutError(errno.ETIMEDOUT, "Connection timed out")

    settings = replace(world.ctx.settings, syslog_host="127.0.0.1", syslog_protocol="tcp")
    forwarder = SyslogForwarder(settings, world.ctx.db)
    with Expired() as conn:
        forwarder._socket = conn
        with pytest.raises(TimeoutError):
            forwarder._check_alive()


def test_large_records_do_not_stop_udp_forwarding(world: World, admin: Browser) -> None:
    with world.ctx.db.write() as db:
        audit.record(
            db,
            world.ctx.now(),
            "user.left_all",
            actor_id=None,
            ip=None,
            channels=list(range(20_000)),
        )
        audit.record(db, world.ctx.now(), "logout", actor_id=None, ip=None)
    count = len(world.actions())
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        settings = replace(
            world.ctx.settings,
            syslog_host="127.0.0.1",
            syslog_port=server.getsockname()[1],
            syslog_protocol="udp",
        )
        forwarder = SyslogForwarder(settings, world.ctx.db)
        assert forwarder.forward_batch() == count
        received = [server.recv(65536).decode() for _ in range(count)]
        forwarder.disconnect()
    assert last_sent(world) == count
    large = json.loads(received[-2].split("\ufeff")[1])
    assert large["detail"] == {"truncated": True}
    assert json.loads(received[-1].split("\ufeff")[1])["action"] == "logout"


def test_leaving_many_channels_is_recorded_in_parts(
    world: World, admin: Browser, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.routers.admin.LEFT_PER_RECORD", 2)
    member = world.member(admin, MEMBER)
    channels = [world.channel(member) for _ in range(5)]
    admin.post(f"/api/admin/users/{member.user_id}/leave-all")
    admin.post(f"/api/admin/users/{member.user_id}/leave-all")
    with world.ctx.db.read() as db:
        entries = db.scalars(
            select(AuditLog).where(AuditLog.action == "user.left_all").order_by(AuditLog.id)
        )
        parts = [entry.detail["channels"] for entry in entries]
    assert parts == [channels[:2], channels[2:4], channels[4:], []]
