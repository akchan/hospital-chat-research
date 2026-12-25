from __future__ import annotations

import asyncio
import json
import socket
from dataclasses import replace
from pathlib import Path
from threading import Thread

import pytest
from argon2 import PasswordHasher
from conftest import MEMBER, Browser, World

from app import security
from app.channels import notify, publish_reads
from app.config import Settings
from app.deps import find_session
from app.hub import RECONNECT, Hub
from app.models import SyslogState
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
    item = {"at": "2026-12-25T03:00:00+00:00", "attention": True, "detail": {"n": "確認"}}
    raw = format_message(item, "api").decode()
    assert raw.startswith("<108>1 2026-12-25T03:00:00+00:00 api hospital-chat - audit - \ufeff{")
    assert json.loads(raw.split("\ufeff")[1]) == item


def test_syslog_resumes_after_disconnection(world: World, admin: Browser) -> None:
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

    admin.get("/api/admin/audit")
    with pytest.raises(OSError):
        forwarder.forward_batch()
    with world.ctx.db.read() as db:
        assert db.get_one(SyslogState, 1).last_sent_id == count
