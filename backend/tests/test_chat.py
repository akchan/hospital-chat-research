from __future__ import annotations

import json
import sqlite3
import time
from datetime import timedelta
from typing import Any
from urllib.parse import quote

import pytest
from conftest import MEMBER, Browser, World
from sqlalchemy import event, select, update

from app import maintenance, views
from app.models import Channel, ChannelView, Message, User
from app.routers.chat import MAX_UNREAD
from app.throttle import Quota

ALICE, CAROL = "alice", "carol"


@pytest.fixture
def alice(world: World, admin: Browser) -> Browser:
    return world.member(admin, ALICE)


@pytest.fixture
def bob(world: World, admin: Browser) -> Browser:
    return world.member(admin, "bob")


def messages(browser: Browser, channel: int) -> list[dict]:
    response = browser.get(f"/api/channels/{channel}/messages")
    assert response.status_code == 200, response.text
    return response.json()["messages"]


def test_non_member_cannot_reach_anything(
    world: World, admin: Browser, alice: Browser, bob: Browser
) -> None:
    channel = world.channel(alice, bob, name="秘密の相談")
    message = world.post(alice, channel, "本文").json()["id"]
    file = world.upload(alice, channel, b"data").json()["id"]
    # 管理者も、参加していなければ一般ユーザと同じ扱いになる
    for outsider in [admin, world.member(admin, MEMBER)]:
        for method, path, body in [
            ("GET", f"/api/channels/{channel}", None),
            ("PATCH", f"/api/channels/{channel}", {"name": "x"}),
            ("GET", f"/api/channels/{channel}/messages", None),
            (
                "POST",
                f"/api/channels/{channel}/messages",
                {"body": "x", "client_id": "client-xyz"},
            ),
            ("POST", f"/api/channels/{channel}/invite", {"user_ids": [outsider.user_id]}),
            ("POST", f"/api/channels/{channel}/leave", None),
            ("POST", f"/api/channels/{channel}/owner", {"user_id": outsider.user_id}),
            ("POST", f"/api/channels/{channel}/remove", {"user_id": alice.user_id}),
            ("POST", f"/api/channels/{channel}/read", {"message_id": message}),
            ("POST", f"/api/channels/{channel}/files", None),
            ("DELETE", f"/api/messages/{message}", None),
            ("PUT", f"/api/messages/{message}/reactions/like", None),
            ("GET", f"/api/files/{file}", None),
            ("DELETE", f"/api/files/{file}", None),
        ]:
            response = outsider.request(method, path, json=body)
            assert response.status_code == 404, (method, path, response.text)
        assert outsider.get("/api/channels").json() == []
        params = {"exclude_channel": channel}
        assert outsider.post("/api/users", json=params).status_code == 404


def test_missing_channel_looks_the_same(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(bob, alice)
    alice.post(f"/api/channels/{channel}/leave")
    existing = alice.get(f"/api/channels/{channel}")
    missing = alice.get("/api/channels/99999")
    assert (existing.status_code, existing.text) == (missing.status_code, missing.text)


def test_invited_user_sees_only_later_messages(
    world: World, admin: Browser, alice: Browser, bob: Browser
) -> None:
    channel = world.channel(alice, admin)
    old = world.post(alice, channel, "招待前").json()["id"]
    file = world.upload(alice, channel, b"data").json()["id"]
    world.post(alice, channel, "招待前の添付", [file])
    alice.post(f"/api/channels/{channel}/invite", json={"user_ids": [bob.user_id]})
    world.post(alice, channel, "招待後")
    assert [m["body"] for m in messages(bob, channel)] == ["招待後", ""]
    assert messages(bob, channel)[1]["kind"] == "invited"
    assert bob.get(f"/api/files/{file}").status_code == 404
    assert bob.put(f"/api/messages/{old}/reactions/like").status_code == 404
    older = bob.get(f"/api/channels/{channel}/messages", params={"before": old + 1})
    assert older.json()["messages"] == []


def test_rejoined_user_sees_only_messages_after_rejoining(
    world: World, alice: Browser, bob: Browser
) -> None:
    channel = world.channel(alice, bob)
    world.post(alice, channel, "退出前")
    assert bob.post(f"/api/channels/{channel}/leave").status_code == 200
    assert bob.get(f"/api/channels/{channel}/messages").status_code == 404
    world.post(alice, channel, "不在中")
    alice.post(f"/api/channels/{channel}/invite", json={"user_ids": [bob.user_id]})
    world.post(alice, channel, "再参加後")
    assert [m["body"] for m in messages(bob, channel)] == ["再参加後", ""]


def test_paging(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    for n in range(60):
        world.post(alice, channel, f"{n}")
    first = bob.get(f"/api/channels/{channel}/messages").json()
    assert len(first["messages"]) == 50
    assert first["more"] is True
    second = bob.get(
        f"/api/channels/{channel}/messages", params={"before": first["messages"][-1]["id"]}
    ).json()
    assert len(second["messages"]) == 11
    assert second["more"] is False


def test_only_new_messages_can_be_fetched(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    first = world.post(alice, channel, "1").json()["id"]
    world.post(alice, channel, "2")
    url = f"/api/channels/{channel}/messages"
    assert [m["body"] for m in bob.get(url, params={"after": first}).json()["messages"]] == ["2"]
    bob.post(f"/api/channels/{channel}/leave")
    alice.post(f"/api/channels/{channel}/invite", json={"user_ids": [bob.user_id]})
    shown = bob.get(url, params={"after": first}).json()["messages"]
    assert [m["kind"] for m in shown] == ["invited"]


def test_view_survives_until_idle(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    messages(bob, channel)
    views.flush(world.ctx)
    messages(bob, channel)
    world.clock.advance(minutes=4)
    maintenance.run_once(world.ctx)
    assert "channel.viewed" not in world.actions()
    world.clock.advance(minutes=2)
    maintenance.run_once(world.ctx)
    assert world.actions().count("channel.viewed") == 1


def test_resent_message_is_stored_once(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    body = {"body": "一度だけ", "client_id": "client-same"}
    url = f"/api/channels/{channel}/messages"
    assert alice.post(url, json=body).json() == alice.post(url, json=body).json()
    assert [m["body"] for m in messages(bob, channel)].count("一度だけ") == 1


def test_message_limits(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    assert world.post(alice, channel, "あ" * 4000).status_code == 201
    assert world.post(alice, channel, "あ" * 4001).status_code == 422
    assert world.post(alice, channel, "  \n ").status_code == 400


def test_channel_is_new_until_opened(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    url = f"/api/channels/{channel}"

    def is_new() -> bool:
        return bob.get("/api/channels").json()[0]["is_new"]

    assert is_new()
    bob.post(f"{url}/read", json={"message_id": messages(bob, channel)[0]["id"]})
    assert not is_new()
    world.post(alice, channel, "続き")
    assert not is_new()
    # 退出した後に招待し直されると、もう一度印を付ける
    bob.post(f"{url}/leave")
    alice.post(f"{url}/invite", json={"user_ids": [bob.user_id]})
    assert is_new()


def test_read_count_and_unread(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    message = world.post(alice, channel, "読んで").json()["id"]
    assert bob.get("/api/channels").json()[0]["unread"] == 1
    assert alice.get("/api/channels").json()[0]["unread"] == 0
    assert messages(alice, channel)[0]["read_count"] == 0
    bob.post(f"/api/channels/{channel}/read", json={"message_id": message})
    alice.post(f"/api/channels/{channel}/read", json={"message_id": message})
    # 投稿者自身は数えない
    assert messages(alice, channel)[0]["read_count"] == 1
    assert bob.get("/api/channels").json()[0]["unread"] == 0


def test_unread_count_stops_at_the_limit(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    with world.ctx.db.write() as db:
        db.add_all(
            Message(
                channel_id=channel,
                author_id=alice.user_id,
                kind="user",
                body="連絡",
                created_at=world.ctx.now(),
            )
            for _ in range(MAX_UNREAD + 5)
        )
    assert bob.get("/api/channels").json()[0]["unread"] == MAX_UNREAD


def test_read_position_cannot_exceed_latest(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    bob.post(f"/api/channels/{channel}/read", json={"message_id": 10**9})
    world.post(alice, channel, "あとから")
    assert messages(alice, channel)[0]["read_count"] == 0


def test_reactions_show_counts_but_not_names(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    message = world.post(alice, channel, "どうぞ").json()["id"]
    for _ in range(2):
        assert bob.put(f"/api/messages/{message}/reactions/heart").status_code == 200
    assert bob.put(f"/api/messages/{message}/reactions/skull").status_code == 400
    assert alice.put(f"/api/messages/{message}/reactions/heart").status_code == 400
    shown = messages(alice, channel)[0]["reactions"]
    assert shown == [{"kind": "heart", "count": 1, "mine": False}]
    assert messages(bob, channel)[0]["reactions"][0]["mine"] is True
    bob.delete(f"/api/messages/{message}/reactions/heart")
    assert messages(alice, channel)[0]["reactions"] == []


def test_only_author_can_delete(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    message = world.post(alice, channel, "取り消す予定").json()["id"]
    assert bob.delete(f"/api/messages/{message}").status_code == 403
    assert alice.delete(f"/api/messages/{message}").status_code == 200
    shown = messages(bob, channel)[0]
    assert (shown["deleted"], shown["body"]) == (True, "")
    assert bob.get("/api/channels").json()[0]["unread"] == 0
    assert bob.put(f"/api/messages/{message}/reactions/like").status_code == 400


def test_system_message_cannot_be_deleted(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    created = messages(alice, channel)[-1]
    assert created["kind"] == "created"
    assert alice.delete(f"/api/messages/{created['id']}").status_code == 403


def test_deleted_text_is_not_left_on_disk(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    marker = "UNIQUE-DELETED-TEXT-"
    file = world.upload(alice, channel, b"attached", "UNIQUE-FILE-NAME.bin").json()["id"]
    message = world.post(alice, channel, marker * 150, [file]).json()["id"]
    alice.delete(f"/api/messages/{message}")
    path = world.ctx.settings.db_path
    raw = path.read_bytes() + path.with_name(path.name + "-wal").read_bytes()
    assert marker.encode() not in raw
    assert b"UNIQUE-FILE-NAME" not in raw
    assert list(world.ctx.settings.files_dir.iterdir()) == []


def test_rename_and_default_title(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    assert alice.get("/api/channels").json()[0]["title"] == "職員bob"
    assert bob.get("/api/channels").json()[0]["title"] == "職員alice"
    bob.patch(f"/api/channels/{channel}", json={"name": "3階病棟"})
    assert alice.get("/api/channels").json()[0]["title"] == "3階病棟"
    assert alice.patch(f"/api/channels/{channel}", json={"name": "a\u202eb"}).status_code == 400


def test_channel_list_does_not_load_every_member(
    world: World, admin: Browser, alice: Browser, bob: Browser
) -> None:
    others = [world.member(admin, f"n{n:04}") for n in range(6)]
    unnamed = world.channel(alice, bob)
    for user in others:
        alice.post(f"/api/channels/{unnamed}/invite", json={"user_ids": [user.user_id]})
    named = world.channel(alice, *others, name="3階病棟")
    others[0].post(f"/api/channels/{unnamed}/leave")
    executed: list[tuple[str, tuple]] = []

    def remember(*args: Any) -> None:
        executed.append((args[2], args[3]))

    event.listen(world.ctx.db.read_engine, "before_cursor_execute", remember)
    result = alice.get("/api/channels").json()
    event.remove(world.ctx.db.read_engine, "before_cursor_execute", remember)

    assert [(c["id"], c["title"], c["member_count"]) for c in result] == [
        (unnamed, "職員bob、職員n0001、職員n0002、職員n0003 ほか2人", 7),
        (named, "3階病棟", 7),
    ]
    with world.ctx.db.read() as db:
        rows = [
            len(db.connection().exec_driver_sql(statement, parameters).all())
            for statement, parameters in executed
            if statement.startswith("SELECT")
        ]
    # 名前のないチャンネルの氏名4人分が最も多い
    assert max(rows) == 4


def test_channel_can_be_created_alone(world: World, alice: Browser, bob: Browser) -> None:
    unnamed = world.channel(alice)
    [summary] = alice.get("/api/channels").json()
    assert (summary["title"], summary["member_count"]) == ("（参加者は自分だけ）", 1)
    assert world.post(alice, unnamed, "招待より前").status_code == 201
    assert bob.get("/api/channels").json() == []
    assert bob.get(f"/api/channels/{unnamed}").status_code == 404
    invited = alice.post(f"/api/channels/{unnamed}/invite", json={"user_ids": [bob.user_id]})
    assert invited.json() == {"invited": 1}
    assert alice.get("/api/channels").json()[0]["title"] == "職員bob"
    assert "招待より前" not in [m["body"] for m in messages(bob, unnamed)]
    # 自分を相手に指定しても、1人のチャンネルになるだけ
    body = {"name": "準備用", "member_ids": [alice.user_id]}
    named = alice.post("/api/channels", json=body).json()["id"]
    assert len(alice.get(f"/api/channels/{named}").json()["members"]) == 1


def owner(browser: Browser, channel: int) -> int:
    return int(browser.get(f"/api/channels/{channel}").json()["owner_id"])


def test_only_owner_can_remove_members(
    world: World, admin: Browser, alice: Browser, bob: Browser
) -> None:
    carol = world.member(admin, CAROL)
    channel = world.channel(alice, bob, carol)
    url = f"/api/channels/{channel}"
    file = world.upload(alice, channel, b"data").json()["id"]
    world.post(alice, channel, "資料", [file])
    messages(bob, channel)
    assert owner(bob, channel) == alice.user_id

    for path, target in [("remove", carol), ("remove", alice), ("owner", bob)]:
        response = bob.post(f"{url}/{path}", json={"user_id": target.user_id})
        assert response.status_code == 403, path
    assert alice.post(f"{url}/remove", json={"user_id": alice.user_id}).status_code == 400
    assert alice.post(f"{url}/remove", json={"user_id": admin.user_id}).status_code == 404

    assert alice.post(f"{url}/remove", json={"user_id": bob.user_id}).json() == {"ok": True}
    assert bob.get(url).status_code == 404
    assert bob.get(f"/api/files/{file}").status_code == 404
    assert bob.get("/api/channels").json() == []
    event = messages(carol, channel)[0]
    assert (event["kind"], event["author"]["id"]) == ("removed", alice.user_id)
    assert event["target"]["id"] == bob.user_id
    assert {"channel.removed", "channel.viewed"} <= set(world.actions())
    # 招待し直された場合も、見られるのは再参加した時点から
    carol.post(f"{url}/invite", json={"user_ids": [bob.user_id]})
    assert [m["kind"] for m in messages(bob, channel)] == ["invited"]


def test_owner_can_be_transferred(
    world: World, admin: Browser, alice: Browser, bob: Browser
) -> None:
    carol = world.member(admin, CAROL)
    channel = world.channel(alice, bob, carol)
    url = f"/api/channels/{channel}"
    outsider = world.member(admin, "dan")
    assert alice.post(f"{url}/owner", json={"user_id": outsider.user_id}).status_code == 400
    assert alice.post(f"{url}/owner", json={"user_id": carol.user_id}).status_code == 200
    assert owner(bob, channel) == carol.user_id
    assert messages(bob, channel)[0]["target"]["id"] == carol.user_id
    assert alice.post(f"{url}/remove", json={"user_id": bob.user_id}).status_code == 403
    assert "channel.owner_changed" in world.actions()

    # 管理者でない人は、退出時に次の管理者を選べない
    body = {"successor_id": bob.user_id}
    assert alice.post(f"{url}/leave", json=body).status_code == 403
    assert carol.post(f"{url}/leave", json={"successor_id": carol.user_id}).status_code == 400
    assert carol.post(f"{url}/leave", json={"successor_id": outsider.user_id}).status_code == 400
    assert carol.post(f"{url}/leave", json=body).status_code == 200
    assert owner(bob, channel) == bob.user_id


def test_owner_is_handed_over_automatically(
    world: World, admin: Browser, alice: Browser, bob: Browser
) -> None:
    carol = world.member(admin, CAROL)
    channel = world.channel(alice)
    url = f"/api/channels/{channel}"
    for user in [carol, bob]:
        alice.post(f"{url}/invite", json={"user_ids": [user.user_id]})
    # 管理者でない人が退出しても変わらない。管理者が退出すると、参加が早い人に引き継ぐ
    dan = world.member(admin, "dan")
    alice.post(f"{url}/invite", json={"user_ids": [dan.user_id]})
    dan.post(f"{url}/leave")
    assert owner(bob, channel) == alice.user_id
    alice.post(f"{url}/leave")
    assert owner(bob, channel) == carol.user_id

    # 停止すると退出し、管理者も引き継ぐ。再開しても、招待されるまで参加しない
    account = f"/api/admin/users/{carol.user_id}"
    admin.post(f"{account}/suspend")
    assert owner(bob, channel) == bob.user_id
    admin.post(f"{account}/resume")
    assert owner(bob, channel) == bob.user_id
    members = bob.get(url).json()["members"]
    assert [user["id"] for user in members] == [bob.user_id]
    bob.post(f"{url}/invite", json={"user_ids": [carol.user_id]})
    response = bob.post(f"{url}/owner", json={"user_id": carol.user_id})
    assert response.status_code == 200

    # アプリの管理者による退出でも引き継ぐ。操作した人は参加者に見せない
    admin.post(f"{account}/leave-all")
    assert owner(bob, channel) == bob.user_id
    assert admin.user_id not in [m["author"]["id"] for m in messages(bob, channel)]


def test_channel_without_active_members_gets_owner_on_resume(
    world: World, admin: Browser, alice: Browser, bob: Browser
) -> None:
    channel = world.channel(alice, bob)
    # 停止しても退出しない、前のバージョンで停止した状態
    with world.ctx.db.write() as db:
        ids = [alice.user_id, bob.user_id]
        db.execute(update(User).where(User.id.in_(ids)).values(status="suspended"))
        db.execute(update(Channel).values(owner_id=bob.user_id))
    admin.post(f"/api/admin/users/{alice.user_id}/resume")
    fresh = world.browser()
    world.login(fresh, ALICE)
    code = world.code(alice.secret)
    assert fresh.post("/api/auth/totp", json={"code": code}).status_code == 200
    assert owner(fresh, channel) == alice.user_id


def test_only_active_users_can_be_invited(
    world: World, admin: Browser, alice: Browser, bob: Browser
) -> None:
    admin.post(f"/api/admin/users/{bob.user_id}/suspend")
    body = {"name": "", "member_ids": [bob.user_id]}
    assert alice.post("/api/channels", json=body).status_code == 400
    found = [u["id"] for u in alice.post("/api/users", json={}).json()["users"]]
    assert bob.user_id not in found


def test_user_search_does_not_reveal_login_id(world: World, alice: Browser, bob: Browser) -> None:
    result = alice.post("/api/users", json={"q": "職員bob"})
    assert [u["name"] for u in result.json()["users"]] == ["職員bob"]
    assert "login_id" not in result.text
    assert alice.post("/api/users", json={"q": "%"}).json()["users"] == []


def test_channel_member_limit(
    world: World, alice: Browser, bob: Browser, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.channels.MAX_MEMBERS", 1)
    body = {"name": "", "member_ids": [bob.user_id]}
    assert alice.post("/api/channels", json=body).status_code == 400
    assert alice.get("/api/channels").json() == []


def test_channel_creation_is_limited_per_hour(
    world: World, admin: Browser, alice: Browser, bob: Browser
) -> None:
    world.ctx.new_channels = Quota(2, timedelta(hours=1))
    # 失敗した操作は数えない
    unknown = {"name": "", "member_ids": [9999]}
    for _ in range(3):
        assert alice.post("/api/channels", json=unknown).status_code == 400
    world.channel(alice)
    world.clock.advance(minutes=30)
    world.channel(alice)
    refused = alice.post("/api/channels", json={"name": ""})
    assert refused.status_code == 429
    assert "1時間に2件まで" in refused.json()["detail"]
    assert len(alice.get("/api/channels").json()) == 2
    # 他の人と、アプリの管理者には影響しない
    world.channel(bob)
    for _ in range(3):
        world.channel(admin)
    world.clock.advance(minutes=30)
    world.channel(alice)
    assert alice.post("/api/channels", json={"name": ""}).status_code == 429


def test_invitations_are_limited_per_hour(
    world: World, admin: Browser, alice: Browser, bob: Browser
) -> None:
    world.ctx.invitations = Quota(3, timedelta(hours=1))
    carol = world.member(admin, CAROL)
    channel = world.channel(alice, bob, carol)
    url = f"/api/channels/{channel}"
    # 参加中の人は招待の数に入れない
    again = alice.post(f"{url}/invite", json={"user_ids": [bob.user_id, carol.user_id]})
    assert again.json() == {"invited": 0}
    both = {"name": "", "member_ids": [bob.user_id, carol.user_id]}
    refused = alice.post("/api/channels", json=both)
    assert refused.status_code == 429
    assert "1時間に延べ3人まで" in refused.json()["detail"]
    # 断られた分は数えず、残りの1人は招待できる
    alice.post(f"{url}/remove", json={"user_id": bob.user_id})
    invited = {"user_ids": [bob.user_id]}
    assert alice.post(f"{url}/invite", json=invited).json() == {"invited": 1}
    alice.post(f"{url}/remove", json={"user_id": bob.user_id})
    assert alice.post(f"{url}/invite", json=invited).status_code == 429
    assert carol.post(f"{url}/invite", json=invited).json() == {"invited": 1}
    world.clock.advance(hours=1)
    maintenance.run_once(world.ctx)
    assert world.ctx.invitations._used == {}
    world.channel(alice, bob, carol)


def test_view_is_logged_once_with_range(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    first = messages(bob, channel)[-1]["id"]
    last = world.post(alice, channel, "続き").json()["id"]
    messages(bob, channel)
    assert "channel.viewed" not in world.actions()
    bob.post(f"/api/channels/{channel}/close")
    assert world.actions().count("channel.viewed") == 1
    with world.ctx.db.read() as db:
        assert db.scalar(select(ChannelView)) is None
    connection = sqlite3.connect(world.ctx.settings.db_path)
    detail = connection.execute(
        "SELECT detail FROM audit_logs WHERE action = 'channel.viewed'"
    ).fetchone()[0]
    connection.close()
    assert f'"first_message": {first}' in detail
    assert f'"last_message": {last}' in detail


def test_audit_log_has_no_content(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob, name="名前を残さない")
    file = world.upload(alice, channel, b"data", quote("患者名入り.png")).json()["id"]
    world.post(alice, channel, "本文を残さない", [file])
    alice.get(f"/api/files/{file}")
    connection = sqlite3.connect(world.ctx.settings.db_path)
    rows = connection.execute("SELECT action, target, detail FROM audit_logs").fetchall()
    connection.close()
    dump = str([(action, target, json.loads(detail)) for action, target, detail in rows])
    for word in ["名前を残さない", "患者名", "本文を残さない"]:
        assert word not in dump


def test_views_from_another_address_are_recorded(
    world: World, alice: Browser, bob: Browser
) -> None:
    channel = world.channel(alice, bob)
    messages(bob, channel)
    stolen = world.browser("10.9.9.9")
    stolen.cookies.set("session", bob.cookies["session"], path="/api")
    messages(stolen, channel)
    bob.post(f"/api/channels/{channel}/close")
    assert world.actions().count("channel.viewed") == 1
    world.clock.advance(minutes=6)
    maintenance.run_once(world.ctx)
    connection = sqlite3.connect(world.ctx.settings.db_path)
    ips = connection.execute("SELECT ip FROM audit_logs WHERE action = 'channel.viewed'").fetchall()
    connection.close()
    assert ips == [("10.0.0.1",), ("10.9.9.9",)]


def test_deletion_does_not_wait_for_readers(world: World, alice: Browser, bob: Browser) -> None:
    channel = world.channel(alice, bob)
    marker = "UNIQUE-DELETED-WHILE-READING"
    message = world.post(alice, channel, marker).json()["id"]
    wal = world.ctx.settings.db_path.with_name("chat.sqlite3-wal")
    with world.ctx.db.read() as db:
        db.scalar(select(ChannelView))
        started = time.monotonic()
        assert alice.delete(f"/api/messages/{message}").status_code == 200
        assert time.monotonic() - started < 3
    maintenance.run_once(world.ctx)
    raw = world.ctx.settings.db_path.read_bytes() + wal.read_bytes()
    assert marker.encode() not in raw


def test_database_errors_do_not_contain_content(
    world: World, alice: Browser, bob: Browser, caplog: pytest.LogCaptureFixture
) -> None:
    channel = world.channel(alice, bob)
    with world.ctx.db.write_engine.connect() as connection:
        pages = connection.exec_driver_sql("PRAGMA page_count").scalar()
        connection.exec_driver_sql(f"PRAGMA max_page_count = {pages}")
    statuses = {world.post(alice, channel, "患者の情報" * 700).status_code for _ in range(50)}
    assert 500 in statuses
    assert "OperationalError" in caplog.text
    assert "患者の情報" not in caplog.text


def test_views_are_kept_when_they_cannot_be_stored(
    world: World, alice: Browser, bob: Browser, monkeypatch: pytest.MonkeyPatch
) -> None:
    channel = world.channel(alice, bob)
    messages(bob, channel)

    def fail(*_: object) -> None:
        raise RuntimeError

    with monkeypatch.context() as patch:
        patch.setattr(views, "_store", fail)
        with pytest.raises(RuntimeError):
            views.flush(world.ctx)
    messages(bob, channel)
    bob.post(f"/api/channels/{channel}/close")
    assert world.actions().count("channel.viewed") == 1


def published(world: World, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """これ以降に送る通知の種類。"""
    sent: list[str] = []
    monkeypatch.setattr(world.ctx.hub, "publish", lambda _, item: sent.append(item["type"]))
    return sent


def test_only_changes_are_notified(
    world: World, alice: Browser, bob: Browser, monkeypatch: pytest.MonkeyPatch
) -> None:
    channel = world.channel(alice, bob)
    message = world.post(alice, channel, "連絡").json()["id"]
    url = f"/api/messages/{message}/reactions/like"
    sent = published(world, monkeypatch)
    assert bob.delete(url).status_code == 200
    assert sent == []
    bob.put(url)
    bob.put(url)
    bob.delete(url)
    bob.delete(url)
    # 一覧や参加者を取り直させない種類で知らせる
    assert sent == ["updated", "updated"]

    sent.clear()
    before = len(messages(alice, channel))
    for name in ["", "  "]:
        assert bob.patch(f"/api/channels/{channel}", json={"name": name}).status_code == 200
    assert (sent, len(messages(alice, channel))) == ([], before)
    bob.patch(f"/api/channels/{channel}", json={"name": "3階病棟"})
    bob.patch(f"/api/channels/{channel}", json={"name": " 3階病棟 "})
    assert (sent, len(messages(alice, channel))) == (["channel"], before + 1)
    assert world.actions().count("channel.renamed") == 1

    sent.clear()
    before, actions = len(messages(alice, channel)), world.actions()
    invite = f"/api/channels/{channel}/invite"
    assert bob.post(invite, json={"user_ids": [alice.user_id]}).json() == {"invited": 0}
    owner = f"/api/channels/{channel}/owner"
    assert alice.post(owner, json={"user_id": alice.user_id}).status_code == 200
    assert (sent, len(messages(alice, channel)), world.actions()) == ([], before, actions)


def test_reactions_and_renames_are_limited(world: World, alice: Browser, bob: Browser) -> None:
    world.ctx.channel_changes = Quota(3, timedelta(minutes=1))
    channel = world.channel(alice, bob)
    message = world.post(alice, channel, "連絡").json()["id"]
    url = f"/api/messages/{message}/reactions/like"
    assert bob.put(url).status_code == 200
    assert bob.delete(url).status_code == 200
    assert bob.patch(f"/api/channels/{channel}", json={"name": "a"}).status_code == 200
    refused = bob.put(url)
    assert refused.status_code == 429
    assert "1分間に3回まで" in refused.json()["detail"]
    assert bob.patch(f"/api/channels/{channel}", json={"name": "b"}).status_code == 429
    assert alice.get(f"/api/channels/{channel}").json()["name"] == "a"
    # 変化のない操作は数えず、他の人にも影響しない
    assert bob.delete(url).status_code == 200
    assert alice.patch(f"/api/channels/{channel}", json={"name": "c"}).status_code == 200
    world.clock.advance(minutes=1)
    maintenance.run_once(world.ctx)
    assert world.ctx.channel_changes._used == {}
    assert bob.put(url).status_code == 200


def test_old_channel_names_are_not_kept_in_history(
    world: World, alice: Browser, bob: Browser
) -> None:
    channel = world.channel(alice, bob)
    for name in ["患者Aの転棟", "連絡"]:
        alice.patch(f"/api/channels/{channel}", json={"name": name})
    events = [m for m in messages(bob, channel) if m["kind"] == "renamed"]
    assert [m["body"] for m in events] == ["", ""]
    assert "患者A" not in bob.get(f"/api/channels/{channel}/messages").text


def test_rejoined_author_cannot_delete_earlier_message(
    world: World, alice: Browser, bob: Browser
) -> None:
    channel = world.channel(alice, bob)
    message = world.post(bob, channel, "以前の投稿").json()["id"]
    alice.post(f"/api/channels/{channel}/remove", json={"user_id": bob.user_id})
    alice.post(f"/api/channels/{channel}/invite", json={"user_ids": [bob.user_id]})
    assert bob.delete(f"/api/messages/{message}").status_code == 404
    assert "以前の投稿" in [m["body"] for m in messages(alice, channel)]


def test_direction_controls_are_removed_from_messages(
    world: World, alice: Browser, bob: Browser
) -> None:
    channel = world.channel(alice, bob)
    controls = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
    # 絵文字をつなぐU+200Dは残す
    assert world.post(alice, channel, f"{controls}確認 👨\u200d👩{controls}").status_code == 201
    assert messages(bob, channel)[0]["body"] == "確認 👨\u200d👩"
    assert world.post(alice, channel, controls).status_code == 400
