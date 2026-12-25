from __future__ import annotations

import csv
import io
import sqlite3

import pytest
from conftest import ADMIN, MEMBER, Browser, World

READS = ["users", "users.csv", "token-batches", "audit", "audit.csv", "users/1/channel-count"]
WRITES = [
    ("POST", "token-batches", {"count": 1}),
    ("POST", "token-batches/1/revoke", None),
    ("POST", "applications/decide", {"user_ids": [1], "approve": True}),
    ("PATCH", "users/1", {"display_name": "x", "department": "x"}),
    ("POST", "users/1/admin", {"is_admin": True}),
    ("POST", "users/1/suspend", None),
    ("POST", "users/1/resume", None),
    ("POST", "users/1/unlock", None),
    ("POST", "users/1/logout-all", None),
    ("POST", "users/1/leave-all", None),
    ("POST", "users/1/reset-password", {"confirmation": "x"}),
    ("POST", "users/1/reset-totp", {"confirmation": "x"}),
]


def test_every_admin_route_rejects_members(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    calls = [("GET", path, None) for path in READS] + WRITES
    for method, path, body in calls:
        assert member.request(method, f"/api/admin/{path}", json=body).status_code == 403, path
        anonymous = world.browser().request(method, f"/api/admin/{path}", json=body)
        assert anonymous.status_code == 401, path


def test_admin_route_list_is_complete(world: World) -> None:
    from app.routers.admin import router

    assert len(router.routes) == len(READS) + len(WRITES)


def test_suspend_ends_sessions_and_resume_allows_login(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    admin.post(f"/api/admin/users/{member.user_id}/suspend")
    assert member.get("/api/me").status_code == 401
    assert world.try_login(world.browser(), MEMBER).status_code == 401
    admin.post(f"/api/admin/users/{member.user_id}/resume")
    assert world.login(world.browser(), MEMBER) == "totp"


def test_last_admin_is_protected(world: World, admin: Browser) -> None:
    url = f"/api/admin/users/{admin.user_id}"
    assert admin.post(f"{url}/suspend").status_code == 409
    assert admin.post(f"{url}/admin", json={"is_admin": False}).status_code == 409
    member = world.member(admin, MEMBER)
    admin.post(f"/api/admin/users/{member.user_id}/admin", json={"is_admin": True})
    assert admin.post(f"{url}/admin", json={"is_admin": False}).status_code == 200
    assert admin.get("/api/admin/users").status_code == 403


def test_department_change_keeps_channels(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    channel = world.channel(member, admin)
    url = f"/api/admin/users/{member.user_id}"
    admin.patch(url, json={"display_name": "新しい氏名", "department": "薬剤部"})
    assert member.get(f"/api/channels/{channel}").status_code == 200
    assert member.get("/api/me").json()["department"] == "薬剤部"


def test_leave_all(world: World, admin: Browser) -> None:
    member, other = world.member(admin, MEMBER), world.member(admin, "n0002")
    channels = [world.channel(other, member, name=f"内緒{n}") for n in range(3)]
    url = f"/api/admin/users/{member.user_id}"
    count = admin.get(f"{url}/channel-count")
    assert count.json() == {"count": 3}
    assert admin.post(f"{url}/leave-all").json() == {"count": 3}
    assert member.get("/api/channels").json() == []
    assert member.get("/api/me").status_code == 200
    latest = other.get(f"/api/channels/{channels[0]}/messages").json()["messages"][0]
    assert latest["kind"] == "left"


def test_decide_is_all_or_nothing(world: World, admin: Browser) -> None:
    world.register(admin, MEMBER)
    pending = world.pending_id(MEMBER)
    body = {"user_ids": [pending, 9999], "approve": True}
    assert admin.post("/api/admin/applications/decide", json=body).status_code == 409
    assert world.pending_id(MEMBER) == pending
    many = {"user_ids": list(range(1, 102)), "approve": True}
    assert admin.post("/api/admin/applications/decide", json=many).status_code == 422


def test_filter_applications_by_department(world: World, admin: Browser) -> None:
    world.register(admin, "a001", department="薬剤部")
    world.register(admin, "a002", department="放射線部")
    params = {"status": "pending", "department": "薬剤部"}
    result = admin.get("/api/admin/users", params=params).json()
    assert [u["login_id"] for u in result["users"]] == ["a001"]
    assert result["departments"] == ["放射線部", "薬剤部"]


def test_inactive_filter(world: World, admin: Browser) -> None:
    world.member(admin, MEMBER)
    world.clock.advance(days=91)
    fresh = world.browser()
    world.login(fresh, ADMIN)
    fresh.post("/api/auth/totp", json={"code": world.code(admin.secret)})
    result = fresh.get("/api/admin/users", params={"inactive": 1}).json()
    assert [u["login_id"] for u in result["users"]] == [MEMBER]


@pytest.mark.parametrize("name", ["=1+1", "＝1+1", "@SUM(A1)", "－1", "+1"])
def test_csv_is_safe_for_spreadsheets(world: World, admin: Browser, name: str) -> None:
    world.register(admin, MEMBER, display_name=name)
    response = admin.get("/api/admin/users.csv", params={"status": "pending"})
    assert response.content.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(io.StringIO(response.content.decode("utf-8-sig"))))
    assert rows[1][1] == f"'{name}"


def test_token_is_never_shown_again(world: World, admin: Browser) -> None:
    issued = admin.post("/api/admin/token-batches", json={"count": 3}).json()
    assert len(set(issued["tokens"])) == 3
    listing = admin.get("/api/admin/token-batches")
    assert all(token not in listing.text for token in issued["tokens"])
    assert all(token not in admin.get("/api/admin/audit").text for token in issued["tokens"])


@pytest.mark.parametrize("statement", ["UPDATE audit_logs SET ip = 'x'", "DELETE FROM audit_logs"])
def test_audit_log_cannot_be_rewritten(world: World, admin: Browser, statement: str) -> None:
    connection = sqlite3.connect(world.ctx.settings.db_path)
    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(statement)
    connection.close()


def test_audit_filters(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    admin.post(f"/api/admin/users/{member.user_id}/admin", json={"is_admin": True})
    flagged = admin.get("/api/admin/audit", params={"attention": 1}).json()["entries"]
    assert [e["action"] for e in flagged] == ["admin.granted"]
    by_actor = admin.get("/api/admin/audit", params={"actor": MEMBER}).json()["entries"]
    assert {e["actor"] for e in by_actor} == {member.user_id}
    assert admin.get("/api/admin/audit", params={"since": "2026-12-25"}).status_code == 400
