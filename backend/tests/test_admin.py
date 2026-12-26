from __future__ import annotations

import csv
import io
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from conftest import ADMIN, MEMBER, PASSWORD, Browser, World

from app import verification
from app.context import Context
from app.deps import Auth
from app.models import User

READS = ["users", "users.csv", "token-batches", "audit", "audit.csv", "users/1/channel-count"]
WRITES = [
    ("POST", "token-batches", {"count": 1, "credential": "x"}),
    ("POST", "token-batches/1/revoke", None),
    ("POST", "applications/decide", {"user_ids": [1], "approve": True}),
    ("PATCH", "users/1", {"display_name": "x", "department": "x"}),
    ("POST", "users/1/admin", {"is_admin": True, "credential": "x"}),
    ("POST", "users/1/suspend", None),
    ("POST", "users/1/resume", None),
    ("POST", "users/1/unlock", None),
    ("POST", "users/1/logout-all", None),
    ("POST", "users/1/leave-all", None),
    ("POST", "users/1/reset-password", {"confirmation": "x", "credential": "x"}),
    ("POST", "users/1/reset-totp", {"confirmation": "x", "credential": "x"}),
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
    demote = {"is_admin": False}
    response = admin.post(f"{url}/admin", json={**demote, **world.reauth(admin)})
    assert response.status_code == 409
    member = world.member(admin, MEMBER)
    admin.post(
        f"/api/admin/users/{member.user_id}/admin", json={"is_admin": True, **world.reauth(admin)}
    )
    response = admin.post(f"{url}/admin", json={**demote, **world.reauth(admin)})
    assert response.status_code == 200
    assert admin.get("/api/admin/users").status_code == 403


SENSITIVE = [
    ("token-batches", {"count": 1}, 201, "token.issued"),
    ("users/{id}/admin", {"is_admin": True}, 200, "admin.granted"),
    ("users/{id}/admin", {"is_admin": False}, 200, "admin.revoked"),
    ("users/{id}/reset-password", {"confirmation": "対面"}, 200, "password.reset"),
    ("users/{id}/reset-totp", {"confirmation": "対面"}, 200, "totp.reset"),
]


@pytest.mark.parametrize(("path", "body", "status", "action"), SENSITIVE)
def test_sensitive_changes_need_a_fresh_code(
    world: World, admin: Browser, path: str, body: dict[str, object], status: int, action: str
) -> None:
    member = world.member(admin, MEMBER)
    url = f"/api/admin/{path.format(id=member.user_id)}"
    done = world.actions().count(action)
    assert admin.post(url, json=body).status_code == 422
    # 対象者のコードやパスワードでは代えられない
    for credential in ["000000", PASSWORD, world.code(member.secret)]:
        response = admin.post(url, json={**body, "credential": credential})
        assert response.status_code == 400
        assert "次のコード" in response.json()["detail"]
    failures = admin.get("/api/admin/audit", params={"action": "reauth.failed"}).json()["entries"]
    assert [e["actor"] for e in failures] == [admin.user_id] * 3
    assert world.actions().count(action) == done
    proof = world.reauth(admin)
    assert admin.post(url, json={**body, **proof}).status_code == status
    assert world.actions().count(action) == done + 1
    assert admin.post(url, json={**body, **proof}).status_code == 400


def test_code_used_to_log_in_cannot_confirm_a_change(world: World, admin: Browser) -> None:
    browser, code = world.browser(), world.code(admin.secret)
    world.login(browser, ADMIN)
    assert browser.post("/api/auth/totp", json={"code": code}).json() == {"step": "ready"}
    body = {"count": 1, "credential": code}
    assert browser.post("/api/admin/token-batches", json=body).status_code == 400


def test_one_code_confirms_one_of_simultaneous_changes(world: World, admin: Browser) -> None:
    body = {"count": 1, **world.reauth(admin)}
    with ThreadPoolExecutor(8) as pool:
        results = list(
            pool.map(
                lambda _: admin.post("/api/admin/token-batches", json=body).status_code, range(8)
            )
        )
    assert sorted(results) == [201] + [400] * 7


def test_failed_change_uses_up_the_code(world: World, admin: Browser) -> None:
    body = {"is_admin": True, **world.reauth(admin)}
    assert admin.post("/api/admin/users/9999/admin", json=body).status_code == 404
    assert admin.post("/api/admin/users/9999/admin", json=body).status_code == 400


def test_wrong_codes_stop_sensitive_changes(world: World, admin: Browser) -> None:
    # 成功した操作は失敗の回数に数えない
    for _ in range(12):
        world.token(admin)
    wrong = {"count": 1, "credential": "000000"}
    for _ in range(10):
        assert admin.post("/api/admin/token-batches", json=wrong).status_code == 400
    assert "reauth.blocked" in world.actions()
    # ログイン制限の解除では、本人確認の制限は解けない
    admin.post(f"/api/admin/users/{admin.user_id}/unlock")
    right = {"count": 1, **world.reauth(admin)}
    assert admin.post("/api/admin/token-batches", json=right).status_code == 429
    world.clock.advance(minutes=15)
    world.token(admin)


@pytest.mark.parametrize("path", ["reset-password", "reset-totp"])
def test_admins_cannot_reset_themselves(world: World, admin: Browser, path: str) -> None:
    body = {"confirmation": "対面", **world.reauth(admin)}
    response = admin.post(f"/api/admin/users/{admin.user_id}/{path}", json=body)
    assert response.status_code == 409
    assert admin.get("/api/me").json()["step"] == "ready"


def test_failed_logins_do_not_block_sensitive_changes(world: World, admin: Browser) -> None:
    for n in range(10):
        world.try_login(world.browser(f"10.1.0.{n}"), ADMIN, "wrong")
    assert "login.locked" in world.actions()
    world.token(admin)


def test_parallel_guesses_cannot_exceed_the_limit(world: World, admin: Browser) -> None:
    wrong = {"count": 1, "credential": "000000"}
    with ThreadPoolExecutor(8) as pool:
        results = list(
            pool.map(
                lambda _: admin.post("/api/admin/token-batches", json=wrong).status_code, range(30)
            )
        )
    assert sorted(results) == [400] * 10 + [429] * 20


def test_admin_rights_are_checked_again_with_the_code(
    world: World, admin: Browser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """認証とコードの検証の間に権限を解除されたら、操作を行わない。"""

    def revoke(ctx: Context, auth: Auth) -> None:
        monkeypatch.undo()
        with ctx.db.write() as db:
            db.get_one(User, auth.user_id).is_admin = False

    monkeypatch.setattr(verification, "_check_blocked", revoke)
    body = {"count": 1, **world.reauth(admin)}
    assert admin.post("/api/admin/token-batches", json=body).status_code == 403
    assert world.actions().count("token.issued") == 0


def test_password_confirms_changes_without_totp(world: World, admin: Browser) -> None:
    assert admin.get("/api/me").json()["reauth"] == "code"
    world.ctx.settings = replace(world.ctx.settings, totp_required=False)
    assert admin.get("/api/me").json()["reauth"] == "password"
    for credential, status in [(world.code(admin.secret), 400), ("wrong", 400), (PASSWORD, 201)]:
        body = {"count": 1, "credential": credential}
        assert admin.post("/api/admin/token-batches", json=body).status_code == status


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
    issued = admin.post("/api/admin/token-batches", json={"count": 3, **world.reauth(admin)}).json()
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
    admin.post(
        f"/api/admin/users/{member.user_id}/admin", json={"is_admin": True, **world.reauth(admin)}
    )
    result = admin.get("/api/admin/audit", params={"attention": 1}).json()
    assert [e["action"] for e in result["entries"]] == ["admin.granted"]
    assert result["actions"] == sorted(set(world.actions()) - {"audit.viewed"})
    by_actor = admin.get("/api/admin/audit", params={"actor": MEMBER}).json()["entries"]
    assert {e["actor"] for e in by_actor} == {member.user_id}
    assert admin.get("/api/admin/audit", params={"since": "2026-12-25"}).status_code == 400
