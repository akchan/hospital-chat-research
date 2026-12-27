from __future__ import annotations

import csv
import io
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from typing import Any

import pytest
from conftest import ADMIN, MEMBER, PASSWORD, Browser, World
from sqlalchemy import select

from app import audit, deps, verification
from app.context import Context
from app.deps import Auth
from app.models import AuditLog, TokenBatch, User
from app.routers import admin as admin_router

READS = ["token-batches", "users/1/channel-count"]
# 検索と絞り込みは、条件をURLに残さないようPOSTで受け付ける
SEARCHES = ["users", "users.csv", "audit", "audit.csv"]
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
    calls += [("POST", path, {}) for path in SEARCHES]
    for method, path, body in calls:
        assert member.request(method, f"/api/admin/{path}", json=body).status_code == 403, path
        anonymous = world.browser().request(method, f"/api/admin/{path}", json=body)
        assert anonymous.status_code == 401, path


def test_admin_route_list_is_complete(world: World) -> None:
    from app.routers.admin import router

    assert len(router.routes) == len(READS) + len(SEARCHES) + len(WRITES)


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
    assert admin.post("/api/admin/users", json={}).status_code == 403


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
    failures = admin.post("/api/admin/audit", json={"action": "reauth.failed"}).json()["entries"]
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
    result = admin.post("/api/admin/users", json=params).json()
    assert [u["login_id"] for u in result["users"]] == ["a001"]
    assert result["departments"] == ["放射線部", "薬剤部"]


def test_inactive_filter(world: World, admin: Browser) -> None:
    world.member(admin, MEMBER)
    world.clock.advance(days=91)
    fresh = world.browser()
    world.login(fresh, ADMIN)
    fresh.post("/api/auth/totp", json={"code": world.code(admin.secret)})
    result = fresh.post("/api/admin/users", json={"inactive": 1}).json()
    assert [u["login_id"] for u in result["users"]] == [MEMBER]


@pytest.mark.parametrize("name", ["=1+1", "＝1+1", "@SUM(A1)", "－1", "+1"])
def test_csv_is_safe_for_spreadsheets(world: World, admin: Browser, name: str) -> None:
    world.register(admin, MEMBER, display_name=name)
    response = admin.post("/api/admin/users.csv", json={"status": "pending"})
    assert response.content.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(io.StringIO(response.content.decode("utf-8-sig"))))
    assert rows[1][1] == f"'{name}"


def test_token_is_never_shown_again(world: World, admin: Browser) -> None:
    issued = admin.post("/api/admin/token-batches", json={"count": 3, **world.reauth(admin)}).json()
    assert len(set(issued["tokens"])) == 3
    listing = admin.get("/api/admin/token-batches")
    assert all(token not in listing.text for token in issued["tokens"])
    assert all(
        token not in admin.post("/api/admin/audit", json={}).text for token in issued["tokens"]
    )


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
    result = admin.post("/api/admin/audit", json={"attention": 1}).json()
    assert [e["action"] for e in result["entries"]] == ["admin.granted"]
    assert result["actions"] == sorted(set(world.actions()) - {"audit.viewed"})
    by_actor = admin.post("/api/admin/audit", json={"actor": MEMBER}).json()["entries"]
    assert {e["actor"] for e in by_actor} == {member.user_id}
    assert admin.post("/api/admin/audit", json={"since": "2026-12-25"}).status_code == 400


def second_admin(world: World, admin: Browser, login_id: str = MEMBER) -> Browser:
    """管理者権限を付与し、ログインし直した2人目の管理者。"""
    browser = world.member(admin, login_id)
    response = admin.post(
        f"/api/admin/users/{browser.user_id}/admin", json={"is_admin": True, **world.reauth(admin)}
    )
    assert response.status_code == 200, response.text
    assert world.login(browser, login_id) == "totp"
    code = {"code": world.code(browser.secret)}
    assert browser.post("/api/auth/totp", json=code).json() == {"step": "ready"}
    return browser


# 本人確認を求めない操作。{self}は操作者、{other}は別の利用者、{pending}は申請中の利用者
UNCONFIRMED = [
    ("POST", "users/{self}/resume", None),
    ("POST", "users/{other}/suspend", None),
    ("PATCH", "users/{other}", {"display_name": "x", "department": "x"}),
    ("POST", "users/{other}/unlock", None),
    ("POST", "users/{other}/logout-all", None),
    ("POST", "users/{other}/leave-all", None),
    ("POST", "applications/decide", {"user_ids": ["{pending}"], "approve": True}),
    ("POST", "token-batches/{batch}/revoke", None),
]


@pytest.mark.parametrize(("change", "status"), [("suspend", 401), ("demote", 403)])
@pytest.mark.parametrize(("method", "path", "body"), UNCONFIRMED)
def test_operator_is_checked_again_before_writing(
    world: World,
    admin: Browser,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    path: str,
    body: dict[str, object] | None,
    change: str,
    status: int,
) -> None:
    """認証の後、書き込みの前に停止や権限の解除が行われたら、操作しない。"""
    operator = second_admin(world, admin)
    other = world.member(admin, "n0002")
    world.channel(admin, other)
    batch = admin.post("/api/admin/token-batches", json={"count": 1, **world.reauth(admin)}).json()
    assert world.register(admin, "n0003", token=batch["tokens"][0]).status_code == 201
    ids = {"self": operator.user_id, "other": other.user_id, "batch": batch["id"]}
    pending = world.pending_id("n0003")
    if body and "user_ids" in body:
        body = {**body, "user_ids": [pending]}
    original = deps.find_session
    before: list[str] = []

    def interrupt(*args: Any) -> Any:
        monkeypatch.undo()
        found = original(*args)
        if change == "suspend":
            url = f"/api/admin/users/{operator.user_id}/suspend"
            response = admin.post(url, json=world.reauth(admin))
            assert response.status_code == 200
        else:
            url = f"/api/admin/users/{operator.user_id}/admin"
            response = admin.post(url, json={"is_admin": False, **world.reauth(admin)})
            assert response.status_code == 200
        before.extend(world.actions())
        return found

    monkeypatch.setattr(deps, "find_session", interrupt)
    response = operator.request(method, f"/api/admin/{path.format(**ids)}", json=body)
    assert response.status_code == status
    assert world.actions() == before
    with world.ctx.db.read() as db:
        expected = "suspended" if change == "suspend" else "approved"
        assert db.get_one(User, operator.user_id).status == expected
        assert db.get_one(User, other.user_id).status == "approved"
        assert db.get_one(User, pending).status == "pending"
        assert db.get_one(TokenBatch, batch["id"]).revoked_at is None


def test_only_suspended_users_can_be_resumed(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    response = admin.post(f"/api/admin/users/{member.user_id}/resume")
    assert response.status_code == 409
    assert "user.resumed" not in world.actions()


def test_suspension_removes_admin_rights(world: World, admin: Browser) -> None:
    operator = second_admin(world, admin)
    url = f"/api/admin/users/{operator.user_id}"
    assert admin.post(f"{url}/suspend", json=world.reauth(admin)).status_code == 200
    assert admin.post(f"{url}/resume").status_code == 200
    with world.ctx.db.read() as db:
        assert db.get_one(User, operator.user_id).is_admin is False
    browser = world.browser()
    world.login(browser, MEMBER)
    browser.post("/api/auth/totp", json={"code": world.code(operator.secret)})
    assert browser.post("/api/admin/users", json={}).status_code == 403


def test_suspending_an_admin_needs_the_operators_code(world: World, admin: Browser) -> None:
    operator = second_admin(world, admin)
    url = f"/api/admin/users/{operator.user_id}/suspend"
    for body, detail in [(None, "本人確認が必要"), ({"credential": "000000x"}, "コード")]:
        response = admin.post(url, json=body)
        assert response.status_code == 400
        assert detail in response.json()["detail"]
    assert "user.suspended" not in world.actions()
    with world.ctx.db.read() as db:
        user = db.get_one(User, operator.user_id)
        assert (user.status, user.is_admin) == ("approved", True)

    assert admin.post(url, json=world.reauth(admin)).status_code == 200
    member = world.member(admin, "n0002")
    assert admin.post(f"/api/admin/users/{member.user_id}/suspend").status_code == 200
    with world.ctx.db.read() as db:
        query = select(AuditLog).where(AuditLog.action == "user.suspended").order_by(AuditLog.id)
        removed, plain = db.scalars(query)
        assert (removed.detail, plain.detail) == ({"admin_removed": True}, {})
        assert audit.for_log(audit.as_dict(removed))["detail"] == {"admin_removed": True}


def test_resume_removes_rights_left_by_earlier_suspension(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    with world.ctx.db.write() as db:
        user = db.get_one(User, member.user_id)
        user.status, user.is_admin = "suspended", True
    assert admin.post(f"/api/admin/users/{member.user_id}/resume").status_code == 200
    with world.ctx.db.read() as db:
        assert db.get_one(User, member.user_id).is_admin is False


def test_granting_admin_ends_existing_sessions(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    url = f"/api/admin/users/{member.user_id}/admin"
    grant = {"is_admin": True}
    assert admin.post(url, json={**grant, **world.reauth(admin)}).status_code == 200
    assert member.get("/api/me").status_code == 401
    assert world.login(member, MEMBER) == "totp"
    member.post("/api/auth/totp", json={"code": world.code(member.secret)})
    # すでに管理者の人への付与では、終了しない
    assert admin.post(url, json={**grant, **world.reauth(admin)}).status_code == 200
    assert member.post("/api/admin/users", json={}).status_code == 200


def test_profile_change_records_old_and_new_values(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    url = f"/api/admin/users/{member.user_id}"
    admin.patch(url, json={"display_name": "院長 山田", "department": "院長室"})
    params = {"action": "user.profile_changed"}
    entry = admin.post("/api/admin/audit", json=params).json()["entries"][0]
    assert entry["detail"] == {
        "before": {"display_name": f"職員{MEMBER}", "department": "看護部"},
        "after": {"display_name": "院長 山田", "department": "院長室"},
    }


def test_audit_export_is_refused_rather_than_truncated(
    world: World, admin: Browser, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(admin_router, "CSV_LIMIT", 3)
    response = admin.post("/api/admin/audit.csv", json={})
    assert response.status_code == 400
    assert "期間を絞ってください" in response.json()["detail"]
    assert "audit.exported" not in world.actions()
    world.clock.advance(minutes=1)
    since = world.clock.now().isoformat()
    admin.post("/api/admin/token-batches", json={"count": 1, **world.reauth(admin)})
    response = admin.post("/api/admin/audit.csv", json={"since": since})
    assert response.status_code == 200
    params = {"action": "audit.exported"}
    entry = admin.post("/api/admin/audit", json=params).json()["entries"][0]
    assert entry["detail"] == {"count": 1, "filters": {"since": since}}


def test_many_slow_guesses_end_the_session(world: World, admin: Browser) -> None:
    wrong = {"count": 1, "credential": "000000"}
    for n in range(30):
        # 15分ごとの上限には達しない間隔で試す
        if n and n % 9 == 0:
            world.clock.advance(minutes=15)
        assert admin.get("/api/me").status_code == 200
        assert admin.post("/api/admin/token-batches", json=wrong).status_code == 400
    assert admin.get("/api/me").status_code == 401
    with world.ctx.db.read() as db:
        entry = db.scalars(select(AuditLog).where(AuditLog.action == "reauth.blocked")).one()
    assert entry.detail == {"sessions_ended": True}
    assert entry.attention is True


def test_guesses_on_other_days_are_not_added_up(world: World, admin: Browser) -> None:
    wrong = {"count": 1, "credential": "000000"}
    for n in range(27):
        if n and n % 9 == 0:
            world.clock.advance(minutes=15)
        assert admin.post("/api/admin/token-batches", json=wrong).status_code == 400
    world.clock.advance(days=1)
    later = world.browser()
    world.login(later, ADMIN)
    later.post("/api/auth/totp", json={"code": world.code(admin.secret)})
    for _ in range(9):
        assert later.post("/api/admin/token-batches", json=wrong).status_code == 400
    assert later.get("/api/me").status_code == 200
