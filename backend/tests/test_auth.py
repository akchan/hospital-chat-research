from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pyotp
import pytest
from conftest import ADMIN, MEMBER, PASSWORD, Browser, World
from sqlalchemy import select

from app import deps, security
from app.models import LoginSession, RegistrationToken, User

NEW_PASSWORD = security.new_temp_password()
WRONG = "wrong"


def test_first_admin_must_change_password_and_enroll(world: World) -> None:
    admin = world.admin()
    me = admin.get("/api/me").json()
    assert me["step"] == "ready"
    assert me["is_admin"] is True


def test_first_password_expires(world: World) -> None:
    password = security.new_temp_password()
    with world.ctx.db.write() as db:
        user = db.scalar(select(User).where(User.login_id == "admin"))
        user.password_hash = security.hash_password(password)
    world.clock.advance(hours=24)
    assert world.try_login(world.browser(), "admin", password).status_code == 401


def test_invalid_client_address_is_ignored(world: World, admin: Browser) -> None:
    world.try_login(world.browser("<script>"), "admin", WRONG)
    entry = admin.get("/api/admin/audit", params={"action": "login.failed"}).json()["entries"][0]
    assert entry["ip"] == "testclient"


def test_registration_requires_approval(world: World, admin: Browser) -> None:
    assert world.register(admin, MEMBER).status_code == 201
    browser = world.browser()
    assert world.login(browser, MEMBER) == "pending"
    for path in ["/api/users", "/api/channels", "/api/events", "/api/admin/users"]:
        assert browser.get(path).status_code == 403
    assert browser.post("/api/auth/totp/setup").status_code == 403


def test_token_is_single_use(world: World, admin: Browser) -> None:
    token = world.token(admin)
    assert world.register(admin, MEMBER, token=token).status_code == 201
    assert world.register(admin, "n0002", token=token).status_code == 400


def test_token_accepts_only_one_of_simultaneous_requests(world: World, admin: Browser) -> None:
    token = world.token(admin)
    with ThreadPoolExecutor(8) as pool:
        results = list(
            pool.map(lambda n: world.register(admin, f"n{n:04}", token=token).status_code, range(8))
        )
    assert sorted(results) == [201] + [400] * 7


def test_expired_and_revoked_tokens_are_rejected(world: World, admin: Browser) -> None:
    batch = admin.post("/api/admin/token-batches", json={"count": 2, **world.reauth(admin)}).json()
    admin.post(f"/api/admin/token-batches/{batch['id']}/revoke")
    assert world.register(admin, MEMBER, token=batch["tokens"][0]).status_code == 400
    token = world.token(admin)
    world.clock.advance(days=14)
    world.login(world.browser(), "admin")
    body = {
        "token": token,
        "login_id": "n0002",
        "display_name": "職員",
        "department": "看護部",
        "password": PASSWORD,
    }
    assert world.browser().post("/api/register", json=body).status_code == 400


def test_token_usage_is_not_linked_to_user(world: World, admin: Browser) -> None:
    world.register(admin, MEMBER)
    with world.ctx.db.read() as db:
        token = db.scalar(select(RegistrationToken).where(RegistrationToken.used_on.is_not(None)))
    assert set(RegistrationToken.__table__.columns.keys()) == {
        "id",
        "batch_id",
        "token_hash",
        "used_on",
    }
    assert token.used_on == world.clock.now().date()


def test_rejected_user_can_apply_again(world: World, admin: Browser) -> None:
    world.register(admin, MEMBER)
    admin.post(
        "/api/admin/applications/decide",
        json={"user_ids": [world.pending_id(MEMBER)], "approve": False},
    )
    response = world.try_login(world.browser(), MEMBER, PASSWORD)
    assert response.status_code == 401
    assert world.register(admin, MEMBER).status_code == 201


def test_duplicate_login_id_keeps_token_unused(world: World, admin: Browser) -> None:
    token = world.token(admin)
    assert world.register(admin, "ADMIN", token=token).status_code == 409
    assert world.register(admin, MEMBER, token=token).status_code == 201


@pytest.mark.parametrize(
    "password",
    ["Short-1a", "onlyletterslong", "9182736450918", "password12345", "xx-n0001-Harbor-52"],
)
def test_weak_passwords_are_rejected(world: World, admin: Browser, password: str) -> None:
    response = world.register(admin, MEMBER, password=password)
    assert response.status_code == 400
    assert password not in response.text


def test_errors_do_not_echo_input(world: World) -> None:
    response = world.try_login(world.browser(), MEMBER, "s" * 300)
    assert response.status_code == 422
    assert "sss" not in response.text


def test_same_message_for_every_login_failure(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    admin.post(f"/api/admin/users/{member.user_id}/suspend")
    browser = world.browser()
    replies = {
        world.try_login(browser, i, p).text
        for i, p in [("nobody", PASSWORD), ("admin", WRONG), (MEMBER, PASSWORD)]
    }
    assert len(replies) == 1


def test_account_lock_and_release(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    for n in range(10):
        response = world.try_login(world.browser(f"10.1.0.{n}"), MEMBER, WRONG)
        assert response.status_code == 401
    correct = {"login_id": MEMBER, "password": PASSWORD}
    assert world.browser().post("/api/auth/login", json=correct).status_code == 401
    # ログイン済みのセッションには影響しない
    assert member.get("/api/channels").status_code == 200
    assert "login.locked" in world.actions()
    world.clock.advance(minutes=15, seconds=1)
    assert world.browser().post("/api/auth/login", json=correct).status_code == 200


def test_admin_can_unlock(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    for n in range(10):
        world.try_login(world.browser(f"10.1.0.{n}"), MEMBER, WRONG)
    admin.post(f"/api/admin/users/{member.user_id}/unlock")
    assert world.login(world.browser(), MEMBER) == "totp"


def test_parallel_guesses_cannot_exceed_limit(world: World, admin: Browser) -> None:
    world.member(admin, MEMBER)
    attempts = [f"wrong-{n}" for n in range(30)] + [PASSWORD]

    def attempt(item: tuple[int, str]) -> int:
        return world.try_login(world.browser(f"10.2.0.{item[0]}"), MEMBER, item[1]).status_code

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(attempt, enumerate(attempts[:-1])))
    assert attempt((99, PASSWORD)) == 401


def test_ip_block_applies_to_every_id(world: World) -> None:
    browser = world.browser("10.9.9.9")
    for n in range(50):
        world.try_login(browser, f"x{n:04}", WRONG)
    response = world.try_login(browser, "admin", "x")
    assert response.status_code == 429
    other = world.browser("10.9.9.8")
    assert world.try_login(other, "a", "x").status_code == 401


def test_nothing_works_before_the_code(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    channel = world.channel(member, admin)
    browser = world.browser()
    assert world.login(browser, MEMBER) == "totp"
    for method, path in [
        ("GET", "/api/users"),
        ("GET", "/api/channels"),
        ("GET", f"/api/channels/{channel}/messages"),
        ("GET", "/api/events"),
        ("POST", "/api/auth/password"),
        ("POST", "/api/auth/totp/setup"),
        ("POST", "/api/auth/logout-all"),
    ]:
        body = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
        response = browser.request(method, path, json=body if "password" in path else None)
        assert response.status_code == 403, path


def test_code_cannot_be_reused(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    code = world.code(member.secret)
    first, second = world.browser(), world.browser()
    world.login(first, MEMBER)
    world.login(second, MEMBER)
    assert first.post("/api/auth/totp", json={"code": code}).json() == {"step": "ready"}
    assert second.post("/api/auth/totp", json={"code": code}).status_code == 400


@pytest.mark.parametrize(("offset", "status"), [(-60, 400), (-30, 200), (30, 200), (60, 400)])
def test_code_window(world: World, admin: Browser, offset: int, status: int) -> None:
    member = world.member(admin, MEMBER)
    world.clock.advance(minutes=5)
    browser = world.browser()
    world.login(browser, MEMBER)
    code = pyotp.TOTP(member.secret).at(int(world.clock.now().timestamp()) + offset)
    assert browser.post("/api/auth/totp", json={"code": code}).status_code == status


def test_wrong_codes_lock_the_account(world: World, admin: Browser) -> None:
    world.member(admin, MEMBER)
    for _ in range(12):
        browser = world.browser()
        response = world.try_login(browser, MEMBER, PASSWORD)
        if response.status_code == 401:
            break
        browser.post("/api/auth/totp", json={"code": "000000"})
    else:
        pytest.fail("ロックされませんでした")


def test_code_step_expires(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    browser = world.browser()
    world.login(browser, MEMBER)
    world.clock.advance(minutes=5, seconds=1)
    response = browser.post("/api/auth/totp", json={"code": world.code(member.secret)})
    assert response.status_code == 401


def test_session_id_changes_after_code(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    browser = world.browser()
    world.login(browser, MEMBER)
    before = browser.cookies["session"]
    browser.post("/api/auth/totp", json={"code": world.code(member.secret)})
    assert browser.cookies["session"] != before
    stale = world.browser()
    stale.cookies.set("session", before, path="/api")
    assert stale.get("/api/me").status_code == 401


def test_session_limits(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    for _ in range(13):
        world.clock.advance(hours=11)
        assert member.get("/api/me").status_code == 200
    world.clock.advance(hours=12, minutes=1)
    assert member.get("/api/me").status_code == 401


def test_session_absolute_limit(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    for _ in range(16):
        world.clock.advance(hours=11)
        last = member.get("/api/me").status_code
    assert last == 401


def test_password_change_ends_other_sessions(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    other = world.browser()
    world.login(other, MEMBER)
    other.post("/api/auth/totp", json={"code": world.code(member.secret)})
    assert other.get("/api/me").json()["step"] == "ready"
    response = member.post(
        "/api/auth/password",
        json={"current_password": PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert response.json() == {"step": "ready"}
    assert member.get("/api/channels").status_code == 200
    assert other.get("/api/me").status_code == 401


def test_logout_all(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    stolen = world.browser()
    stolen.cookies.set("session", member.cookies["session"], path="/api")
    assert stolen.get("/api/me").status_code == 200
    member.post("/api/auth/logout-all")
    assert stolen.get("/api/me").status_code == 401


def test_password_reset_flow(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    url = f"/api/admin/users/{member.user_id}/reset-password"
    assert admin.post(url, json={"confirmation": " ", **world.reauth(admin)}).status_code == 422
    body = {"confirmation": "職員証を対面で確認", **world.reauth(admin)}
    password = admin.post(url, json=body).json()["password"]
    assert member.get("/api/me").status_code == 401
    browser = world.browser()
    assert world.login(browser, MEMBER, password) == "totp"
    code = {"code": world.code(member.secret)}
    assert browser.post("/api/auth/totp", json=code).json() == {"step": "change_password"}
    assert browser.get("/api/channels").status_code == 403
    entry = admin.get("/api/admin/audit", params={"action": "password.reset"}).json()["entries"][0]
    assert entry["detail"]["confirmation"] == "職員証を対面で確認"
    assert entry["attention"] is True
    assert password not in str(entry)


def test_temporary_password_expires(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    password = admin.post(
        f"/api/admin/users/{member.user_id}/reset-password",
        json={"confirmation": "対面", **world.reauth(admin)},
    ).json()["password"]
    world.clock.advance(hours=24)
    response = world.try_login(world.browser(), MEMBER, password)
    assert response.status_code == 401


def test_totp_reset_requires_enrollment_again(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    body = {"confirmation": "対面", **world.reauth(admin)}
    admin.post(f"/api/admin/users/{member.user_id}/reset-totp", json=body)
    assert member.get("/api/me").status_code == 401
    assert world.login(world.browser(), MEMBER) == "enroll_totp"


def test_secret_is_encrypted_at_rest(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    with world.ctx.db.read() as db:
        stored = db.get_one(User, member.user_id).totp_secret
    assert member.secret not in stored


@pytest.mark.parametrize("origin", [None, "http://evil.example", "null", "http://chat.test:81"])
def test_cross_origin_requests_are_rejected(
    world: World, admin: Browser, origin: str | None
) -> None:
    headers = {} if origin is None else {"Origin": origin}
    admin.headers.pop("Origin")
    body = {"count": 1, **world.reauth(admin)}
    response = admin.post("/api/admin/token-batches", json=body, headers=headers)
    assert response.status_code == 403


def test_cookie_attributes(world: World, admin: Browser) -> None:
    world.member(admin, MEMBER)
    response = world.try_login(world.browser(), MEMBER, PASSWORD)
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert "path=/api" in cookie
    assert response.headers["cache-control"] == "no-store"


def test_password_checks_are_limited(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    body = {"current_password": PASSWORD, "new_password": PASSWORD}
    results = [member.post("/api/auth/password", json=body).status_code for _ in range(21)]
    assert results == [400] * 20 + [429]


@pytest.mark.parametrize("enrolled", [True, False])
def test_ended_session_never_becomes_someone_elses(
    world: World, admin: Browser, monkeypatch: pytest.MonkeyPatch, enrolled: bool
) -> None:
    """認証と処理の間に、自分のログアウトと他人のログインが割り込んでも、他人にならない。"""
    member = world.member(admin, MEMBER)
    if not enrolled:
        body = {"confirmation": "対面", **world.reauth(admin)}
        admin.post(f"/api/admin/users/{member.user_id}/reset-totp", json=body)
    attacker, victim = world.browser(), world.browser("10.0.0.99")
    world.login(attacker, MEMBER)
    same = world.browser()
    same.headers["Cookie"] = f"session={attacker.cookies['session']}"
    original = deps.find_session
    interrupted = False

    def interrupt(*args: Any) -> Any:
        nonlocal interrupted
        found = original(*args)
        if not interrupted:
            interrupted = True
            assert same.post("/api/auth/logout").status_code == 200
            assert world.login(victim, ADMIN) == "totp"
        return found

    code = {"json": {"code": world.code(member.secret)}} if enrolled else {}
    monkeypatch.setattr(deps, "find_session", interrupt)
    response = attacker.post("/api/auth/totp" if enrolled else "/api/auth/totp/setup", **code)
    assert interrupted
    assert response.status_code == 401
    assert "set-cookie" not in response.headers
    assert victim.get("/api/me").json()["step"] == "totp"


def test_session_numbers_are_not_reused(world: World, admin: Browser) -> None:
    def latest() -> int:
        with world.ctx.db.read() as db:
            return int(db.scalars(select(LoginSession.id).order_by(LoginSession.id.desc())).first())

    browser = world.browser()
    world.login(browser, ADMIN)
    first = latest()
    browser.post("/api/auth/logout")
    world.login(browser, ADMIN)
    assert latest() == first + 1
