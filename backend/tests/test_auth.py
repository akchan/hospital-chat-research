from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from typing import Any

import pyotp
import pytest
from conftest import ADMIN, MEMBER, PASSWORD, Browser, World
from sqlalchemy import event, select

from app import deps, security
from app.config import Settings
from app.models import AuditLog, LoginSession, RegistrationToken, User
from app.routers import auth as auth_router
from app.throttle import FailureThrottle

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
    entry = admin.post("/api/admin/audit", json={"action": "login.failed"}).json()["entries"][0]
    assert entry["ip"] == "testclient"


def test_registration_requires_approval(world: World, admin: Browser) -> None:
    assert world.register(admin, MEMBER).status_code == 201
    browser = world.browser()
    assert world.login(browser, MEMBER) == "pending"
    for path in ["/api/channels", "/api/events"]:
        assert browser.get(path).status_code == 403
    for path in ["/api/users", "/api/admin/users"]:
        assert browser.post(path, json={}).status_code == 403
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
        ("POST", "/api/users"),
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
    entry = admin.post("/api/admin/audit", json={"action": "password.reset"}).json()["entries"][0]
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


def test_operations_extend_the_session(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    for _ in range(3):
        world.clock.advance(hours=11)
        assert member.get("/api/channels").status_code == 200


def test_automatic_requests_do_not_extend_the_session(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    channel = world.channel(admin, member)
    file = world.upload(admin, channel, b"data").json()["id"]
    message = world.post(admin, channel, "新着", [file]).json()["id"]
    world.clock.advance(hours=11)
    messages = f"/api/channels/{channel}/messages"
    # 通知を受けた画面が送る取得と既読には、操作がないことを示すヘッダーが付く
    idle = {"X-Idle": "1"}
    assert member.get(f"{messages}?after=1", headers=idle).status_code == 200
    assert member.get("/api/channels", headers=idle).status_code == 200
    read = {"message_id": message}
    response = member.post(f"/api/channels/{channel}/read", json=read, headers=idle)
    assert response.status_code == 200
    # 添付の表示と閲覧の終了の通知は、ヘッダーを付けられない
    assert member.get(f"/api/files/{file}").status_code == 200
    assert member.post(f"/api/channels/{channel}/close").status_code == 200
    world.clock.advance(hours=1, minutes=1)
    assert member.get("/api/me", headers=idle).status_code == 401


def test_code_waiting_logins_are_recorded_and_limited(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    waiting = []
    for n in range(7):
        browser = world.browser(f"10.3.0.{n}")
        assert world.login(browser, MEMBER) == "totp"
        waiting.append(browser)
    assert [browser.get("/api/me").status_code for browser in waiting] == [401] * 2 + [200] * 5
    # ログイン済みのセッションは、件数の制限の対象にしない
    assert member.get("/api/me").status_code == 200
    with world.ctx.db.read() as db:
        entries = list(
            db.scalars(
                select(AuditLog)
                .where(AuditLog.action == "login.password_accepted")
                .order_by(AuditLog.id)
            )
        )
    assert [e.ip for e in entries] == [f"10.3.0.{n}" for n in range(7)]
    assert {e.actor_id for e in entries} == {member.user_id}


def test_repeated_duplicate_applications_are_stopped(world: World, admin: Browser) -> None:
    token = world.token(admin)
    for _ in range(3):
        assert world.register(admin, ADMIN, token=token).status_code == 409
    # 未登録の番号でも、同じトークンはしばらく受け付けない
    assert world.register(admin, MEMBER, token=token).status_code == 429
    assert world.actions().count("registration.conflict") == 3
    with world.ctx.db.read() as db:
        entry = db.scalars(
            select(AuditLog).where(AuditLog.action == "registration.conflict")
        ).first()
    assert entry.ip == "10.0.0.1"
    world.clock.advance(minutes=15)
    admin = world.browser()
    world.login(admin, ADMIN)
    assert (
        world.browser()
        .post(
            "/api/register",
            json={
                "token": token,
                "login_id": MEMBER,
                "display_name": "職員",
                "department": "看護部",
                "password": PASSWORD,
            },
        )
        .status_code
        == 201
    )


def test_duplicate_applications_count_against_the_address(world: World, admin: Browser) -> None:
    world.ctx.token_throttle = FailureThrottle(3, timedelta(minutes=15))
    tokens = [world.token(admin) for _ in range(4)]
    for token in tokens[:3]:
        assert world.register(admin, ADMIN, token=token).status_code == 409
    assert world.register(admin, MEMBER, token=tokens[3]).status_code == 429
    assert "login.ip_blocked" in world.actions()


def test_simultaneous_duplicate_applications_cannot_exceed_limit(
    world: World, admin: Browser
) -> None:
    token = world.token(admin)
    with ThreadPoolExecutor(8) as pool:
        results = list(
            pool.map(lambda _: world.register(admin, ADMIN, token=token).status_code, range(8))
        )
    assert sorted(results) == [409] * 3 + [429] * 5


def test_others_cannot_block_password_change(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    for n in range(10):
        world.try_login(world.browser(f"10.1.0.{n}"), MEMBER, WRONG)
    body = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
    assert member.post("/api/auth/password", json=body).json() == {"step": "ready"}


def test_wrong_current_password_blocks_only_the_change(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    wrong = {"current_password": WRONG, "new_password": NEW_PASSWORD}
    for _ in range(10):
        assert member.post("/api/auth/password", json=wrong).status_code == 400
    right = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
    assert member.post("/api/auth/password", json=right).status_code == 429
    with world.ctx.db.read() as db:
        user = db.get_one(User, member.user_id)
    assert (user.failed_count, user.locked_until) == (0, None)
    assert world.login(world.browser(), MEMBER) == "totp"
    entries = admin.post("/api/admin/audit", json={"attention": 1}).json()["entries"]
    assert [e["action"] for e in entries] == ["password.change_blocked"]
    assert world.actions().count("login.failed") == 10
    world.clock.advance(minutes=15)
    assert member.post("/api/auth/password", json=right).status_code == 200


def test_parallel_password_guesses_cannot_exceed_limit(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    wrong = {"current_password": WRONG, "new_password": NEW_PASSWORD}
    with ThreadPoolExecutor(8) as pool:
        results = list(
            pool.map(lambda _: member.post("/api/auth/password", json=wrong).status_code, range(20))
        )
    assert sorted(results) == [400] * 10 + [429] * 10


def test_login_failures_write_the_same_number_of_times(world: World, admin: Browser) -> None:
    """応答時間の差で、職員番号の有無が分からないようにする。"""
    world.member(admin, MEMBER)
    writes: list[int] = []
    wrote = False

    def statement(conn: Any, cursor: Any, sql: str, *args: Any) -> None:
        nonlocal wrote
        changes = ("INSERT", "UPDATE", "DELETE", "PRAGMA user_version =")
        wrote = wrote or sql.startswith(changes)

    def commit(conn: Any) -> None:
        nonlocal wrote
        if wrote:
            writes.append(1)
        wrote = False

    def count(login_id: str) -> int:
        writes.clear()
        assert world.try_login(world.browser(), login_id, WRONG).status_code == 401
        return len(writes)

    engine = world.ctx.db.write_engine
    event.listen(engine, "before_cursor_execute", statement)
    event.listen(engine, "commit", commit)
    try:
        existing, unknown = count(MEMBER), count("nobody")
        for _ in range(10):
            count(MEMBER)
        locked = count(MEMBER)
    finally:
        event.remove(engine, "before_cursor_execute", statement)
        event.remove(engine, "commit", commit)
    assert existing == unknown == locked == 2


def test_write_without_change_reaches_the_disk(world: World) -> None:
    wal = world.ctx.settings.db_path.with_name(world.ctx.settings.db_path.name + "-wal")
    world.ctx.db.request_purge()
    assert world.ctx.db.purge_wal()
    assert wal.stat().st_size == 0
    auth_router._write_without_change(world.ctx)
    assert wal.stat().st_size > 0


@pytest.mark.parametrize(
    "password",
    [
        "Password2026!!",
        "Hospital2026!!",
        "byouin20261227",
        "kangobu2026kango",
        "nihonbyouin2026",
        "iryoujouhou2026",
        "看護部Abc-2026-1227",
    ],
)
def test_passwords_built_on_work_words_are_rejected(
    world: World, admin: Browser, password: str
) -> None:
    response = world.register(admin, MEMBER, password=password)
    assert response.status_code == 400
    assert "語に、数字や記号を足しただけ" in response.json()["detail"]


def test_configured_words_are_rejected_in_passwords(world: World, admin: Browser) -> None:
    member = world.member(admin, MEMBER)
    world.ctx.settings = replace(world.ctx.settings, password_deny_words=("Aoba", "hosp"))
    password = "aoba-HOSP-2026-77"  # betterleaks:allow（拒否されることを確かめる架空の値）
    assert world.register(admin, "n0002", password=password).status_code == 400
    body = {"current_password": PASSWORD, "new_password": password}
    assert member.post("/api/auth/password", json=body).status_code == 400


def test_work_words_inside_a_long_password_are_allowed() -> None:
    for password in ["kango-Tanpopo-Kirin-58", "7f3k-9q2m-8w4z-1x6c"]:
        assert security.password_problem(password, "n0001") is None


def test_deny_words_are_read_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASSWORD_DENY_WORDS", " aoba, aobahp ,")
    assert Settings.from_env().password_deny_words == ("aoba", "aobahp")


@pytest.mark.parametrize(
    "char",
    [
        "\u034f",
        "\u115f",
        "\u1160",
        "\u17b4",
        "\u180b",
        "\u2800",
        "\u3164",
        "\uffa0",
        "\u2065",
        "\U000e0080",
    ],
)
def test_invisible_characters_are_refused_in_names(world: World, admin: Browser, char: str) -> None:
    for field in ["display_name", "department"]:
        assert world.register(admin, "alice", **{field: f"山田{char}"}).status_code == 422
        assert world.register(admin, "alice", **{field: f"A{char}"}).status_code == 422


def test_variant_kanji_is_accepted_in_names(world: World, admin: Browser) -> None:
    name = "葛\U000e0100城 辻\ufe00"
    assert world.register(admin, "alice", display_name=name).status_code == 201
    # 漢字でない文字の後ろや、2つ目の異体字セレクタは拒否する
    for wrong in ["A\ufe00", "葛\ufe00\ufe00"]:
        assert world.register(admin, "bob", display_name=wrong).status_code == 422
