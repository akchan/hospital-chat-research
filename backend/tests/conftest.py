"""テスト用の部品。時計とウイルス検査を差し替え、認証は実際の手順どおりに通す。"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pyotp
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import security
from app.config import Settings
from app.inspection import Inspection, inspect_safely
from app.inspector import InspectorUnavailableError
from app.main import create_app
from app.models import AuditLog, User
from app.scanner import ScannerUnavailableError, ScanResult

# 固定のパスワードをコードに書かないよう、実行のたびに作る
PASSWORD = security.new_temp_password()
ADMIN = "admin"
MEMBER = "n0001"
HOST = "chat.test"


class FakeClock:
    def __init__(self) -> None:
        self.current = datetime(2026, 12, 25, 3, 0, tzinfo=UTC)

    def now(self) -> datetime:
        return self.current

    def advance(self, **kwargs: float) -> None:
        self.current += timedelta(**kwargs)


class FakeScanner:
    def __init__(self) -> None:
        self.verdicts: dict[bytes, str] = {}
        self.available = True

    def scan(self, path: Path) -> ScanResult:
        if not self.available:
            raise ScannerUnavailableError("stopped")
        content = path.read_bytes()
        for marker, verdict in self.verdicts.items():
            if marker in content:
                return ScanResult(verdict, "Test.Signature")
        return ScanResult("clean")


class LocalInspector:
    """コンテナを使わず、判定用の子プロセスを直接起動する。"""

    def __init__(self) -> None:
        self.available = True

    def inspect(self, path: Path, name: str) -> Inspection:
        if not self.available:
            raise InspectorUnavailableError("stopped")
        return inspect_safely(path, name)


class Browser(TestClient):
    """1台の端末。画面と同じくOriginを付けて送る。"""

    secret: str = ""
    user_id: int = 0

    def __init__(self, app: FastAPI, ip: str = "10.0.0.1") -> None:
        super().__init__(
            app,
            base_url=f"http://{HOST}",
            headers={"Origin": f"http://{HOST}", "X-Real-IP": ip},
        )


class World:
    def __init__(
        self, app: FastAPI, clock: FakeClock, scanner: FakeScanner, inspector: LocalInspector
    ) -> None:
        self.app = app
        self.ctx = app.state.context
        self.clock = clock
        self.scanner = scanner
        self.inspector = inspector
        self._count = 0

    def browser(self, ip: str = "10.0.0.1") -> Browser:
        return Browser(self.app, ip)

    def code(self, secret: str) -> str:
        """未使用のコードを得るため、時計を次の時間枠まで進める。"""
        self.clock.advance(seconds=30)
        return pyotp.TOTP(secret).at(self.clock.now())

    def admin(self) -> Browser:
        """最初の管理者を、仮パスワードの変更と二要素認証の登録まで進める。"""
        temporary = security.new_temp_password()
        with self.ctx.db.write() as db:
            user = db.scalar(select(User).where(User.login_id == "admin"))
            user.password_hash = security.hash_password(temporary)
        browser = self.browser()
        assert self.login(browser, "admin", temporary) == "change_password"
        response = browser.post(
            "/api/auth/password", json={"current_password": temporary, "new_password": PASSWORD}
        )
        assert response.json() == {"step": "enroll_totp"}
        self.enroll(browser)
        return browser

    def try_login(self, browser: Browser, login_id: str, password: str = PASSWORD) -> Any:
        return browser.post("/api/auth/login", json={"login_id": login_id, "password": password})

    def login(self, browser: Browser, login_id: str, password: str = PASSWORD) -> str:
        response = self.try_login(browser, login_id, password)
        assert response.status_code == 200, response.text
        return str(response.json()["step"])

    def enroll(self, browser: Browser) -> None:
        browser.secret = browser.post("/api/auth/totp/setup").json()["secret"]
        response = browser.post("/api/auth/totp/activate", json={"code": self.code(browser.secret)})
        assert response.json() == {"step": "ready"}
        browser.user_id = browser.get("/api/me").json()["id"]

    def reauth(self, admin: Browser) -> dict[str, str]:
        """管理者の重要な操作に付ける、操作者本人の未使用のコード。"""
        return {"credential": self.code(admin.secret)}

    def token(self, admin: Browser) -> str:
        response = admin.post("/api/admin/token-batches", json={"count": 1, **self.reauth(admin)})
        assert response.status_code == 201, response.text
        return str(response.json()["tokens"][0])

    def register(self, admin: Browser, login_id: str, **changes: Any) -> Any:
        body = {
            "token": changes.pop("token", None) or self.token(admin),
            "login_id": login_id,
            "display_name": f"職員{login_id}",
            "department": "看護部",
            "password": PASSWORD,
            **changes,
        }
        return self.browser().post("/api/register", json=body)

    def pending_id(self, login_id: str) -> int:
        with self.ctx.db.read() as db:
            return int(
                db.scalar(
                    select(User.id).where(User.login_id == login_id, User.status == "pending")
                )
            )

    def member(self, admin: Browser, login_id: str) -> Browser:
        """申請、承認、初回ログイン、二要素認証の登録まで済ませた一般ユーザ。"""
        assert self.register(admin, login_id).status_code == 201
        response = admin.post(
            "/api/admin/applications/decide",
            json={"user_ids": [self.pending_id(login_id)], "approve": True},
        )
        assert response.status_code == 200, response.text
        browser = self.browser()
        assert self.login(browser, login_id) == "enroll_totp"
        self.enroll(browser)
        return browser

    def channel(self, owner: Browser, *others: Browser, name: str = "") -> int:
        response = owner.post(
            "/api/channels", json={"name": name, "member_ids": [o.user_id for o in others]}
        )
        assert response.status_code == 201, response.text
        return int(response.json()["id"])

    def post(
        self, browser: Browser, channel: int, body: str, files: list[str] | None = None
    ) -> Any:
        self._count += 1
        return browser.post(
            f"/api/channels/{channel}/messages",
            json={"body": body, "file_ids": files or [], "client_id": f"client-{self._count:06}"},
        )

    def upload(self, browser: Browser, channel: int, content: bytes, name: str = "a.bin") -> Any:
        return browser.post(
            f"/api/channels/{channel}/files", content=content, headers={"X-File-Name": name}
        )

    def actions(self) -> list[str]:
        with self.ctx.db.read() as db:
            return list(db.scalars(select(AuditLog.action).order_by(AuditLog.id)))


@pytest.fixture(scope="session", autouse=True)
def fast_hash() -> Iterator[None]:
    """強度を下げてテストを速くする。本番の設定はtest_securityで確認する。"""
    from argon2 import PasswordHasher

    original = security._hasher, security._DUMMY_HASH
    security._hasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    security._DUMMY_HASH = security._hasher.hash("dummy")
    yield
    security._hasher, security._DUMMY_HASH = original


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        key_dir=tmp_path / "keys",
        backup_dir=tmp_path / "backups",
        min_free_bytes=0,
    )


@pytest.fixture
def world(settings: Settings) -> Iterator[World]:
    clock, scanner, inspector = FakeClock(), FakeScanner(), LocalInspector()
    app = create_app(settings, clock=clock, scanner=scanner, inspector=inspector, background=False)
    with TestClient(app):
        yield World(app, clock, scanner, inspector)


@pytest.fixture
def admin(world: World) -> Browser:
    return world.admin()
