"""APIサーバの組み立て。"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Thread
from traceback import walk_tb
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import maintenance, testdata, views
from app.bootstrap import announce_first_admin, build_context, create_first_admin
from app.channels import publish_reads
from app.clock import Clock
from app.config import Settings
from app.context import Context
from app.hub import READ_INTERVAL
from app.inspector import Inspector
from app.routers import admin, auth, chat, files
from app.scanner import Scanner
from app.syslog import SyslogForwarder
from app.throttle import RecentlySeen
from app.workers import limit_short_threads

logger = logging.getLogger("app")
access = logging.getLogger("access")

# nginxのclient_max_body_sizeと合わせる
MAX_JSON_BYTES = 32 * 1024
APP_DIR = f"{Path(__file__).parent}/"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
FIELD_NAMES = dict(
    [
        ("token", "登録用トークン"),
        ("login_id", "職員番号"),
        ("display_name", "氏名"),
        ("department", "所属"),
        ("password", "パスワード"),
        ("new_password", "新しいパスワード"),
        ("current_password", "現在のパスワード"),
        ("body", "メッセージ"),
        ("name", "チャンネル名"),
        ("member_ids", "相手"),
        ("user_ids", "対象のユーザ"),
        ("file_ids", "ファイル"),
        ("count", "発行数"),
        ("confirmation", "確認方法"),
        ("code", "コード"),
    ]
)


class GuardMiddleware:
    """更新系のOriginの検査、本文サイズの制限、想定外の例外の処理、応答時間の記録。"""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self._reported = RecentlySeen(timedelta(hours=1))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {
            key.decode("latin-1"): value.decode("latin-1") for key, value in scope["headers"]
        }
        started = time.monotonic()
        status = 500
        responding = False

        async def send_checked(message: Message) -> None:
            nonlocal status, responding
            if message["type"] == "http.response.start":
                responding = True
                status = message["status"]
                names = {key.lower() for key, _ in message["headers"]}
                if b"cache-control" not in names:
                    message["headers"] = [*message["headers"], (b"cache-control", b"no-store")]
            await send(message)

        if scope["method"] not in SAFE_METHODS and not _same_origin(headers):
            await _error(403, "リクエストの送信元が正しくありません")(scope, receive, send_checked)
        else:
            limited = receive if _is_upload(scope) else _limit_body(receive, MAX_JSON_BYTES)
            try:
                await self.app(scope, limited, send_checked)
            except Exception as error:
                if responding:
                    raise
                if isinstance(error, ClientDisconnect):
                    # 利用者が送信を中断しただけなので、nginxと同じ番号で記録する
                    status = 499
                else:
                    # 外に伝えるとuvicornが接続を切り、
                    # nginxが同じ接続で中継した他の人のPOSTが502になる
                    self._report(error)
                    message = "サーバでエラーが起きました。時間をおいてやり直してください"
                    await _error(500, message)(scope, receive, send_checked)

        route = scope.get("route")
        path = getattr(route, "path", "-")
        if path != "/healthz":
            # 検索語や対象のIDを残さないよう、URLではなく経路の定義を記録する
            access.info(
                json.dumps(
                    {
                        "type": "access",
                        "method": scope["method"],
                        "path": path,
                        "status": status,
                        "ms": round((time.monotonic() - started) * 1000, 1),
                    }
                )
            )

    def _report(self, error: Exception) -> None:
        """繰り返し起きてもログが埋まらないよう、同じ場所のトレースバックは1時間に1回だけ残す。"""
        # 先頭はこのミドルウェア自身。できるだけ、ライブラリではなくアプリの中の場所を示す
        frames = [(frame.f_code.co_filename, line) for frame, line in walk_tb(error.__traceback__)]
        own = [place for place in frames[1:] if place[0].startswith(APP_DIR)]
        path, line = (own or frames)[-1]
        kind = type(error).__name__
        repeated = self._reported.check((line, f"{kind} {path}"), datetime.now(UTC))
        logger.error(
            "想定外の例外: %s（%s:%d）",
            kind,
            path.removeprefix(APP_DIR),
            line,
            exc_info=None if repeated else error,
        )


def _same_origin(headers: dict[str, str]) -> bool:
    origin = headers.get("origin", "")
    host = headers.get("host", "")
    return bool(host) and origin in {f"http://{host}", f"https://{host}"}


def _is_upload(scope: Scope) -> bool:
    path: str = scope["path"]
    return path.startswith("/api/channels/") and path.endswith("/files")


def _limit_body(receive: Receive, limit: int) -> Receive:
    received = 0

    async def wrapped() -> Message:
        nonlocal received
        message = await receive()
        received += len(message.get("body", b""))
        if received > limit:
            raise HTTPException(413, "リクエストが大きすぎます")
        return message

    return wrapped


def _error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"detail": message}, status_code=status)


async def _on_validation_error(request: Request, error: Exception) -> JSONResponse:
    """入力値（パスワードなど）を応答に含めない。"""
    assert isinstance(error, RequestValidationError)
    first = error.errors()[0]
    field = str(first["loc"][-1]) if first["loc"] else ""
    label = FIELD_NAMES.get(field, "入力内容")
    context = first.get("ctx", {})
    if first["type"] == "string_too_long":
        reason = f"{context['max_length']}文字以内で入力してください"
    elif first["type"] == "value_error":
        reason = str(context["error"])
    else:
        reason = "正しく入力してください"
    return _error(422, f"{label}: {reason}")


async def _repeat(interval: float, action: Any, *args: Any) -> None:
    while True:
        await asyncio.sleep(interval)
        try:
            await asyncio.to_thread(action, *args)
        except Exception:
            logger.exception("定期処理に失敗しました")


def create_app(
    settings: Settings,
    *,
    clock: Clock | None = None,
    scanner: Scanner | None = None,
    inspector: Inspector | None = None,
    background: bool = True,
) -> FastAPI:
    context = build_context(settings, clock=clock, scanner=scanner, inspector=inspector)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        limit_short_threads()
        password = await asyncio.to_thread(create_first_admin, context)
        if password is not None:
            announce_first_admin(settings.initial_admin_id, password)
        if settings.test_users:
            created = await asyncio.to_thread(testdata.create_users, context, settings.test_users)
            if created is None:
                logger.info("TEST_USERS: %s", testdata.NOT_CREATED)
            else:
                testdata.announce(created)
        tasks: list[asyncio.Task[None]] = []
        forwarder: SyslogForwarder | None = None
        if background:
            tasks = [
                asyncio.create_task(_repeat(READ_INTERVAL, publish_reads, context)),
                asyncio.create_task(_repeat(views.FLUSH_INTERVAL, views.flush, context)),
                asyncio.create_task(_repeat(60, maintenance.run_once, context)),
                asyncio.create_task(_repeat(3600, maintenance.remove_unreferenced, context)),
                asyncio.create_task(_repeat(300, maintenance.log_disk, context)),
            ]
            if settings.syslog_host:
                forwarder = SyslogForwarder(settings, context.db)
                Thread(target=forwarder.run, name="syslog", daemon=True).start()
        yield
        context.hub.close()
        for task in tasks:
            task.cancel()
        if forwarder is not None:
            forwarder.stop()
        await asyncio.to_thread(views.flush, context)
        context.db.close()

    app = FastAPI(
        title="院内チャット", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
    )
    app.state.context = context
    app.add_middleware(GuardMiddleware)
    app.add_exception_handler(RequestValidationError, _on_validation_error)
    for module in (auth, chat, files, admin):
        app.include_router(module.router)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        with context.db.read() as db:
            db.execute(text("SELECT 1"))
        return {"status": "ok"}

    return app


def configure_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)


def production() -> FastAPI:
    configure_logging()
    return create_app(Settings.from_env())


__all__ = ["Context", "create_app", "production"]
