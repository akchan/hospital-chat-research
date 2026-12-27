"""範囲外の値と、想定外の例外の扱い。"""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import pkgutil
import re
from collections.abc import Iterator
from typing import Annotated, Any, get_args, get_origin, get_type_hints

import pytest
from conftest import Browser, World
from fastapi.routing import APIRoute
from pydantic import BaseModel
from starlette.requests import Request
from starlette.types import Message, Receive, Scope, Send

from app import routers, schemas
from app.main import GuardMiddleware

LARGEST = 2**63 - 1
OUT_OF_RANGE = [0, -1, LARGEST + 1, 2**70]
# 調べる値以外を埋めるための、正しい本文
BODIES: dict[type[BaseModel], dict[str, Any]] = {
    schemas.UserSearchBody: {},
    schemas.UserFilterBody: {},
    schemas.UserListBody: {},
    schemas.AuditFilterBody: {},
    schemas.AuditListBody: {},
    schemas.ChannelBody: {"member_ids": []},
    schemas.RenameBody: {"name": "x"},
    schemas.InviteBody: {"user_ids": [1]},
    schemas.MemberBody: {"user_id": 1},
    schemas.LeaveBody: {},
    schemas.MessageBody: {"body": "x", "client_id": "client-xyz"},
    schemas.ReadBody: {"message_id": 1},
    schemas.SuspendBody: {},
    schemas.TokenIssueBody: {"count": 1},
    schemas.DecideBody: {"user_ids": [1], "approve": False},
    schemas.ProfileBody: {"display_name": "x", "department": "x"},
    schemas.AdminFlagBody: {"is_admin": True},
    schemas.ConfirmationBody: {"confirmation": "x"},
}


def types_in(annotation: Any) -> Iterator[Any]:
    """list[Id] や Id | None のような型から、元になる型を取り出す。"""
    arguments = get_args(annotation)
    if get_origin(annotation) is Annotated:
        arguments = arguments[:1]
    if not arguments:
        yield annotation
    for argument in arguments:
        yield from types_in(argument)


def is_integer(annotation: Any) -> bool:
    return int in types_in(annotation)


def all_routes() -> Iterator[APIRoute]:
    for module in pkgutil.iter_modules(routers.__path__):
        router = importlib.import_module(f"{routers.__name__}.{module.name}").router
        yield from (route for route in router.routes if isinstance(route, APIRoute))


def requests_with(value: int) -> Iterator[tuple[str, str, str, dict, Any]]:
    """全経路の整数の引数を1つずつvalueに変え、引数名、メソッド、パス、クエリ、本文を返す。"""
    for route in all_routes():
        [method] = route.methods
        hints = get_type_hints(route.endpoint, include_extras=True)
        in_path = set(re.findall(r"{(\w+)}", route.path))
        models = [
            found
            for hint in hints.values()
            for found in types_in(hint)
            if isinstance(found, type) and issubclass(found, BaseModel)
        ]
        integers = [name for name in hints if name != "return" and is_integer(hints[name])]
        body = BODIES[models[0]] if models and integers else None
        filled = {name: "1" if name in integers else "like" for name in in_path}
        for name in integers:
            path = route.path.format(**(filled | {name: value} if name in in_path else filled))
            yield name, method, path, {} if name in in_path else {name: value}, body
        for model in models:
            for name, hint in get_type_hints(model, include_extras=True).items():
                if is_integer(hint):
                    changed = BODIES[model] | {name: [value] if list in origins(hint) else value}
                    yield name, method, route.path.format(**filled), {}, changed


def origins(annotation: Any) -> Iterator[Any]:
    yield get_origin(annotation)
    for argument in get_args(annotation):
        yield from origins(argument)


@pytest.mark.parametrize("value", [*OUT_OF_RANGE, LARGEST])
def test_every_integer_input_is_checked(world: World, admin: Browser, value: int) -> None:
    channel = world.channel(admin)
    assert channel == 1
    tested = set()
    for name, method, path, query, body in requests_with(value):
        response = admin.request(method, path, params=query, json=body)
        tested.add(name)
        case = (name, method, path, query, body, response.text)
        if value == LARGEST:
            assert response.status_code < 500, case
        else:
            assert response.status_code == 422, case
    assert tested == {
        "channel_id",
        "message_id",
        "user_id",
        "batch_id",
        "member_ids",
        "user_ids",
        "successor_id",
        "exclude_channel",
        "before",
        "after",
        "page",
        "count",
    }


@pytest.mark.parametrize("path", ["/api/admin/audit", "/api/admin/audit.csv"])
@pytest.mark.parametrize(
    "period",
    [
        {"since": "0001-01-01T00:00:00+14:00"},
        {"until": "9999-12-31T23:59:59-14:00"},
        {"since": str(2**70)},
    ],
)
def test_unconvertible_dates_are_refused(admin: Browser, path: str, period: dict[str, str]) -> None:
    assert admin.post(path, json=period).status_code in {400, 422}


@pytest.mark.parametrize("file_id", ["x", "0" * 31, "0" * 33, "A" * 32, "0" * 32 + "\n", "\ud800"])
def test_malformed_file_ids_are_refused(world: World, admin: Browser, file_id: str) -> None:
    channel = world.channel(admin)
    body = {"file_ids": [file_id], "client_id": "client-xyz"}
    response = admin.post(
        f"/api/channels/{channel}/messages",
        content=json.dumps(body),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422
    if file_id.isprintable():
        assert admin.get(f"/api/files/{file_id}").status_code == 422
        assert admin.delete(f"/api/files/{file_id}").status_code == 422


def test_unexpected_error_is_answered_and_logged_briefly(
    world: World, admin: Browser, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def fail(*_: object) -> None:
        raise OverflowError("詳細")

    monkeypatch.setattr("app.deps.security.digest", fail)
    caplog.set_level(logging.INFO)
    for _ in range(3):
        response = admin.get("/api/me")
        assert response.status_code == 500
        assert response.json() == {
            "detail": "サーバでエラーが起きました。時間をおいてやり直してください"
        }
        assert response.headers["cache-control"] == "no-store"
    reports = [record for record in caplog.records if record.name == "app"]
    assert len(reports) == 3
    assert all(
        re.fullmatch(r"想定外の例外: OverflowError（deps\.py:\d+）", r.getMessage())
        for r in reports
    )
    # 2回目からはトレースバックを省く
    assert [bool(record.exc_info) for record in reports] == [True, False, False]
    accesses = [json.loads(r.getMessage()) for r in caplog.records if r.name == "access"]
    assert [entry["status"] for entry in accesses] == [500, 500, 500]


@pytest.mark.parametrize(
    ("error", "started"),
    [(RuntimeError, True), (asyncio.CancelledError, True), (asyncio.CancelledError, False)],
)
def test_errors_that_cannot_be_answered_are_passed_on(
    error: type[BaseException], started: bool
) -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if started:
            await send({"type": "http.response.start", "status": 200, "headers": []})
        raise error

    async def receive() -> Message:
        return {"type": "http.request"}

    async def send(message: Message) -> None:
        sent.append(message["type"])

    sent: list[str] = []
    scope = {"type": "http", "method": "GET", "path": "/", "headers": []}

    async def scenario() -> None:
        with pytest.raises(error):
            await GuardMiddleware(app)(scope, receive, send)

    asyncio.run(scenario())
    assert sent == (["http.response.start"] if started else [])


def test_interrupted_upload_is_not_reported(caplog: pytest.LogCaptureFixture) -> None:
    async def app(scope: Scope, receive: Receive, _: Send) -> None:
        await Request(scope, receive).body()

    async def receive() -> Message:
        return {"type": "http.disconnect"}

    async def send(_: Message) -> None:
        raise AssertionError("応答を返す相手がいない")

    caplog.set_level(logging.INFO)
    scope = {"type": "http", "method": "GET", "path": "/", "headers": []}
    asyncio.run(GuardMiddleware(app)(scope, receive, send))
    [record] = caplog.records
    assert record.name == "access"
    assert json.loads(record.getMessage())["status"] == 499
