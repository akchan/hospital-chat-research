"""利用者が入力した内容を、ログに出さないこと。CANARYで始まる目印が出ないかを調べる。"""

from __future__ import annotations

import json
import logging
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from conftest import MEMBER, Browser, World
from sqlalchemy import select

from app import audit, backup, logsafe
from app.config import Settings
from app.models import AuditLog
from app.syslog import format_message

BACKEND = Path(__file__).parents[1]


def formatted(records: list[logging.LogRecord]) -> str:
    """本番と同じ整形をした出力。"""
    formatter = logsafe.SafeFormatter(logsafe.FORMAT)
    return "\n".join(formatter.format(record) for record in records)


def test_free_text_stays_in_the_database(
    world: World, admin: Browser, caplog: pytest.LogCaptureFixture
) -> None:
    member = world.member(admin, MEMBER)
    caplog.set_level(logging.INFO)
    url = f"/api/admin/users/{member.user_id}"
    profile = {"display_name": "CANARY氏名", "department": "CANARY所属"}
    assert admin.patch(url, json=profile).status_code == 200
    for operation in ["reset-password", "reset-totp"]:
        body = {"confirmation": "CANARY確認の方法", **world.reauth(admin)}
        assert admin.post(f"{url}/{operation}", json=body).status_code == 200
    assert admin.post("/api/admin/audit.csv", json={"actor": "CANARY絞り込み"}).status_code == 200

    output = formatted(caplog.records)
    with world.ctx.db.read() as db:
        items = [audit.as_dict(entry) for entry in db.scalars(select(AuditLog))]
    stored = json.dumps([item["detail"] for item in items], ensure_ascii=False)
    sent = b"".join(format_message(item, "api") for item in items).decode()
    for marker in ["CANARY氏名", "CANARY所属", "CANARY確認の方法", "CANARY絞り込み"]:
        assert marker in stored
        assert marker not in output
        assert marker not in sent
    assert '"omitted": ["confirmation"]' in output
    assert '"omitted": ["after", "before"]' in sent
    # 管理画面では、これまでどおり読める
    assert "CANARY確認の方法" in admin.post("/api/admin/audit", json={}).text


def test_new_audit_details_are_left_out_by_default() -> None:
    item = {"detail": {"memo": "CANARY", "channel": 1}}
    assert audit.for_log(item)["detail"] == {"channel": 1, "omitted": ["memo"]}


def test_the_kind_of_a_blocked_address_is_logged() -> None:
    item = {"detail": {"kind": "token"}}
    assert audit.for_log(item)["detail"] == {"kind": "token"}


def test_broken_rows_do_not_put_content_in_the_log(
    world: World, admin: Browser, caplog: pytest.LogCaptureFixture
) -> None:
    channel = world.channel(admin)
    message = world.post(admin, channel, "本文").json()["id"]
    with closing(sqlite3.connect(world.ctx.settings.db_path)) as db, db:
        # 末尾が不正なUTF-8の行。sqlite3の例外の文には、列の内容が入る
        db.execute(
            "UPDATE messages SET body = CAST(X'43414E4152592D31FF' AS TEXT) WHERE id = ?",
            (message,),
        )
    response = admin.get(f"/api/channels/{channel}/messages")
    assert response.status_code == 500
    assert "CANARY" not in response.text
    output = formatted(caplog.records)
    assert "OperationalError" in output
    assert "CANARY" not in output


def test_backup_errors_do_not_contain_content(world: World, admin: Browser) -> None:
    channel = world.channel(admin)
    world.upload(admin, channel, b"content")
    with closing(sqlite3.connect(world.ctx.settings.db_path)) as db, db:
        db.execute("UPDATE files SET storage_name = CAST(X'43414E415259FF' AS TEXT)")
    with pytest.raises(backup.BackupError) as raised:
        backup.backup(world.ctx.settings, world.ctx.now())
    assert "OperationalError" in str(raised.value)
    assert "CANARY" not in str(raised.value)


def test_unknown_method_names_are_not_logged(
    admin: Browser, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    admin.request("CANARY-METHOD", "/api/me")
    [record] = [r for r in caplog.records if r.name == "access"]
    assert json.loads(record.getMessage())["method"] == "OTHER"


@pytest.mark.parametrize(
    "path",
    ["/api/users", "/api/admin/users", "/api/admin/users.csv", "/api/admin/audit.csv"],
)
def test_search_words_are_not_accepted_in_the_url(admin: Browser, path: str) -> None:
    assert admin.get(path, params={"q": "CANARY"}).status_code == 405


SCRIPT = """
import asyncio, logging, logging.config, sys, threading, warnings
from uvicorn.config import LOGGING_CONFIG
from app import logsafe

logging.config.dictConfig(LOGGING_CONFIG)
logsafe.configure(sys.stdout)
logger = logging.getLogger("app")
secret = "CANARY-" + "SECRET"


def fail():
    try:
        {}[secret]
    except KeyError as error:
        raise ValueError(secret) from error


def group():
    raise ExceptionGroup(secret, [TypeError(secret)])


for raising in (fail, group):
    try:
        raising()
    except Exception as error:
        logger.exception("failed")
        logger.error("failed: %s", error)
        logger.error(error)
        logging.getLogger("uvicorn.error").exception("Exception in ASGI application")

logging.getLogger("uvicorn.error").error(
    'Traceback (most recent call last):\\n  File "app.py", line 1, in start\\nValueError: ' + secret
)
logging.getLogger("uvicorn.access").info('"GET /api/users?q=%s"', secret)
warnings.warn(secret)
thread = threading.Thread(target=fail)
thread.start()
thread.join()


async def forgotten():
    loop = asyncio.get_running_loop()
    loop.call_exception_handler({"message": secret, "exception": ValueError(secret)})


asyncio.run(forgotten())
logger.info("%d", secret)


class Release:
    def __del__(self):
        raise ValueError(secret)


Release()
fail()
"""


def test_exception_messages_and_warnings_are_not_printed() -> None:
    result = subprocess.run(
        [sys.executable, "-c", SCRIPT], cwd=BACKEND, capture_output=True, text=True
    )
    output = result.stdout + result.stderr
    assert result.returncode == 1
    assert "CANARY" not in output
    # 型と発生箇所は残る
    assert "builtins.ValueError" in output
    assert "builtins.KeyError" in output
    assert "builtins.TypeError" in output
    assert "UserWarning" in output
    assert 'File "app.py", line 1, in start' in output
    assert "in fail" in output
    assert result.stderr == ""


def test_startup_problems_are_still_explained() -> None:
    env_error = logsafe.describe(logsafe.ConfigError("BACKUP_KEEP には整数を指定してください"))
    assert "BACKUP_KEEP" in env_error
    with pytest.raises(logsafe.ConfigError):
        Settings(syslog_protocol="x")
