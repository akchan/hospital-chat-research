"""ログに、例外の説明や警告の文章を出さない。入力値やDBの内容が含まれることがあるため。"""

from __future__ import annotations

import logging
import re
import sqlite3
import sys
import threading
import traceback
import warnings
from collections.abc import Mapping
from types import TracebackType
from typing import Any, TextIO

FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"
# 整形済みのトレースバックから、発生箇所の行だけを取り出す
FRAME = re.compile(r'^ *File "[^"\n]+", line \d+, in [\w<>.]+$', re.MULTILINE)


class ConfigError(ValueError):
    """設定の誤り。説明はアプリが決めた文なので、ログにも出す。"""


class StartupError(RuntimeError):
    """起動できない理由。説明はアプリが決めた文なので、ログにも出す。"""


def reason(error: BaseException) -> str:
    """運用者に見せる理由。

    SQLiteの例外の文には、読み込めなかった列の内容が入ることがあるため、種類だけにする。
    """
    if isinstance(error, OSError):
        return str(error)
    original = getattr(error, "orig", None) or error
    code = getattr(original, "sqlite_errorname", None)
    kind = type(original).__name__
    return f"{kind} {code}" if isinstance(original, sqlite3.Error) and code else kind


def describe(error: BaseException, seen: set[int] | None = None) -> str:
    """例外の型と発生箇所だけを、原因の連鎖も含めて書き出す。"""
    seen = set() if seen is None else seen
    if id(error) in seen:
        return ""
    seen.add(id(error))
    parts = []
    cause = error.__cause__ or (None if error.__suppress_context__ else error.__context__)
    if cause is not None:
        parts.append(describe(cause, seen))
    for frame in traceback.extract_tb(error.__traceback__):
        parts.append(f'  File "{frame.filename}", line {frame.lineno}, in {frame.name}')
    name = f"{type(error).__module__}.{type(error).__qualname__}"
    code = getattr(error, "sqlite_errorname", None) or getattr(error, "errno", None)
    if isinstance(error, ConfigError | StartupError):
        name = f"{name}: {error}"
    elif code:
        name = f"{name} [{code}]"
    parts.append(name)
    if isinstance(error, BaseExceptionGroup):
        parts.extend(describe(child, seen) for child in error.exceptions)
    return "\n".join(filter(None, parts))


def _plain(value: object) -> object:
    return type(value).__name__ if isinstance(value, BaseException) else value


class SafeFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        record = logging.makeLogRecord(record.__dict__)
        record.exc_text = record.stack_info = None
        record.msg = _plain(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(_plain(value) for value in record.args)
        elif isinstance(record.args, Mapping):
            record.args = {key: _plain(value) for key, value in record.args.items()}
        if record.name == "asyncio":
            # 本文に、例外やコールバックの引数の内容が入る
            record.msg, record.args = "asyncioで処理されなかったエラー", ()
        elif "Traceback (most recent call last)" in str(record.msg):
            # uvicornは起動と終了の失敗を、整形済みの文字列で渡してくる
            frames = FRAME.findall(str(record.msg))
            record.msg, record.args = "\n".join(["起動か終了に失敗しました", *frames]), ()
        return super().format(record)

    def formatException(self, ei: Any) -> str:
        return describe(ei[1]) if ei[1] is not None else ""


def _show_warning(
    message: Warning | str,
    category: type[Warning],
    filename: str,
    lineno: int,
    file: TextIO | None = None,
    line: str | None = None,
) -> None:
    logging.getLogger("app").warning("%s（%s:%d）", category.__name__, filename, lineno)


def _uncaught(kind: type[BaseException], error: BaseException, trace: TracebackType | None) -> None:
    logging.getLogger("app").critical("捕まえなかった例外", exc_info=(kind, error, trace))


def configure(stream: TextIO, level: int = logging.INFO) -> None:
    """プロセスのログの出力を、すべてSafeFormatterに通す。"""
    handler = logging.StreamHandler(stream)
    handler.setFormatter(SafeFormatter(FORMAT))
    logging.basicConfig(level=level, handlers=[handler], force=True)
    # uvicornは自分のハンドラで出すため、外して上のハンドラにまとめる
    for name in ("uvicorn", "uvicorn.error", "uvicorn.asgi"):
        target = logging.getLogger(name)
        target.handlers.clear()
        target.propagate = True
    # URLには利用者が入力した値が入る。起動の引数（--no-access-log）を忘れても出さない
    access = logging.getLogger("uvicorn.access")
    access.handlers.clear()
    access.propagate = False
    # ログの整形に失敗したときに、引数をそのまま標準エラーに書かない
    logging.raiseExceptions = False
    logging.lastResort = None
    warnings.showwarning = _show_warning
    sys.excepthook = _uncaught
    threading.excepthook = lambda args: _uncaught(
        args.exc_type, args.exc_value or args.exc_type(), args.exc_traceback
    )
    sys.unraisablehook = lambda args: logging.getLogger("app").error(
        "解放の処理で例外が起きました: %s", args.exc_type.__name__
    )
