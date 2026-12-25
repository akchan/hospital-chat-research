"""時間のかかる処理と、短い処理のスレッドを分ける。"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from functools import partial, wraps

import anyio.to_thread

# 短い処理は、並行するスレッドが多いほどPythonのロック（GIL）の奪い合いで遅くなる
SHORT_THREADS = 2
# パスワードの計算は1回に64MBのメモリを使うため、同時に行う数を抑える
_password_pool = ThreadPoolExecutor(4, thread_name_prefix="password")
# ウイルス検査と形式の判定を待つ間、他の処理のスレッドを占有しない
_upload_pool = ThreadPoolExecutor(4, thread_name_prefix="upload")
_heavy_pool = ThreadPoolExecutor(2, thread_name_prefix="heavy")


def limit_short_threads() -> None:
    anyio.to_thread.current_default_thread_limiter().total_tokens = SHORT_THREADS


def _in_pool[**P, R](pool: ThreadPoolExecutor, func: Callable[P, R]) -> Callable[P, Awaitable[R]]:
    @wraps(func)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(pool, partial(func, *args, **kwargs))

    return wrapper


def uses_password_hash[**P, R](func: Callable[P, R]) -> Callable[P, Awaitable[R]]:
    """ログインが集中しても、投稿や閲覧に使うスレッドを埋めないようにする。"""
    return _in_pool(_password_pool, func)


def heavy_query[**P, R](func: Callable[P, R]) -> Callable[P, Awaitable[R]]:
    """監査ログの検索やCSVの出力など、件数に応じて時間がかかる処理に付ける。"""
    return _in_pool(_heavy_pool, func)


async def in_upload_pool[**P, R](func: Callable[P, R], *args: P.args, **kwargs: P.kwargs) -> R:
    return await _in_pool(_upload_pool, func)(*args, **kwargs)
