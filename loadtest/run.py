"""ピーク時の負荷をかけ、仕様の合格条件を満たすかを測る。

- 750人がSSEを接続したまま、全体で毎秒15件を投稿する
- 通知を受けた利用者は、画面と同じAPIを呼ぶ（5人に4人はチャンネルを、1人は一覧を表示中とする）
- 主要なAPIの応答時間の95パーセンタイルが0.5秒以内なら合格

ログインの手順は対象外とし、負荷試験用のDBにセッションを直接作る。
"""

from __future__ import annotations

import argparse
import asyncio
import itertools
import json
import random
import sys
import time
from collections import defaultdict
from ipaddress import IPv4Address

import httpx2 as httpx
from sqlalchemy import select

from app.bootstrap import build_context
from app.config import Settings
from app.deps import COOKIE, start_session
from app.models import Membership, User

BASE = "http://nginx:8080"
LIMIT_MS = 500
# 画面が続けて届いた通知をまとめる間隔。frontend/src/lib/session.ts と合わせる
COALESCE = (0.2, 0.8)

numbers = itertools.count(1)
timings: dict[str, list[float]] = defaultdict(list)
errors: dict[str, int] = defaultdict(int)
delivered: list[float] = []
posted: dict[int, float] = {}
recording = False


def prepare(count: int) -> list[tuple[str, int]]:
    ctx = build_context(Settings.from_env())
    result = []
    with ctx.db.write() as db:
        rows = db.execute(
            select(User.id, Membership.channel_id)
            .join(Membership, Membership.user_id == User.id)
            .where(User.login_id.like("test%"), Membership.left_at.is_(None))
            .order_by(User.id)
            .limit(count)
        ).all()
        for user_id, channel_id in rows:
            token, _ = start_session(ctx, db, user_id, totp_verified=True)
            result.append((token, channel_id))
    ctx.db.close()
    if len(result) < count:
        sys.exit(f"テスト用のユーザが足りません（{len(result)}人）")
    return result


class Person:
    def __init__(self, client: httpx.AsyncClient, token: str, channel: int, listing: bool) -> None:
        self.client = client
        self.channel = channel
        # チャンネルを開かず、一覧だけを表示している人
        self.listing = listing
        # 接続元ごとの制限がまとめてかからないよう、1人ずつ別のIPアドレスを名乗る
        address = str(IPv4Address("10.0.0.0") + next(numbers))
        self.headers = {"Cookie": f"{COOKIE}={token}", "Origin": BASE, "X-Forwarded-For": address}
        self.dirty: set[str] = set()
        self.wake = asyncio.Event()
        self.read = 0

    async def call(self, name: str, method: str, path: str, body: object = None) -> object:
        started = time.monotonic()
        try:
            response = await self.client.request(
                method, f"{BASE}/api{path}", headers=self.headers, json=body
            )
            ok = response.status_code < 400
            data = response.json() if ok else None
        except httpx.HTTPError:
            ok, data = False, None
        if recording:
            timings[name].append((time.monotonic() - started) * 1000)
            if not ok:
                errors[name] += 1
        return data

    async def listen(self, ready: asyncio.Semaphore) -> None:
        async with self.client.stream(
            "GET", f"{BASE}/api/events", headers=self.headers, timeout=httpx.Timeout(10, read=60)
        ) as response:
            response.raise_for_status()
            ready.release()
            async for line in response.aiter_lines():
                if not line.startswith("data: "):
                    continue
                kind = json.loads(line[6:])["type"]
                # 既読の人数は通知に含まれるため、取得は起きない
                if kind != "read":
                    self.dirty.add(kind)
                    self.wake.set()

    async def refresh(self) -> None:
        """通知を受けて画面が行う取得。"""
        while True:
            await self.wake.wait()
            await asyncio.sleep(random.uniform(*COALESCE))
            self.wake.clear()
            kinds, self.dirty = self.dirty, set()
            if "logout" in kinds:
                errors["logout"] += 1
                return
            if self.listing:
                await self.call("channels", "GET", "/channels")
                continue
            # 新着だけの通知なら、画面は最後に表示したメッセージより後だけを取得する
            only_new = kinds == {"posted"} and self.read > 0
            query = f"?after={self.read}" if only_new else ""
            calls = [self.call("messages", "GET", f"/channels/{self.channel}/messages{query}")]
            if not only_new:
                calls.append(self.call("channels", "GET", "/channels"))
            data, *_ = await asyncio.gather(*calls)
            messages = data["messages"] if isinstance(data, dict) else []
            now = time.monotonic()
            for message in messages:
                sent = posted.get(message["id"])
                if message["id"] > self.read and sent is not None and recording:
                    delivered.append((now - sent) * 1000)
            if messages and messages[0]["id"] > self.read:
                self.read = messages[0]["id"]
                await self.call(
                    "read", "POST", f"/channels/{self.channel}/read", {"message_id": self.read}
                )


async def poster(people: list[Person], rate: float) -> None:
    pending = set()
    n = 0
    start = time.monotonic()
    while True:
        n += 1
        await asyncio.sleep(max(0, start + n / rate - time.monotonic()))

        async def post(number: int) -> None:
            person = random.choice(people)
            started = time.monotonic()
            data = await person.call(
                "post",
                "POST",
                f"/channels/{person.channel}/messages",
                {"body": f"負荷試験 {number}", "client_id": f"load-{random.getrandbits(60):x}"},
            )
            if isinstance(data, dict):
                posted[data["id"]] = started

        task = asyncio.create_task(post(n))
        pending.add(task)
        task.add_done_callback(pending.discard)


def percentile(values: list[float], p: float) -> float:
    return sorted(values)[min(len(values) - 1, int(len(values) * p))]


async def main() -> None:
    global recording
    parser = argparse.ArgumentParser()
    parser.add_argument("--users", type=int, default=750)
    parser.add_argument("--rate", type=float, default=15)
    parser.add_argument("--seconds", type=int, default=45)
    options = parser.parse_args()

    accounts = prepare(options.users)
    limits = httpx.Limits(max_connections=None, max_keepalive_connections=500)
    async with httpx.AsyncClient(limits=limits, timeout=30) as client:
        people = [
            Person(client, token, channel, listing=index % 5 == 0)
            for index, (token, channel) in enumerate(accounts)
        ]
        ready = asyncio.Semaphore(0)
        tasks = []
        for index, person in enumerate(people):
            tasks.append(asyncio.create_task(person.listen(ready)))
            tasks.append(asyncio.create_task(person.refresh()))
            if index % 50 == 49:
                await asyncio.sleep(0.5)
        for _ in people:
            await asyncio.wait_for(ready.acquire(), 30)
        await asyncio.sleep(5)
        print(f"{len(people)}人が接続しました。毎秒{options.rate:g}件の投稿を始めます")
        tasks.append(asyncio.create_task(poster(people, options.rate)))
        await asyncio.sleep(5)
        recording = True
        await asyncio.sleep(options.seconds)
        recording = False
        dropped = sum(task.done() for task in tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    failed = bool(errors) or dropped > 0
    print(f"{'API':<10}{'回数':>8}{'毎秒':>8}{'p50':>8}{'p95':>8}{'p99':>8}  (ms)")
    for name, values in sorted(timings.items()):
        p95 = percentile(values, 0.95)
        failed |= p95 > LIMIT_MS
        print(
            f"{name:<10}{len(values):>8}{len(values) / options.seconds:>8.1f}"
            f"{percentile(values, 0.5):>8.0f}{p95:>8.0f}{percentile(values, 0.99):>8.0f}"
        )
    if delivered:
        print(
            f"投稿から相手の画面に届くまで: p50 {percentile(delivered, 0.5):.0f}ms、"
            f"p95 {percentile(delivered, 0.95):.0f}ms"
        )
    print(f"エラー: {dict(errors) or 'なし'}、切断: {dropped}")
    print("不合格" if failed else "合格")
    sys.exit(failed)


if __name__ == "__main__":
    asyncio.run(main())
