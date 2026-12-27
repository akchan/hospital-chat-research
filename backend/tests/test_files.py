from __future__ import annotations

import contextlib
import io
import os
import socket
import sqlite3
import subprocess
import sys
import time
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from threading import Thread
from typing import Any

import pytest
from conftest import Browser, World
from fastapi import HTTPException
from PIL import Image
from sqlalchemy import select

from app import backup, maintenance, storage
from app.config import Settings
from app.inspection import MAX_REPLY, WALL_SECONDS, Inspection, inspect_safely
from app.inspector import InspectorUnavailableError, SocketInspector
from app.models import AuditLog, RemovedFile, StoredFile
from app.routers.files import clean_filename
from app.scanner import ClamdScanner, ScannerUnavailableError, parse_reply
from app.throttle import RateCounter
from app.uploads import UploadGate

SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
HTML = b"<!doctype html><script>alert(1)</script>"


@pytest.fixture
def pair(world: World, admin: Browser) -> tuple[Browser, Browser, int]:
    alice, bob = world.member(admin, "alice"), world.member(admin, "bob")
    return alice, bob, world.channel(alice, bob)


def image(kind: str) -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", (20, 10), "teal").save(buffer, kind)
    return buffer.getvalue()


def archive(**entries: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as file:
        for name, body in entries.items():
            file.writestr(name.replace("__", "."), body)
    return buffer.getvalue()


@pytest.mark.parametrize(
    ("name", "content", "preview", "warning"),
    [
        ("a.png", image("PNG"), "image", None),
        ("a.jpg", image("JPEG"), "image", None),
        ("a.gif", image("GIF"), "image", None),
        ("a.webp", image("WEBP"), "image", None),
        ("a.bmp", image("BMP"), None, None),
        ("a.svg", SVG, None, None),
        ("a.html", HTML, None, None),
        ("fake.png", HTML, None, None),
        ("fake.png", b"\x89PNG\r\n\x1a\n" + b"x" * 50, None, None),
        ("fake.pdf", b"MZ\x90", None, "executable"),
        ("run.ps1", b"Get-Item", None, "executable"),
        ("book.xlsm", archive(a__xml="x"), None, "macro"),
        ("book.xlsx", archive(vbaProject__bin="x"), None, "macro"),
        ("a.zip", archive(setup__exe="x"), None, "executable"),
        ("a.zip", archive(memo__txt="x"), None, None),
        ("a.zip", b"PK\x03\x04broken", None, "unscannable"),
        ("a.docx", b"not a zip", None, "unscannable"),
        ("a.dat", b"prefix" + archive(setup__exe="x"), None, "executable"),
        ("a.png", image("PNG") + archive(setup__exe="x"), None, "executable"),
        ("a.zip", archive(**{"setup__exe. ": "x"}), None, "executable"),
        ("a.zip", archive(book__xlsm="x"), None, "macro"),
    ],
)
def test_type_is_decided_from_content(
    world: World,
    pair: tuple[Browser, Browser, int],
    name: str,
    content: bytes,
    preview: str | None,
    warning: str | None,
) -> None:
    alice, _, channel = pair
    response = world.upload(alice, channel, content, name)
    assert response.status_code == 201, response.text
    assert (response.json()["preview"], response.json()["warning"]) == (preview, warning)


def test_download_headers(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, bob, channel = pair
    png = world.upload(alice, channel, image("PNG"), "%E5%9B%B3.png").json()
    svg = world.upload(alice, channel, SVG, "a.svg").json()
    world.post(alice, channel, "", [png["id"], svg["id"]])
    assert png["name"] == "図.png"

    inline = bob.get(f"/api/files/{png['id']}", params={"inline": 1}).headers
    assert inline["content-type"] == "image/png"
    assert inline["content-disposition"].startswith("inline;")
    assert inline["x-accel-redirect"].startswith("/_files/")
    # プレビューできない形式は、指定されてもダウンロード扱いのまま
    forced = bob.get(f"/api/files/{svg['id']}", params={"inline": 1}).headers
    assert forced["content-type"] == "application/octet-stream"
    assert forced["content-disposition"].startswith("attachment;")
    assert forced["x-content-type-options"] == "nosniff"


def test_unposted_file_is_private(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, bob, channel = pair
    file = world.upload(alice, channel, b"draft").json()["id"]
    assert bob.get(f"/api/files/{file}").status_code == 404
    assert world.post(bob, channel, "横取り", [file]).status_code == 400
    assert alice.delete(f"/api/files/{file}").status_code == 200
    assert alice.get(f"/api/files/{file}").status_code == 404


def test_file_cannot_move_to_another_channel(
    world: World, admin: Browser, pair: tuple[Browser, Browser, int]
) -> None:
    alice, _, channel = pair
    other = world.channel(alice, admin)
    file = world.upload(alice, channel, b"data").json()["id"]
    assert world.post(alice, other, "", [file]).status_code == 400
    assert world.post(alice, channel, "", [file]).status_code == 201
    assert world.post(alice, channel, "", [file]).status_code == 400


def test_infected_file_is_rejected(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, _, channel = pair
    world.scanner.verdicts[b"virus"] = "infected"
    assert world.upload(alice, channel, b"a virus").status_code == 422
    assert "file.virus_found" in world.actions()
    assert list(world.ctx.settings.files_dir.iterdir()) == []
    assert list(world.ctx.settings.tmp_dir.iterdir()) == []


def test_unscannable_image_has_no_preview(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, _, channel = pair
    world.scanner.verdicts[b"PNG"] = "unscannable"
    file = world.upload(alice, channel, image("PNG"), "a.png").json()
    assert (file["preview"], file["warning"]) == (None, "unscannable")


def test_upload_stops_without_scanner(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, _, channel = pair
    world.scanner.available = False
    assert world.upload(alice, channel, b"data").status_code == 503
    assert list(world.ctx.settings.tmp_dir.iterdir()) == []
    assert world.post(alice, channel, "投稿はできる").status_code == 201


def test_upload_stops_without_inspector(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, _, channel = pair
    world.inspector.available = False
    assert world.upload(alice, channel, b"data").status_code == 503
    assert list(world.ctx.settings.tmp_dir.iterdir()) == []
    assert list(world.ctx.settings.files_dir.iterdir()) == []
    world.inspector.available = True
    assert world.upload(alice, channel, b"data").status_code == 201


def test_upload_limits(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, _, channel = pair
    world.ctx.settings = replace(world.ctx.settings, max_file_bytes=1024 * 1024)
    assert world.upload(alice, channel, b"x" * (1024 * 1024)).status_code == 201
    assert world.upload(alice, channel, b"x" * (1024 * 1024 + 1)).status_code == 413
    assert world.upload(alice, channel, b"").status_code == 400
    world.ctx.uploads = UploadGate(replace(world.ctx.settings, min_free_bytes=2**62))
    assert world.upload(alice, channel, b"x").status_code == 507


def test_old_orphans_are_removed(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, _, channel = pair
    orphan = world.upload(alice, channel, b"orphan").json()["id"]
    posted = world.upload(alice, channel, b"posted").json()["id"]
    world.post(alice, channel, "", [posted])
    world.clock.advance(hours=24, seconds=1)
    maintenance.run_once(world.ctx)
    with world.ctx.db.read() as db:
        assert db.get(StoredFile, orphan) is None
        assert db.get(StoredFile, posted) is not None
    assert len(list(world.ctx.settings.files_dir.iterdir())) == 1


def test_unreferenced_files_are_removed(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, _, channel = pair
    world.upload(alice, channel, b"known")
    stray = world.ctx.settings.files_dir / "stray"
    stray.write_bytes(b"x")
    old = time.time() - 7200
    for path in world.ctx.settings.files_dir.iterdir():
        os.utime(path, (old, old))
    maintenance.remove_unreferenced(world.ctx)
    assert not stray.exists()
    assert len(list(world.ctx.settings.files_dir.iterdir())) == 1


def test_bulk_download_is_flagged(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, bob, channel = pair
    file = world.upload(alice, channel, image("PNG"), "a.png").json()["id"]
    world.post(alice, channel, "", [file])
    for _ in range(40):
        bob.get(f"/api/files/{file}", params={"inline": 1})
    for _ in range(30):
        bob.get(f"/api/files/{file}")
    assert "file.bulk_download" not in world.actions()
    bob.get(f"/api/files/{file}")
    assert world.actions().count("file.bulk_download") == 1


def test_bulk_preview_is_flagged(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, _, channel = pair
    world.ctx.previews = RateCounter(5, timedelta(minutes=10))
    file = world.upload(alice, channel, image("PNG"), "a.png").json()["id"]
    for _ in range(6):
        alice.get(f"/api/files/{file}", params={"inline": 1})
    assert world.actions().count("file.bulk_download") == 1


def test_upload_gate_limits_space_and_count(settings: Settings) -> None:
    storage.prepare(settings)
    free = storage.free_bytes(settings)
    gate = UploadGate(replace(settings, min_free_bytes=free // 2))
    with gate.enter(1, free // 3):
        # 受信中の分を差し引くため、残りの空きだけでは足りない
        with pytest.raises(HTTPException) as caught, gate.enter(2, free // 3):
            pass
        assert caught.value.status_code == 507
        with gate.enter(1, 1), pytest.raises(HTTPException) as caught, gate.enter(1, 1):
            pass
        assert caught.value.status_code == 429
    with gate.enter(2, free // 3):
        pass


def limit_storage(world: World, size: int) -> None:
    world.ctx.settings = replace(world.ctx.settings, storage_bytes_per_user=size)


def attach(world: World, browser: Browser, channel: int, size: int, name: str = "a.bin") -> str:
    # 古い順を区別できるように、時計を進める
    world.clock.advance(seconds=1)
    response = world.upload(browser, channel, b"x" * size, name)
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def post_file(world: World, browser: Browser, channel: int, size: int, name: str = "a.bin") -> str:
    file = attach(world, browser, channel, size, name)
    assert world.post(browser, channel, "", [file]).status_code == 201
    return file


def attachments(browser: Browser, channel: int) -> list[dict[str, Any]]:
    """チャンネルの添付ファイル。投稿の古い順。"""
    found = browser.get(f"/api/channels/{channel}/messages").json()["messages"]
    return [file for message in reversed(found) for file in message["files"]]


def removals(world: World) -> list[tuple[str, dict[str, Any], int | None, bool]]:
    with world.ctx.db.read() as db:
        query = select(AuditLog).where(AuditLog.action == "file.removed_over_quota")
        return [
            (str(e.target), e.detail, e.actor_id, e.attention)
            for e in db.scalars(query.order_by(AuditLog.id))
        ]


def test_oldest_posted_files_are_removed(
    world: World,
    admin: Browser,
    pair: tuple[Browser, Browser, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alice, bob, channel = pair
    other = world.channel(alice, admin)
    limit_storage(world, 100)
    theirs = post_file(world, bob, channel, 90)
    oldest = post_file(world, alice, other, 40, "old.txt")
    second = post_file(world, alice, channel, 40)
    assert removals(world) == []

    sent: list[tuple[list[int], dict[str, Any]]] = []
    monkeypatch.setattr(world.ctx.hub, "publish", lambda ids, item: sent.append((list(ids), item)))
    third = post_file(world, alice, channel, 20)
    assert removals(world) == []
    last = post_file(world, alice, channel, 40)

    assert removals(world) == [
        (f"file:{oldest}", {"channel": other, "posted": True}, alice.user_id, False),
    ]
    assert attachments(alice, other) == [
        {
            "id": oldest,
            "name": "old.txt",
            "size": 40,
            "preview": None,
            "warning": None,
            "removed": True,
        }
    ]
    assert alice.get(f"/api/files/{oldest}").status_code == 404
    assert [(f["id"], f["removed"]) for f in attachments(alice, channel)] == [
        (theirs, False),
        (second, False),
        (third, False),
        (last, False),
    ]
    assert len(list(world.ctx.settings.files_dir.iterdir())) == 4
    # 削除があった別のチャンネルにも知らせる
    assert sorted((item["type"], item["channel_id"]) for _, item in sent) == [
        ("channel", other),
        ("posted", channel),
        ("posted", channel),
    ]

    sent.clear()
    post_file(world, alice, channel, 40)
    # 投稿先の古い添付を削除した場合は、通知を1回にして全体を取り直させる
    assert [(item["type"], item["channel_id"]) for _, item in sent] == [("channel", channel)]
    removed = {f["id"] for f in attachments(alice, channel) if f["removed"]}
    assert removed == {second}


def test_removal_follows_post_order_not_upload_order(
    world: World, pair: tuple[Browser, Browser, int]
) -> None:
    alice, _, channel = pair
    limit_storage(world, 100)
    early = attach(world, alice, channel, 40)
    posted_first = post_file(world, alice, channel, 40)
    assert world.post(alice, channel, "", [early]).status_code == 201
    post_file(world, alice, channel, 40)
    assert [target for target, *_ in removals(world)] == [f"file:{posted_first}"]


def test_attachments_of_the_new_post_are_kept(
    world: World, pair: tuple[Browser, Browser, int]
) -> None:
    alice, _, channel = pair
    older, newer = attach(world, alice, channel, 30), attach(world, alice, channel, 30)
    assert world.post(alice, channel, "", [newer, older]).status_code == 201
    pending = [attach(world, alice, channel, 20), attach(world, alice, channel, 20)]
    # 今回の投稿の添付だけで上限を超えていても、削除しない
    limit_storage(world, 30)
    assert world.post(alice, channel, "", pending).status_code == 201
    assert [(f["id"], f["removed"]) for f in attachments(alice, channel)] == [
        (older, True),
        (newer, True),
        (pending[0], False),
        (pending[1], False),
    ]


def test_oldest_unposted_files_are_removed(
    world: World, pair: tuple[Browser, Browser, int]
) -> None:
    alice, bob, channel = pair
    limit_storage(world, 100)
    posted = post_file(world, alice, channel, 90)
    theirs = attach(world, bob, channel, 90)
    first, second = attach(world, alice, channel, 40), attach(world, alice, channel, 40)
    third = attach(world, alice, channel, 40)
    with world.ctx.db.read() as db:
        assert db.get(StoredFile, first) is None
        assert all(db.get(StoredFile, i) for i in [posted, theirs, second, third])
        assert db.scalar(select(RemovedFile)) is None
    assert len(list(world.ctx.settings.files_dir.iterdir())) == 4
    assert removals(world) == [
        (f"file:{first}", {"channel": channel, "posted": False}, alice.user_id, False)
    ]


def test_cancelled_upload_keeps_posted_files(
    world: World, pair: tuple[Browser, Browser, int]
) -> None:
    alice, _, channel = pair
    limit_storage(world, 100)
    posted = post_file(world, alice, channel, 60)
    pending = attach(world, alice, channel, 60)
    assert alice.delete(f"/api/files/{pending}").status_code == 200
    assert world.post(alice, channel, "添付なし").status_code == 201
    assert alice.get(f"/api/files/{posted}").status_code == 200
    assert removals(world) == []


def test_refused_upload_removes_nothing(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, _, channel = pair
    limit_storage(world, 100)
    pending = attach(world, alice, channel, 60)
    world.scanner.verdicts[b"virus"] = "infected"
    assert world.upload(alice, channel, b"virus" * 12).status_code == 422
    world.inspector.available = False
    assert world.upload(alice, channel, b"x" * 60).status_code == 503
    world.scanner.available = False
    assert world.upload(alice, channel, b"x" * 60).status_code == 503
    with world.ctx.db.read() as db:
        assert db.get(StoredFile, pending) is not None
    assert removals(world) == []


def test_resent_post_removes_nothing(world: World, pair: tuple[Browser, Browser, int]) -> None:
    alice, _, channel = pair
    limit_storage(world, 100)
    post_file(world, alice, channel, 40)
    file = attach(world, alice, channel, 40)
    body = {"body": "", "file_ids": [file], "client_id": "resent-0001"}
    first = alice.post(f"/api/channels/{channel}/messages", json=body)
    limit_storage(world, 10)
    again = alice.post(f"/api/channels/{channel}/messages", json=body)
    assert again.json() == first.json()
    assert removals(world) == []
    assert len(list(world.ctx.settings.files_dir.iterdir())) == 2


def test_deleted_message_forgets_removed_files(
    world: World, pair: tuple[Browser, Browser, int]
) -> None:
    alice, _, channel = pair
    limit_storage(world, 100)
    post_file(world, alice, channel, 60, "secret.txt")
    post_file(world, alice, channel, 60)
    found = alice.get(f"/api/channels/{channel}/messages").json()["messages"]
    message = next(m for m in found if any(f["removed"] for f in m["files"]))

    # 削除した後もバックアップできる
    assert backup.backup(world.ctx.settings, world.ctx.now()).is_dir()
    assert alice.delete(f"/api/messages/{message['id']}").status_code == 200
    with world.ctx.db.read() as db:
        assert db.scalar(select(RemovedFile)) is None
    assert [f["removed"] for f in attachments(alice, channel)] == [False]


def test_backup_keeps_record_of_file_removed_while_copying(
    world: World, pair: tuple[Browser, Browser, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    alice, _, channel = pair
    limit_storage(world, 100)
    oldest = post_file(world, alice, channel, 60, "old.txt")
    pending = attach(world, alice, channel, 60)
    copy_file = backup._copy_file

    def post_while_copying(directory: Path, name: str, size: int, target: Path) -> None:
        monkeypatch.setattr(backup, "_copy_file", copy_file)
        assert world.post(alice, channel, "", [pending]).status_code == 201
        copy_file(directory, name, size, target)

    monkeypatch.setattr(backup, "_copy_file", post_while_copying)
    copy = backup.backup(world.ctx.settings, world.ctx.now()) / backup.DB_NAME
    with contextlib.closing(sqlite3.connect(copy)) as db:
        rows = db.execute("SELECT id, name, size FROM removed_files").fetchall()
        # pendingは、DBを写した時点では未投稿
        assert db.execute("SELECT id FROM files").fetchall() == [(pending,)]
    assert rows == [(oldest, "old.txt", 60)]


def audio_with_compressed_tag(size: int) -> bytes:
    def length(n: int) -> bytes:
        return bytes([(n >> 21) & 127, (n >> 14) & 127, (n >> 7) & 127, n & 127])

    packer = zlib.compressobj(9)
    packed = packer.compress(b"\x00")
    for _ in range(size // 1024 // 1024):
        packed += packer.compress(b"A" * 1024 * 1024)
    body = length(size % 2**28) + packed + packer.flush()
    frame = b"TIT2" + length(len(body)) + b"\x00\x09" + body
    return b"ID3\x04\x00\x00" + length(len(frame)) + frame + (b"\xff\xfb\x90\x00" + bytes(413)) * 20


@pytest.mark.skipif(sys.platform != "linux", reason="メモリの上限はLinuxでだけ設定できる")
def test_compressed_audio_tag_cannot_exhaust_memory(tmp_path: Path) -> None:
    small, large = tmp_path / "small.mp3", tmp_path / "large.mp3"
    small.write_bytes(audio_with_compressed_tag(10 * 1024 * 1024))
    large.write_bytes(audio_with_compressed_tag(1200 * 1024 * 1024))
    assert inspect_safely(small, "small.mp3").preview_type == "audio/mpeg"
    assert inspect_safely(large, "large.mp3").preview_type is None


def test_progressive_jpeg_bomb_is_cut_off(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    Image.new("RGB", (4000, 4000)).save(buffer, "JPEG", progressive=True)
    data = buffer.getvalue()
    # 最後のスキャンを大量に複製し、展開に時間がかかる画像を作る
    last = data.rindex(b"\xff\xda")
    path = tmp_path / "bomb.jpg"
    path.write_bytes(data[:last] + data[last:-2] * 3000 + data[-2:])
    started = time.monotonic()
    found = inspect_safely(path, "bomb.jpg")
    assert time.monotonic() - started < WALL_SECONDS + 3
    assert found.preview_type is None


@pytest.fixture
def inspector(tmp_path: Path) -> Iterator[SocketInspector]:
    """判定用のコンテナと同じサーバを、別のプロセスで動かす。"""
    address = tmp_path / "s"
    code = "import sys; from pathlib import Path; from app.inspector import serve; "
    with subprocess.Popen([sys.executable, "-c", f"{code}serve(Path(sys.argv[1]))", address]) as p:
        deadline = time.monotonic() + 10
        client = SocketInspector(address)
        try:
            while True:
                try:
                    client.inspect(Path(os.devnull), "ready")
                    break
                except InspectorUnavailableError:
                    assert time.monotonic() < deadline
                    time.sleep(0.05)
            yield client
        finally:
            p.kill()


def test_inspection_over_socket(inspector: SocketInspector, tmp_path: Path) -> None:
    path = tmp_path / "file"
    for name, content, expected in [
        ("図.png", image("PNG"), Inspection(preview_type="image/png")),
        ("a.zip", b"PK\x03\x04broken", Inspection(warning="unscannable")),
        ("a.pdf", b"MZ\x90" + bytes(5_000_000), Inspection(warning="executable")),
        ("a.txt", b"", Inspection()),
    ]:
        path.write_bytes(content)
        assert inspector.inspect(path, name) == expected


def test_inspector_survives_broken_requests(inspector: SocketInspector, tmp_path: Path) -> None:
    for request in (b"", b"x", b"\x00\x01" + b"\xff" * 8 + b"a", b"\x00\x01" + bytes(8) + b"\xff"):
        with socket.socket(socket.AF_UNIX) as conn:
            conn.connect(str(tmp_path / "s"))
            conn.sendall(request)
    assert inspector.inspect(Path(os.devnull), "a.exe").warning == "executable"


def test_inspector_socket_is_private(inspector: SocketInspector, tmp_path: Path) -> None:
    assert (tmp_path / "s").stat().st_mode & 0o777 == 0o600


def test_missing_inspector_is_reported(tmp_path: Path) -> None:
    with pytest.raises(InspectorUnavailableError):
        SocketInspector(tmp_path / "s").inspect(Path(os.devnull), "a.png")


UNTRUSTED_REPLIES = [
    b'{"preview_type": "text/html"}',
    b'{"preview_type": "image/png\\r\\nX-Evil: 1"}',
    b'{"preview_type": {"a": 1}}',
    b'{"preview_type": "image/png", "warning": "executable"}',
    b'{"warning": "<script>"}',
    b'{"other": 1}',
    b"[]",
    b"not json",
    b"\xff\xfe",
    b"[" * 200_000,
    b'{"preview_type": "image/png"}' + b" " * MAX_REPLY,
]


@pytest.mark.parametrize("reply", UNTRUSTED_REPLIES)
def test_inspector_reply_is_not_trusted(reply: bytes, tmp_path: Path) -> None:
    address = tmp_path / "s"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(address))
        server.listen()

        def answer() -> None:
            conn, _ = server.accept()
            with conn:
                conn.recv(1024)
                # 長い応答は、読み終える前に切断される
                with contextlib.suppress(OSError):
                    conn.sendall(reply)

        thread = Thread(target=answer)
        thread.start()
        found = SocketInspector(address).inspect(Path(os.devnull), "a.png")
        thread.join()
    assert found == Inspection(warning="unscannable")


@pytest.mark.parametrize("reply", UNTRUSTED_REPLIES)
def test_child_process_output_is_not_trusted(
    reply: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = subprocess.CompletedProcess([], 0, stdout=reply)
    monkeypatch.setattr(subprocess, "run", lambda *_, **__: done)
    assert inspect_safely(tmp_path, "a.png") == Inspection(warning="unscannable")


def test_range_requests_cannot_hide_downloads(
    world: World, pair: tuple[Browser, Browser, int]
) -> None:
    alice, _, channel = pair
    file = world.upload(alice, channel, b"0123456789").json()["id"]
    before = world.actions().count("file.downloaded")
    for value in ["bytes=1-", "bytes=2-", "bytes=-3"]:
        alice.get(f"/api/files/{file}", headers={"Range": value})
    assert world.actions().count("file.downloaded") == before + 1
    for _ in range(2):
        alice.get(f"/api/files/{file}")
    assert world.actions().count("file.downloaded") == before + 3
    world.clock.advance(minutes=6)
    alice.get(f"/api/files/{file}", headers={"Range": "bytes=1-"})
    assert world.actions().count("file.downloaded") == before + 4


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("..%2F..%2Fetc%2Fpasswd", "passwd"),
        ("C%3A%5Ctemp%5Ca.txt", "a.txt"),
        ("a%0D%0Ab.txt", "ab.txt"),
        ("%E2%80%AEgnp.exe", "gnp.exe"),
        ("", "file"),
        ("..", "file"),
        ("a" * 300 + ".png", "a" * 196 + ".png"),
    ],
)
def test_clean_filename(raw: str, expected: str) -> None:
    assert clean_filename(raw) == expected


@pytest.mark.parametrize(
    ("reply", "verdict"),
    [
        ("stream: OK", "clean"),
        ("stream: Win.Test.EICAR_HDB-1 FOUND", "infected"),
        ("stream: Heuristics.Encrypted.Zip FOUND", "unscannable"),
        ("stream: Heuristics.OLE2.ContainsMacros.VBA FOUND", "macro"),
    ],
)
def test_scanner_reply(reply: str, verdict: str) -> None:
    assert parse_reply(reply).verdict == verdict


@pytest.mark.parametrize("reply", ["", "INSTREAM size limit exceeded. ERROR"])
def test_unexpected_scanner_reply_is_not_clean(reply: Any) -> None:
    with pytest.raises(ScannerUnavailableError):
        parse_reply(reply)


def test_scanner_reply_has_a_length_limit(tmp_path: Path) -> None:
    path = tmp_path / "file"
    path.write_bytes(b"data")
    sent = 0

    def answer() -> None:
        nonlocal sent
        conn, _ = server.accept()
        with conn, contextlib.suppress(OSError):
            while sent < 50_000_000:
                sent += conn.send(b"x" * 65536)

    with socket.create_server(("127.0.0.1", 0)) as server:
        thread = Thread(target=answer)
        thread.start()
        with pytest.raises(ScannerUnavailableError):
            ClamdScanner("127.0.0.1", server.getsockname()[1]).scan(path)
        thread.join()
    assert sent < 50_000_000
