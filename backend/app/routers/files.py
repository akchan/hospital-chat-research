"""ファイルのアップロードとダウンロード。"""

from __future__ import annotations

import hashlib
import re
import secrets
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app import audit
from app.channels import NOT_FOUND, file_dict, membership
from app.context import Context
from app.deps import Auth, Ctx, Ready
from app.inspection import Inspection
from app.inspector import InspectorUnavailableError
from app.models import StoredFile
from app.quota import make_room
from app.scanner import ScannerUnavailableError
from app.schemas import FileId, Id
from app.storage import remove_stored, stored_path
from app.workers import in_upload_pool

router = APIRouter(prefix="/api")

SCAN_UNAVAILABLE = "ウイルス検査が動いていないため、ファイルを受け付けられません"
INSPECTOR_UNAVAILABLE = "ファイル形式の判定が動いていないため、ファイルを受け付けられません"


def clean_filename(value: str) -> str:
    """パスの区切りと、拡張子の偽装に使える文字を取り除く。"""
    name = unicodedata.normalize("NFC", unquote(value)).replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(c for c in name if unicodedata.category(c) not in {"Cc", "Cf", "Co", "Cs"})
    # 長い空白で、拡張子が画面の外に出ないようにする
    name = re.sub(r"\s+", " ", name)
    # 末尾の空白とドットは拡張子の判定を妨げるため、交互に並んでいてもすべて取り除く
    name = name.strip(" .")
    if not name:
        return "file"
    if len(name) > 200:
        stem, dot, suffix = name.rpartition(".")
        name = f"{stem[: 199 - len(suffix)]}.{suffix}" if dot and len(suffix) <= 20 else name[:200]
        name = name.rstrip(" .")
    return name


@router.post("/channels/{channel_id}/files", status_code=201)
async def upload(channel_id: Id, request: Request, ctx: Ctx, auth: Ready) -> dict[str, Any]:
    settings = ctx.settings
    name = clean_filename(request.headers.get("x-file-name", ""))
    declared = request.headers.get("content-length", "")
    size = int(declared) if declared.isdecimal() else settings.max_file_bytes
    if size > settings.max_file_bytes:
        raise HTTPException(413, _too_large(settings.max_file_bytes))

    def check() -> None:
        with ctx.db.read() as db:
            membership(db, channel_id, auth.user_id)

    await run_in_threadpool(check)
    storage_name = secrets.token_hex(32)
    temporary = settings.tmp_dir / storage_name
    with ctx.uploads.enter(auth.user_id, size):
        try:
            received, digest = await _receive(request, temporary, size)
            return await in_upload_pool(
                _accept, ctx, auth, channel_id, name, temporary, storage_name, received, digest
            )
        finally:
            temporary.unlink(missing_ok=True)


def _too_large(limit: int) -> str:
    return f"ファイルは{limit // 1024 // 1024}MBまでです"


async def _receive(request: Request, path: Path, limit: int) -> tuple[int, str]:
    """本文をファイルに書き、大きさとSHA-256を返す。"""
    size = 0
    hashed = hashlib.sha256()
    with path.open("xb") as file:

        def write(chunk: bytes) -> None:
            file.write(chunk)
            hashed.update(chunk)

        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise HTTPException(413, _too_large(limit))
            await in_upload_pool(write, chunk)
    if size == 0:
        raise HTTPException(400, "空のファイルは送れません")
    return size, hashed.hexdigest()


def _accept(
    ctx: Context,
    auth: Auth,
    channel_id: int,
    name: str,
    temporary: Path,
    storage_name: str,
    size: int,
    digest: str,
) -> dict[str, Any]:
    try:
        result = ctx.scanner.scan(temporary)
    except ScannerUnavailableError as error:
        raise HTTPException(503, SCAN_UNAVAILABLE) from error
    if result.verdict == "infected":
        with ctx.db.write() as db:
            audit.record(
                db,
                ctx.now(),
                "file.virus_found",
                actor_id=auth.user_id,
                ip=auth.ip,
                target=f"channel:{channel_id}",
                signature=result.signature,
                size=size,
            )
        raise HTTPException(422, "ウイルスが検出されたため、受け付けませんでした")
    try:
        found = ctx.inspector.inspect(temporary, name)
    except InspectorUnavailableError as error:
        raise HTTPException(503, INSPECTOR_UNAVAILABLE) from error
    if result.verdict != "clean":
        found = Inspection(warning=found.warning or result.verdict)
    destination = stored_path(ctx.settings, storage_name)
    temporary.chmod(0o644)
    temporary.rename(destination)
    try:
        with ctx.db.write() as db:
            membership(db, channel_id, auth.user_id)
            # 検査で拒否した場合に何も削除しないよう、登録するときに空ける
            removed = make_room(ctx, db, auth, adding=size)
            file = StoredFile(
                id=secrets.token_hex(16),
                storage_name=storage_name,
                uploader_id=auth.user_id,
                channel_id=channel_id,
                name=name,
                size=size,
                sha256=digest,
                preview_type=found.preview_type,
                warning=found.warning,
                created_at=ctx.now(),
            )
            db.add(file)
            audit.record(
                db,
                ctx.now(),
                "file.uploaded",
                actor_id=auth.user_id,
                ip=auth.ip,
                target=f"file:{file.id}",
                channel=channel_id,
                size=size,
                warning=found.warning,
            )
    except BaseException:
        remove_stored(ctx.settings, storage_name)
        raise
    for old in removed:
        remove_stored(ctx.settings, old.storage_name)
    return file_dict(file)


def _readable(db: Session, file_id: str, user_id: int) -> StoredFile:
    file = db.get(StoredFile, file_id)
    if file is None:
        raise HTTPException(404, NOT_FOUND)
    member = membership(db, file.channel_id, user_id)
    if file.message_id is None:
        # 投稿前のファイルは本人だけが見られる
        if file.uploader_id != user_id:
            raise HTTPException(404, NOT_FOUND)
    elif file.message_id < member.visible_from:
        raise HTTPException(404, NOT_FOUND)
    return file


def _resumes(request: Request) -> bool:
    """途中からの続きを要求しているか。先頭を含む要求や、全体が返ることのある要求は含めない。"""
    later = re.fullmatch(r"bytes=0*[1-9][0-9]*-[0-9]*", request.headers.get("range", ""))
    # If-Rangeが一致しなければ、nginxはRangeを無視して全体を返す
    return later is not None and "if-range" not in request.headers


@router.get("/files/{file_id}")
def download(
    file_id: FileId, request: Request, ctx: Ctx, auth: Ready, inline: bool = False
) -> Response:
    """判定だけを行い、送信はnginxに任せる。"""
    with ctx.db.read() as db:
        file = _readable(db, file_id, auth.user_id)
    preview = inline and file.preview_type is not None
    # 音声の再生では同じファイルが分割して何度も要求されるため、5分以内の続きは記録しない
    # 別の端末や別のログインからの取得は、続きとして扱わない
    reader = f"{file.id}:{preview}:{auth.token_hash}:{auth.ip}"
    continued = ctx.partial_reads.check((auth.user_id, reader), ctx.now()) and _resumes(request)
    if not continued:
        # 画面に表示するだけでも読み込まれるため、プレビューは別の上限で数える
        counter = ctx.previews if preview else ctx.downloads
        bulk = counter.hit(auth.user_id, ctx.now())
        with ctx.db.write() as db:
            audit.record(
                db,
                ctx.now(),
                "file.previewed" if preview else "file.downloaded",
                actor_id=auth.user_id,
                ip=auth.ip,
                target=f"file:{file.id}",
                channel=file.channel_id,
            )
            if bulk:
                audit.record(
                    db,
                    ctx.now(),
                    "file.bulk_download",
                    actor_id=auth.user_id,
                    ip=auth.ip,
                    target=f"user:{auth.user_id}",
                    preview=preview,
                )
    disposition = "inline" if preview else "attachment"
    return Response(
        headers={
            "X-Accel-Redirect": f"/_files/{file.storage_name}",
            "Content-Type": (file.preview_type or "") if preview else "application/octet-stream",
            "Content-Disposition": f"{disposition}; filename*=UTF-8''{quote(file.name, safe='')}",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        }
    )


@router.delete("/files/{file_id}")
def discard(file_id: FileId, ctx: Ctx, auth: Ready) -> dict[str, bool]:
    """投稿する前に取り消したファイルを削除する。"""
    with ctx.db.write() as db:
        file = _readable(db, file_id, auth.user_id)
        if file.uploader_id != auth.user_id or file.message_id is not None:
            raise HTTPException(403, "投稿済みのファイルは、メッセージごと削除してください")
        db.delete(file)
        audit.record(
            db,
            ctx.now(),
            "file.discarded",
            actor_id=auth.user_id,
            ip=auth.ip,
            target=f"file:{file.id}",
        )
    remove_stored(ctx.settings, file.storage_name)
    return {"ok": True}
