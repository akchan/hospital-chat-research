"""ファイルのアップロードとダウンロード。"""

from __future__ import annotations

import secrets
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.channels import NOT_FOUND, file_dict, membership
from app.context import Context
from app.deps import Auth, Ctx, Ready
from app.inspection import Inspection
from app.inspector import InspectorUnavailableError
from app.models import StoredFile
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
    name = name.strip().strip(".").strip()
    if not name:
        return "file"
    if len(name) > 200:
        stem, dot, suffix = name.rpartition(".")
        name = f"{stem[: 199 - len(suffix)]}.{suffix}" if dot and len(suffix) <= 20 else name[:200]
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
            unposted = db.scalar(
                select(func.sum(StoredFile.size)).where(
                    StoredFile.uploader_id == auth.user_id, StoredFile.message_id.is_(None)
                )
            )
        if (unposted or 0) + size > settings.unposted_bytes_per_user:
            raise HTTPException(429, "投稿していない添付ファイルが多すぎます。先に投稿してください")

    await run_in_threadpool(check)
    storage_name = secrets.token_hex(32)
    temporary = settings.tmp_dir / storage_name
    with ctx.uploads.enter(auth.user_id, size):
        try:
            received = await _receive(request, temporary, size)
            return await in_upload_pool(
                _accept, ctx, auth, channel_id, name, temporary, storage_name, received
            )
        finally:
            temporary.unlink(missing_ok=True)


def _too_large(limit: int) -> str:
    return f"ファイルは{limit // 1024 // 1024}MBまでです"


async def _receive(request: Request, path: Path, limit: int) -> int:
    size = 0
    with path.open("xb") as file:
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise HTTPException(413, _too_large(limit))
            await in_upload_pool(file.write, chunk)
    if size == 0:
        raise HTTPException(400, "空のファイルは送れません")
    return size


def _accept(
    ctx: Context,
    auth: Auth,
    channel_id: int,
    name: str,
    temporary: Path,
    storage_name: str,
    size: int,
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
            file = StoredFile(
                id=secrets.token_hex(16),
                storage_name=storage_name,
                uploader_id=auth.user_id,
                channel_id=channel_id,
                name=name,
                size=size,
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


@router.get("/files/{file_id}")
def download(
    file_id: FileId, request: Request, ctx: Ctx, auth: Ready, inline: bool = False
) -> Response:
    """判定だけを行い、送信はnginxに任せる。"""
    with ctx.db.read() as db:
        file = _readable(db, file_id, auth.user_id)
    preview = inline and file.preview_type is not None
    # 音声の再生では同じファイルが分割して何度も要求されるため、5分以内の続きは記録しない
    continued = (
        ctx.partial_reads.check((auth.user_id, f"{file.id}:{preview}"), ctx.now())
        and "range" in request.headers
    )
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
