"""監査ログ。本文、ファイル名、チャンネル名は記録せず、対象はIDで示す。"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any

from sqlalchemy import event
from sqlalchemy.orm import Session

from app.models import AuditLog

logger = logging.getLogger("audit")

# 画面で「要確認」として絞り込む操作
ATTENTION = {
    "login.locked",
    "login.ip_blocked",
    "reauth.blocked",
    "admin.granted",
    "password.reset",
    "totp.reset",
    "admin.recovered",
    "key.replaced",
    "users.seeded",
    "backup.restored",
    "file.bulk_download",
    "file.virus_found",
}


def as_dict(entry: AuditLog) -> dict[str, Any]:
    return {
        "id": entry.id,
        "at": entry.at.isoformat(),
        "actor": entry.actor_id,
        "action": entry.action,
        "target": entry.target,
        "ip": entry.ip,
        "attention": entry.attention,
        "detail": entry.detail,
    }


def record(
    db: Session,
    now: datetime,
    action: str,
    *,
    actor_id: int | None,
    ip: str | None,
    target: str | None = None,
    **detail: Any,
) -> None:
    entry = AuditLog(
        at=now,
        actor_id=actor_id,
        action=action,
        target=target,
        ip=ip,
        detail=detail,
        attention=action in ATTENTION,
    )
    db.add(entry)
    db.flush()
    db.info.setdefault("audit", []).append(as_dict(entry))


@event.listens_for(Session, "after_commit")
def _emit(session: Session) -> None:
    for item in session.info.pop("audit", []):
        level = logging.WARNING if item["attention"] else logging.INFO
        logger.log(level, json.dumps({"type": "audit", **item}, ensure_ascii=False))


@event.listens_for(Session, "after_rollback")
def _discard(session: Session) -> None:
    session.info.pop("audit", None)
