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
    "password.change_blocked",
    "admin.granted",
    "password.reset",
    "totp.reset",
    "admin.recovered",
    "key.replaced",
    "users.seeded",
    "backup.restored",
    "file.bulk_download",
    "file.virus_found",
    "sessions.ended",
}

# 標準出力とsyslogに出すdetailの項目。利用者が入力した文章（本人確認の方法、氏名、所属、
# 絞り込みの条件）は入れない。ここにない項目は、今後追加するものも出さない
LOGGABLE = {
    "admin_removed",
    "changed_users",
    "channel",
    "channels",
    "count",
    "files",
    "first_message",
    "kind",
    "last_at",
    "last_message",
    "members",
    "no_access",
    "opened_at",
    "page",
    "passwords_disabled",
    "posted",
    "preview",
    "reason",
    "sessions_ended",
    "signature",
    "size",
    "user",
    "users",
    "warning",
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


def for_log(item: dict[str, Any]) -> dict[str, Any]:
    """標準出力とsyslogに出す形にする。除いた項目は名前だけを残す。全文はDBにある。"""
    detail = item.get("detail") or {}
    kept = {key: value for key, value in detail.items() if key in LOGGABLE}
    omitted = sorted(detail.keys() - LOGGABLE)
    if omitted:
        kept["omitted"] = omitted
    return {**item, "detail": kept}


def record(
    db: Session,
    now: datetime,
    action: str,
    *,
    actor_id: int | None,
    ip: str | None,
    target: str | None = None,
    attention: bool = False,
    **detail: Any,
) -> None:
    """attentionは、操作の種類にかかわらず「要確認」にする場合に指定する。"""
    entry = AuditLog(
        at=now,
        actor_id=actor_id,
        action=action,
        target=target,
        ip=ip,
        detail=detail,
        attention=attention or action in ATTENTION,
    )
    db.add(entry)
    db.flush()
    db.info.setdefault("audit", []).append(as_dict(entry))


@event.listens_for(Session, "after_commit")
def _emit(session: Session) -> None:
    for item in session.info.pop("audit", []):
        level = logging.WARNING if item["attention"] else logging.INFO
        logger.log(level, json.dumps({"type": "audit", **for_log(item)}, ensure_ascii=False))


@event.listens_for(Session, "after_rollback")
def _discard(session: Session) -> None:
    session.info.pop("audit", None)
