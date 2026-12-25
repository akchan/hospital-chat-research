"""監査ログを外部のsyslogサーバへRFC 5424の形式で転送する。"""

from __future__ import annotations

import json
import logging
import socket
import ssl
from threading import Event
from typing import Any

from sqlalchemy import select

from app import audit
from app.config import Settings
from app.db import Database
from app.models import AuditLog, SyslogState

logger = logging.getLogger("app")

FACILITY = 13  # log audit
WARNING = 4
INFO = 6
BATCH = 200
IDLE_WAIT = 1.0
MAX_BACKOFF = 60.0


def format_message(item: dict[str, Any], hostname: str) -> bytes:
    severity = WARNING if item["attention"] else INFO
    body = json.dumps(item, ensure_ascii=False)
    header = f"<{FACILITY * 8 + severity}>1 {item['at']} {hostname} hospital-chat - audit -"
    return f"{header} \ufeff{body}".encode()


class SyslogForwarder:
    """転送済みの位置をDBに残し、切断後は未送信分から再開する。"""

    def __init__(self, settings: Settings, db: Database) -> None:
        self._settings = settings
        self._db = db
        self._stop = Event()
        self._socket: socket.socket | None = None
        self._hostname = socket.gethostname()

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            try:
                sent = self.forward_batch()
                backoff = 1.0
                wait = 0.0 if sent == BATCH else IDLE_WAIT
            except OSError as error:
                self.disconnect()
                logger.warning("syslogサーバに転送できません（%s秒後に再試行）: %s", backoff, error)
                wait, backoff = backoff, min(backoff * 2, MAX_BACKOFF)
            except Exception:
                self.disconnect()
                logger.exception("syslog転送で予期しないエラーが発生しました")
                wait = MAX_BACKOFF
            self._stop.wait(wait)
        self.disconnect()

    def forward_batch(self) -> int:
        with self._db.read() as db:
            state = db.get(SyslogState, 1)
            last = state.last_sent_id if state else 0
            items = [
                audit.as_dict(entry)
                for entry in db.scalars(
                    select(AuditLog).where(AuditLog.id > last).order_by(AuditLog.id).limit(BATCH)
                )
            ]
        if not items:
            return 0
        for item in items:
            self._send(format_message(item, self._hostname))
        self._check_alive()
        with self._db.write() as db:
            state = db.get(SyslogState, 1)
            if state is None:
                db.add(SyslogState(id=1, last_sent_id=items[-1]["id"]))
            else:
                state.last_sent_id = items[-1]["id"]
        return len(items)

    def _connect(self) -> socket.socket:
        address = (self._settings.syslog_host, self._settings.syslog_port)
        if self._settings.syslog_protocol == "udp":
            conn = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            conn.connect(address)
            return conn
        conn = socket.create_connection(address, timeout=10)
        if self._settings.syslog_protocol == "tls":
            context = ssl.create_default_context(cafile=self._settings.syslog_ca_file or None)
            return context.wrap_socket(conn, server_hostname=self._settings.syslog_host)
        return conn

    def _send(self, message: bytes) -> None:
        if self._socket is None:
            self._socket = self._connect()
        if self._settings.syslog_protocol == "udp":
            self._socket.send(message)
        else:
            # RFC 6587 / RFC 5425 の octet counting
            self._socket.sendall(str(len(message)).encode() + b" " + message)

    def _check_alive(self) -> None:
        """相手が切断済みなら検出する。受信確認ではないため、直前の数件は欠けることがある。"""
        if self._socket is None or self._settings.syslog_protocol == "udp":
            return
        self._socket.settimeout(0.01)
        try:
            if self._socket.recv(1) == b"":
                raise ConnectionError("syslogサーバが接続を閉じました")
        except TimeoutError:
            pass
        finally:
            self._socket.settimeout(10)

    def disconnect(self) -> None:
        if self._socket is not None:
            self._socket.close()
            self._socket = None
