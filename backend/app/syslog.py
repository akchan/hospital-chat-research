"""監査ログを外部のsyslogサーバへRFC 5424の形式で転送する。"""

from __future__ import annotations

import json
import logging
import socket
import ssl
import time
from collections import deque
from threading import Event
from typing import Any

from sqlalchemy import select

from app import audit
from app.config import Settings
from app.db import Database
from app.logsafe import reason
from app.models import AuditLog, SyslogState

logger = logging.getLogger("app")

FACILITY = 13  # log audit
WARNING = 4
INFO = 6
BATCH = 200
IDLE_WAIT = 1.0
MAX_BACKOFF = 60.0
# 送ってからこの時間、接続にエラーがなかった分だけを送信済みにする
CONFIRM_SECONDS = 60.0
# 送ったデータに相手がこの時間応答しなければ、切断とみなす。CONFIRM_SECONDSより短くする
UNACKED_SECONDS = 30
# UDPで送る大きさの上限。超える記録はdetailを省略する
MAX_DATAGRAM = 8192


def format_message(item: dict[str, Any], hostname: str, limit: int | None = None) -> bytes:
    item = audit.for_log(item)
    message = _encode(item, hostname)
    if limit is not None and len(message) > limit:
        message = _encode({**item, "detail": {"truncated": True}}, hostname)
    return message


def _watch(conn: socket.socket) -> None:
    """電源断や経路の遮断のように、切断の通知がない場合も検出できるようにする。"""
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    # OSによってない設定は飛ばす
    for name, value in (
        ("TCP_KEEPIDLE", UNACKED_SECONDS),
        ("TCP_KEEPINTVL", 10),
        ("TCP_KEEPCNT", 3),
        ("TCP_USER_TIMEOUT", UNACKED_SECONDS * 1000),
    ):
        if hasattr(socket, name):
            conn.setsockopt(socket.IPPROTO_TCP, getattr(socket, name), value)


def _encode(item: dict[str, Any], hostname: str) -> bytes:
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
        # この接続で送り、まだ送信済みにしていない分の(送った時刻, 最後の番号)
        self._unconfirmed: deque[tuple[float, int]] = deque()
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
                logger.warning(
                    "syslogサーバに転送できません（%s秒後に再試行）: %s", backoff, reason(error)
                )
                wait, backoff = backoff, min(backoff * 2, MAX_BACKOFF)
            except Exception:
                self.disconnect()
                logger.exception("syslog転送で予期しないエラーが発生しました")
                wait = MAX_BACKOFF
            self._stop.wait(wait)
        self.disconnect()

    def forward_batch(self) -> int:
        """未送信の記録を送り、送ってから一定時間が過ぎた分を送信済みにする。送った件数を返す。"""
        with self._db.read() as db:
            state = db.get(SyslogState, 1)
            last = state.last_sent_id if state else 0
            if self._unconfirmed:
                last = max(last, self._unconfirmed[-1][1])
            items = [
                audit.as_dict(entry)
                for entry in db.scalars(
                    select(AuditLog).where(AuditLog.id > last).order_by(AuditLog.id).limit(BATCH)
                )
            ]
        if not items and not self._unconfirmed:
            return 0
        udp = self._settings.syslog_protocol == "udp"
        for item in items:
            self._send(format_message(item, self._hostname, MAX_DATAGRAM if udp else None))
        self._check_alive()
        if items:
            self._unconfirmed.append((time.monotonic(), items[-1]["id"]))
        # UDPは届いたかを調べる方法がないため、待たない
        self._confirm(0 if udp else CONFIRM_SECONDS)
        return len(items)

    def _confirm(self, age: float) -> None:
        sent = None
        while self._unconfirmed and time.monotonic() - self._unconfirmed[0][0] >= age:
            sent = self._unconfirmed.popleft()[1]
        if sent is None:
            return
        with self._db.write() as db:
            state = db.get(SyslogState, 1)
            if state is None:
                db.add(SyslogState(id=1, last_sent_id=sent))
            else:
                state.last_sent_id = sent

    def _connect(self) -> socket.socket:
        address = (self._settings.syslog_host, self._settings.syslog_port)
        if self._settings.syslog_protocol == "udp":
            conn = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            conn.connect(address)
            return conn
        conn = socket.create_connection(address, timeout=10)
        _watch(conn)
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
        """相手が切断済みなら検出する。受信確認ではないため、受信側が読み込まないまま固まった場合などは、
        送信済みの分が欠けることがある。
        """
        if self._socket is None or self._settings.syslog_protocol == "udp":
            return
        self._socket.settimeout(0.01)
        try:
            if self._socket.recv(1) == b"":
                raise ConnectionError("syslogサーバが接続を閉じました")
        except TimeoutError as error:
            # 読むものがないだけの場合は、番号がない。keepaliveなどの期限切れ（ETIMEDOUT）は切断
            if error.errno is not None:
                raise
        finally:
            self._socket.settimeout(10)

    def disconnect(self) -> None:
        # 送信済みにしていない分は、次の接続で送り直す
        self._unconfirmed.clear()
        if self._socket is not None:
            self._socket.close()
            self._socket = None
