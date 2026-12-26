"""ファイルの形式の判定を、鍵やDBを持たない別のコンテナで行う（python -m app.inspector）。

apiとはUNIXソケットだけでつながる。1回の接続で、ファイル名と中身を受け取り、結果を1つ返す。
"""

from __future__ import annotations

import json
import logging
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Protocol

from app.inspection import MAX_REPLY, Inspection, inspect_safely, parse_reply

logger = logging.getLogger("app")

SOCKET = Path("/run/inspector/inspector.sock")
# ファイル名と中身の長さ（バイト）
HEADER = struct.Struct("!HQ")
CHUNK = 64 * 1024
TIMEOUT = 60
# 同時に判定する数。メモリと/tmpの合計が、コンテナの上限（compose.yaml）に収まるようにする
SLOTS = 2


class InspectorUnavailableError(Exception):
    pass


class Inspector(Protocol):
    def inspect(self, path: Path, name: str) -> Inspection: ...


class SocketInspector:
    def __init__(self, address: Path = SOCKET) -> None:
        self._address = address

    def inspect(self, path: Path, name: str) -> Inspection:
        encoded = name.encode()
        reply = b""
        try:
            with socket.socket(socket.AF_UNIX) as conn, path.open("rb") as file:
                conn.settimeout(TIMEOUT)
                conn.connect(str(self._address))
                conn.sendall(HEADER.pack(len(encoded), path.stat().st_size) + encoded)
                conn.sendfile(file)
                while len(reply) <= MAX_REPLY and (part := conn.recv(MAX_REPLY)):
                    reply += part
        except OSError as error:
            raise InspectorUnavailableError(str(error)) from error
        if not reply:
            raise InspectorUnavailableError("判定の途中で接続が切れました")
        return parse_reply(reply)


def serve(address: Path) -> None:
    address.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(address))
        address.chmod(0o600)
        server.listen()
        with ThreadPoolExecutor(SLOTS) as pool:
            for _ in range(SLOTS):
                pool.submit(_work, server)


def _work(server: socket.socket) -> None:
    while True:
        conn, _ = server.accept()
        try:
            _answer(conn)
        except Exception:
            logger.exception("判定できませんでした")


def _answer(conn: socket.socket) -> None:
    conn.settimeout(TIMEOUT)
    with conn, conn.makefile("rb") as received, NamedTemporaryFile() as file:
        name_length, left = HEADER.unpack(received.read(HEADER.size))
        name = received.read(name_length).decode()
        while left:
            chunk = received.read(min(CHUNK, left))
            if not chunk:
                raise ConnectionError("受信の途中で接続が切れました")
            file.write(chunk)
            left -= len(chunk)
        file.flush()
        found = inspect_safely(Path(file.name), name)
        conn.sendall(json.dumps(asdict(found)).encode())


def check() -> None:
    """ヘルスチェック。接続できるだけでなく、子プロセスで判定できることまで調べる。"""
    with NamedTemporaryFile() as file:
        found = SocketInspector().inspect(Path(file.name), "check.exe")
    if found.warning != "executable":
        raise SystemExit(f"判定の結果が正しくありません: {found}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    serve(SOCKET)
