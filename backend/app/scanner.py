"""ClamAV（clamd）でファイルを検査する。"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

CHUNK = 64 * 1024
MAX_REPLY = 4096


class ScannerUnavailableError(Exception):
    pass


@dataclass(frozen=True)
class ScanResult:
    # clean / infected / macro / unscannable
    verdict: str
    signature: str | None = None


class Scanner(Protocol):
    def scan(self, path: Path) -> ScanResult: ...


def parse_reply(reply: str) -> ScanResult:
    text = reply.removeprefix("stream: ").strip()
    if text == "OK":
        return ScanResult("clean")
    if text.endswith(" FOUND"):
        name = text.removesuffix(" FOUND")
        if name.startswith("Heuristics.OLE2.ContainsMacros"):
            return ScanResult("macro", name)
        if name.startswith(("Heuristics.Encrypted", "Heuristics.Limits.Exceeded")):
            return ScanResult("unscannable", name)
        return ScanResult("infected", name)
    raise ScannerUnavailableError(f"clamdの応答を解釈できません: {text[:200]}")


class ClamdScanner:
    def __init__(self, host: str, port: int, timeout: float = 60) -> None:
        self._address = (host, port)
        self._timeout = timeout

    def scan(self, path: Path) -> ScanResult:
        try:
            with (
                socket.create_connection(self._address, timeout=self._timeout) as conn,
                path.open("rb") as file,
            ):
                conn.sendall(b"zINSTREAM\0")
                while chunk := file.read(CHUNK):
                    conn.sendall(struct.pack("!I", len(chunk)) + chunk)
                conn.sendall(struct.pack("!I", 0))
                reply = b""
                while not reply.endswith(b"\0"):
                    part = conn.recv(4096)
                    if not part:
                        break
                    reply += part
                    if len(reply) > MAX_REPLY:
                        raise ScannerUnavailableError("clamdの応答が長すぎます")
        except OSError as error:
            raise ScannerUnavailableError(str(error)) from error
        return parse_reply(reply.rstrip(b"\0").decode("utf-8", "replace"))
