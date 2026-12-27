"""アップロードされたファイルの中身から形式を判定する。拡張子や申告された形式は信用しない。

細工されたファイルは、展開後の大きさや計算量でサーバを停止させることがある。
そのため、メモリと時間を制限した別のプロセスで判定する（python -m app.inspection）。
画像や音声のライブラリに脆弱性があっても、DBや鍵に触れられないよう、別のコンテナで動かす（app.inspector）。
"""

from __future__ import annotations

import contextlib
import io
import json
import resource
import struct
import subprocess
import sys
import warnings
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

import mutagen
from mutagen.flac import FLAC
from mutagen.mp3 import MP3
from mutagen.mp4 import MP4
from mutagen.oggopus import OggOpus
from mutagen.oggvorbis import OggVorbis
from mutagen.wave import WAVE
from PIL import Image

MAX_PIXELS = 50_000_000
IMAGE_TYPES = {
    "JPEG": "image/jpeg",
    "PNG": "image/png",
    "GIF": "image/gif",
    "WEBP": "image/webp",
}
AUDIO_TYPES = {
    MP3: "audio/mpeg",
    MP4: "audio/mp4",
    WAVE: "audio/wav",
    OggVorbis: "audio/ogg",
    OggOpus: "audio/ogg",
    FLAC: "audio/flac",
}
AUDIO_MAGIC = (b"ID3", b"RIFF", b"OggS", b"fLaC")

EXECUTABLE_MAGIC = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"#!",
    b"L\x00\x00\x00\x01\x14\x02\x00",
)
# ブラウザなどで開くと、中に書かれたスクリプトが動くことがある形式
WEB_SUFFIXES = {".htm", ".html", ".mht", ".mhtml", ".shtml", ".svg", ".svgz", ".xht", ".xhtml"}
EXECUTABLE_SUFFIXES = {
    ".apk", ".app", ".appimage", ".appref-ms", ".bat", ".cab", ".chm", ".cmd", ".com",
    ".command", ".cpl", ".deb", ".diagcab", ".dll", ".dmg", ".exe", ".hta", ".img", ".ipa",
    ".iso", ".jar", ".js", ".jse", ".library-ms", ".lnk", ".mobileconfig", ".msc", ".msi",
    ".msix", ".msp", ".one", ".pif", ".pkg", ".ps1", ".psd1", ".psm1", ".py", ".rdp", ".reg",
    ".rpm", ".scf", ".scr", ".settingcontent-ms", ".sh", ".url", ".vb", ".vbe", ".vbs", ".vhd",
    ".vhdx", ".ws", ".wsc", ".wsf", ".wsh", *WEB_SUFFIXES,
}  # fmt: skip
MACRO_SUFFIXES = {".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".xlsb", ".pptm", ".potm", ".ppsm"}

ZIP_SUFFIXES = {
    ".zip", ".docx", ".dotx", ".xlsx", ".xltx", ".pptx", ".potx", ".ppsx", ".odt", ".ods", ".odp",
}  # fmt: skip
# 中に図のSVGなどを普通に含む文書の形式
DOCUMENT_SUFFIXES = ZIP_SUFFIXES - {".zip"} | {".epub"}
# ZIPの中にあると、その中身の名前までは調べられない書庫
ARCHIVE_SUFFIXES = {
    ".7z", ".ace", ".arj", ".bz2", ".gz", ".lzh", ".rar", ".tar", ".tbz", ".tgz", ".txz", ".xz",
    ".zip", ".zst",
}  # fmt: skip

# ZIPの各エントリの直前にある記録（ローカルヘッダ）：
# 署名、フラグ、圧縮方式、圧縮後と元の大きさ、名前と拡張領域の長さ
LOCAL_HEADER = struct.Struct("<4s2xHH8xLLHH")
# 圧縮後の中身の後ろに置かれる記録（データ記述子）の署名
DESCRIPTOR_SIGNATURE = b"PK\x07\x08"
# clamd.conf の MaxFileSize と MaxScanSize に合わせる。超えた部分は検査されない
MAX_ENTRY_BYTES = 60 * 1024 * 1024
MAX_UNPACKED_BYTES = 300 * 1024 * 1024
# ZIPの中のZIPを調べる深さ
MAX_NESTING = 3
# 末尾の記録（22バイト）と、その後ろに書けるコメントの最大の長さ
END_SEARCH = 22 + 0xFFFF
# 末尾の記録の直前にあると、ZIP64の末尾記録を使うことを示す記録（ロケータ）の署名と長さ
ZIP64_LOCATOR = b"PK\x06\x07"
ZIP64_LOCATOR_SIZE = 20
# 旧形式のOffice文書など（OLE2）の署名。テーマなどをZIPとして中に持つ
OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
# 中のZIPの並びを調べないOLE2のファイル。.binは文書に埋め込んだオブジェクト、.jtdと.jttは一太郎
OLE2_SUFFIXES = {
    ".bin", ".doc", ".dot", ".jtd", ".jtt", ".mpp", ".msg", ".pot", ".pps", ".ppt", ".pub",
    ".vsd", ".xla", ".xls", ".xlt",
}  # fmt: skip


@dataclass(frozen=True)
class Inspection:
    preview_type: str | None = None
    warning: str | None = None


UNSCANNABLE = Inspection(warning="unscannable")
# 判定の結果として受け入れる組み合わせ
RESULTS = {
    Inspection(),
    Inspection(warning="executable"),
    Inspection(warning="macro"),
    UNSCANNABLE,
    *(Inspection(preview_type=value) for value in (*IMAGE_TYPES.values(), *AUDIO_TYPES.values())),
}
MAX_REPLY = 1024

MEMORY_LIMIT = 768 * 1024 * 1024
CPU_SECONDS = 5
WALL_SECONDS = 15


def parse_reply(reply: bytes) -> Inspection:
    """判定した側が乗っ取られた場合に備え、決められた結果だけを受け入れる。"""
    if len(reply) > MAX_REPLY:
        return UNSCANNABLE
    try:
        found = Inspection(**json.loads(reply))
        return found if found in RESULTS else UNSCANNABLE
    except (ValueError, TypeError, RecursionError):
        return UNSCANNABLE


def inspect_safely(path: Path, name: str) -> Inspection:
    """制限を超えたら、中身を検査できないファイルとして扱う。"""
    try:
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "app.inspection", str(path)],
            input=name.encode(),
            capture_output=True,
            timeout=WALL_SECONDS,
            check=True,
            cwd=Path(__file__).parent.parent,
            env={"PYTHONDONTWRITEBYTECODE": "1", "OMP_NUM_THREADS": "1"},
        )
    except subprocess.SubprocessError:
        return UNSCANNABLE
    return parse_reply(done.stdout)


def main() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    # macOSではメモリの上限を設定できない。本番のLinuxでは必ず設定される
    with contextlib.suppress(ValueError):
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))
    # メモリが足りなくなったときは、判定を受け付ける側ではなくこのプロセスを終了させる
    with contextlib.suppress(OSError):
        Path("/proc/self/oom_score_adj").write_text("1000")
    found = inspect(Path(sys.argv[1]), sys.stdin.buffer.read().decode())
    json.dump({"preview_type": found.preview_type, "warning": found.warning}, sys.stdout)


def inspect(path: Path, name: str) -> Inspection:
    with path.open("rb") as file:
        head = file.read(16)
    suffix = _suffix(name)
    if head.startswith(EXECUTABLE_MAGIC) or suffix in EXECUTABLE_SUFFIXES:
        return Inspection(warning="executable")
    if suffix in MACRO_SUFFIXES:
        return Inspection(warning="macro")
    # ZIPは先頭に別のデータがあっても開けるため、末尾の目録も見て判定する
    if head.startswith(b"PK") or suffix in ZIP_SUFFIXES or zipfile.is_zipfile(path):
        inside_ole2 = head.startswith(OLE2_MAGIC) and suffix in OLE2_SUFFIXES
        return Inspection(warning=_zip_warning(path, suffix, inside_ole2))
    return Inspection(preview_type=_image_type(path) or _audio_type(path, head))


def _suffix(name: str) -> str:
    """Windowsは末尾の空白とドットを無視して開くため、取り除いてから判定する。"""
    return Path(name.lower().rstrip(". ")).suffix


def _zip_warning(path: Path, suffix: str, inside_ole2: bool) -> str | None:
    """inside_ole2は、OLE2の文書の中にZIPがある場合。並びは調べず、名前と暗号化だけを調べる。"""
    try:
        with path.open("rb") as file:
            entries, start_dir = _directory(file)
            # 展開ソフトによって、目録の名前と拡張領域の名前のどちらを使うかが異なる
            names = [n.lower() for entry in entries for n in (entry.filename, entry.orig_filename)]
            names += [name.lower() for name in _local_names(file, entries)]
            if any(name.endswith("vbaproject.bin") for name in names):
                return "macro"
            if inside_ole2:
                # 中のZIPの前後には文書の他のデータがあり、並びの条件には当てはまらない
                irregular = any(entry.flag_bits & 0x1 for entry in entries)
            elif _skipped_by_scanner(file, entries):
                return "unscannable"
            else:
                irregular = _unpacked_size(file, entries, start_dir) is None
    except (zipfile.BadZipFile, zlib.error, ValueError, OSError, NotImplementedError):
        return "unscannable"
    suffixes = {_suffix(name) for name in names}
    if suffix in DOCUMENT_SUFFIXES:
        suffixes -= WEB_SUFFIXES
    if suffixes & EXECUTABLE_SUFFIXES:
        return "executable"
    if suffixes & MACRO_SUFFIXES:
        return "macro"
    # 並びの異常より、中の名前から分かる警告を優先する
    if suffixes & ARCHIVE_SUFFIXES or irregular:
        return "unscannable"
    return None


def _directory(file: BinaryIO) -> tuple[list[zipfile.ZipInfo], int]:
    """目録のエントリと、目録の位置。"""
    with zipfile.ZipFile(file) as archive:
        return archive.infolist(), archive.start_dir


def _unpacked_size(
    file: BinaryIO,
    entries: list[zipfile.ZipInfo],
    start_dir: int,
    depth: int = 0,
    unpacked: int = 0,
) -> int | None:
    """ClamAVが検査しない中身を、展開ソフトが取り出せる形ならば None。

    ClamAVは、重なりがあるZIPや、大きさが実際と違うエントリを、知らせずに展開しない。
    展開ソフトは、目録にないエントリや、目録の大きさと違う中身も取り出すことがある。
    そのため、先頭から目録までが隙間も重なりもなく並び、全エントリが目録どおりに展開できることを求める。
    当てはまるときは、調べ終えた展開後の大きさの合計を返す。
    """
    # ClamAVは、決まった位置の印でtarやGPTと判定すると、ZIPとして展開しない
    file.seek(0)
    head = file.read(520)
    if head[257:262] == b"ustar" or head[512:520] == b"EFI PART":
        return None
    # ClamAVは末尾の記録に書かれた位置の目録を読む。Pythonが読んだ位置と異なると、別の目録になる
    if _written_directory_offset(file, file.seek(0, io.SEEK_END)) != start_dir:
        return None
    starts = {0}  # 次のエントリが始まってよい位置
    for entry in sorted(entries, key=lambda item: item.header_offset):
        if entry.header_offset not in starts:
            return None
        # 展開ソフトが保存に使う可能性のある名前
        names = (entry.filename, entry.orig_filename, *_local_names(file, [entry]))
        file.seek(entry.header_offset)
        _, flags, *_, name_length, extra_length = LOCAL_HEADER.unpack(file.read(LOCAL_HEADER.size))
        # 展開ソフトによっては、ローカルヘッダの名前で保存する
        encoding = "utf-8" if entry.flag_bits & 0x800 else "cp437"
        if file.read(name_length) != entry.orig_filename.encode(encoding):
            return None
        end = file.seek(extra_length, io.SEEK_CUR) + entry.compress_size
        if end > start_dir:
            return None
        data = file.read(entry.compress_size)
        limit = min(MAX_ENTRY_BYTES, MAX_UNPACKED_BYTES - unpacked)
        if entry.compress_type == zipfile.ZIP_DEFLATED:
            stream = zlib.decompressobj(-zlib.MAX_WBITS)
            data = stream.decompress(data, limit + 1)
            if not stream.eof or stream.unused_data:
                return None
        if len(data) > limit or len(data) != entry.file_size or zlib.crc32(data) != entry.CRC:
            return None
        unpacked += len(data)
        if data.startswith(b"PK\x03\x04") or zipfile.is_zipfile(io.BytesIO(data)):
            inner = io.BytesIO(data)
            found, position = _directory(inner)
            # 旧形式のOffice文書は中にZIPを持つ。どの名前も旧形式のものならば、並びは調べず、
            # 暗号化だけを調べる
            if data.startswith(OLE2_MAGIC) and all(_suffix(n) in OLE2_SUFFIXES for n in names):
                if any(item.flag_bits & 0x1 for item in found):
                    return None
            else:
                if depth >= MAX_NESTING or _skipped_by_scanner(inner, found):
                    return None
                total = _unpacked_size(inner, found, position, depth + 1, unpacked)
                if total is None:
                    return None
                unpacked = total
        starts = {end}
        if flags & 0x8:
            starts = _after_descriptor(file.read(24), end, entry, data)
    return unpacked if start_dir in starts else None


def _after_descriptor(tail: bytes, end: int, entry: zipfile.ZipInfo, data: bytes) -> set[int]:
    """データ記述子の後ろの位置。記述子は、署名の有無と、大きさの4バイトと8バイトがある。"""
    values = (entry.CRC, entry.compress_size, entry.file_size)
    forms = [
        signature + struct.pack(layout, *values)
        for signature in (DESCRIPTOR_SIGNATURE, b"")
        for layout in ("<LLL", "<LQQ")
    ]
    if entry.compress_type == zipfile.ZIP_STORED:
        # 先頭から順に読む展開ソフトは、署名を探して無圧縮の中身の終わりを決める。
        # 中に署名があると、そこから後ろを次のエントリとして取り出す
        if DESCRIPTOR_SIGNATURE in data:
            return set()
        forms = forms[:1]
    return {end + len(form) for form in forms if tail.startswith(form)}


def _skipped_by_scanner(file: BinaryIO, entries: list[zipfile.ZipInfo]) -> bool:
    """ClamAVが展開せずに「問題なし」と返すエントリか、暗号化したエントリがあるか。

    ClamAVは、展開できない圧縮方式やZIP64のエントリを、知らせずに飛ばす。
    圧縮方式と大きさは目録ではなくローカルヘッダの値を使うため、両方を突き合わせる。
    """
    if any(entry.flag_bits & 0x1 for entry in entries):
        return True
    for entry in entries:
        file.seek(entry.header_offset)
        header = file.read(LOCAL_HEADER.size)
        if len(header) < LOCAL_HEADER.size:
            return True
        magic, flags, method, compressed, size, _, _ = LOCAL_HEADER.unpack(header)
        if (
            magic != b"PK\x03\x04"
            or method != entry.compress_type
            or method not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            or flags & 0x2000  # ローカルヘッダの値を伏せた形式
            or _has_zip64(entry.extra)
            # 無圧縮で2つの大きさが違うと、圧縮されたものとして展開しようとする
            or (method == zipfile.ZIP_STORED and entry.compress_size != entry.file_size)
        ):
            return True
        # データ記述子があると目録の大きさを使うため、ローカルヘッダの大きさは比べない
        if not flags & 0x8 and (compressed, size) != (entry.compress_size, entry.file_size):
            return True
    return False


def _written_directory_offset(file: BinaryIO, length: int) -> int | None:
    """末尾の記録に書かれた目録の位置。ZIP64の末尾記録を使うZIPはNone。

    ZIP64では末尾の記録の値を照合できず、展開ソフトごとに別の目録を読ませることができる。
    """
    # コメントが最大の長さでも、末尾の記録の直前を読めるようにする
    file.seek(max(0, length - END_SEARCH - ZIP64_LOCATOR_SIZE))
    tail = file.read()
    end = tail.rfind(b"PK\x05\x06", 0, max(0, len(tail) - 18))
    if end < 0 or tail[:end][-ZIP64_LOCATOR_SIZE:].startswith(ZIP64_LOCATOR):
        return None
    return int.from_bytes(tail[end + 16 : end + 20], "little")


def _extra_fields(extra: bytes) -> Iterator[tuple[int, bytes]]:
    """拡張領域の記録を、種類と中身の組にする。"""
    at = 0
    while at + 4 <= len(extra):
        kind, size = struct.unpack_from("<HH", extra, at)
        yield kind, extra[at + 4 : at + 4 + size]
        at += 4 + size


def _has_zip64(extra: bytes) -> bool:
    return any(kind == 1 for kind, _ in _extra_fields(extra))


def _local_names(file: BinaryIO, entries: list[zipfile.ZipInfo]) -> list[str]:
    """ローカルヘッダの拡張領域に書かれた名前。展開ソフトによっては、この名前で保存する。"""
    names = []
    for entry in entries:
        file.seek(entry.header_offset)
        header = file.read(LOCAL_HEADER.size)
        if len(header) < LOCAL_HEADER.size or not header.startswith(b"PK\x03\x04"):
            continue
        *_, name_length, extra_length = LOCAL_HEADER.unpack(header)
        file.seek(name_length, io.SEEK_CUR)
        for kind, body in _extra_fields(file.read(extra_length)):
            # Unicode Path。先頭の5バイトはバージョンと元の名前のCRC
            if kind == 0x7075:
                names.append(body[5:].decode("utf-8", "replace"))
    return names


def _image_type(path: Path) -> str | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with Image.open(path, formats=list(IMAGE_TYPES)) as image:
                if image.width * image.height > MAX_PIXELS:
                    return None
                media_type = IMAGE_TYPES.get(image.format or "")
                image.load()
                return media_type
    # 壊れた画像ではPillowがさまざまな例外を出すため、まとめてプレビュー不可とする
    except Exception:
        return None


def _audio_type(path: Path, head: bytes) -> str | None:
    is_mp4 = head[4:8] == b"ftyp"
    is_mpeg = len(head) > 1 and head[0] == 0xFF and head[1] & 0xE0 == 0xE0
    if not (head.startswith(AUDIO_MAGIC) or is_mp4 or is_mpeg):
        return None
    if is_mp4 and b"vide" in path.read_bytes():
        return None
    try:
        parsed = mutagen.File(path)
    # 壊れた音声も同じくプレビュー不可とする
    except Exception:
        return None
    if parsed is None or not getattr(parsed.info, "length", 0):
        return None
    return AUDIO_TYPES.get(type(parsed))


if __name__ == "__main__":
    main()
