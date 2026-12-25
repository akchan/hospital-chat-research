"""アップロードされたファイルの中身から形式を判定する。拡張子や申告された形式は信用しない。"""

from __future__ import annotations

import warnings
import zipfile
from dataclasses import dataclass
from pathlib import Path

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
EXECUTABLE_SUFFIXES = {
    ".apk", ".app", ".appimage", ".bat", ".cmd", ".com", ".command", ".cpl", ".deb", ".dll",
    ".dmg", ".exe", ".hta", ".ipa", ".iso", ".jar", ".js", ".jse", ".lnk", ".mobileconfig",
    ".msi", ".msix", ".pif", ".pkg", ".ps1", ".py", ".reg", ".rpm", ".scr", ".sh", ".url",
    ".vb", ".vbe", ".vbs", ".wsf", ".wsh",
}  # fmt: skip
MACRO_SUFFIXES = {".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".xlsb", ".pptm", ".potm", ".ppsm"}

ZIP_SUFFIXES = {
    ".zip", ".docx", ".dotx", ".xlsx", ".xltx", ".pptx", ".potx", ".ppsx", ".odt", ".ods", ".odp",
}  # fmt: skip


@dataclass(frozen=True)
class Inspection:
    preview_type: str | None = None
    warning: str | None = None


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
        return Inspection(warning=_zip_warning(path))
    return Inspection(preview_type=_image_type(path) or _audio_type(path, head))


def _suffix(name: str) -> str:
    """Windowsは末尾の空白とドットを無視して開くため、取り除いてから判定する。"""
    return Path(name.lower().rstrip(". ")).suffix


def _zip_warning(path: Path) -> str | None:
    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        return "unscannable"
    suffixes = {_suffix(entry.filename) for entry in entries}
    if any(entry.filename.lower().endswith("vbaproject.bin") for entry in entries):
        return "macro"
    if any(entry.flag_bits & 0x1 for entry in entries):
        return "unscannable"
    if suffixes & EXECUTABLE_SUFFIXES:
        return "executable"
    if suffixes & MACRO_SUFFIXES:
        return "macro"
    return None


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
