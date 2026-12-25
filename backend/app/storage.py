"""アップロードされたファイルの保存先。"""

from __future__ import annotations

import logging
import shutil
from pathlib import Path

from app.config import Settings

logger = logging.getLogger("app")


def prepare(settings: Settings) -> None:
    for path in (settings.files_dir, settings.tmp_dir):
        path.mkdir(parents=True, exist_ok=True)


def stored_path(settings: Settings, storage_name: str) -> Path:
    return settings.files_dir / storage_name


def remove_stored(settings: Settings, storage_name: str) -> None:
    try:
        stored_path(settings, storage_name).unlink(missing_ok=True)
    except OSError:
        # 残ったファイルは定期処理で削除する
        logger.exception("ファイルを削除できませんでした")


def free_bytes(settings: Settings) -> int:
    return shutil.disk_usage(settings.files_dir).free
