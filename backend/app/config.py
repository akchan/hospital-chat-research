"""環境変数から読み込む設定。"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from app.logsafe import ConfigError


def _bool(name: str, default: bool) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} には true か false を指定してください")


def _int(name: str, default: int, minimum: int = 1) -> int:
    try:
        value = int(os.environ.get(name, "").strip() or default)
    except ValueError as error:
        raise ConfigError(f"{name} には整数を指定してください") from error
    if value < minimum:
        raise ConfigError(f"{name} には {minimum} 以上を指定してください")
    return value


@dataclass(frozen=True)
class Settings:
    data_dir: Path = Path("/data")
    key_dir: Path = Path("/keys")
    backup_dir: Path = Path("/backups")
    initial_admin_id: str = "admin"
    totp_required: bool = True
    # 動作確認用。0なら作らない
    test_users: int = 0
    cookie_secure: bool = False
    # 施設名など、数字や記号を足しただけのパスワードを拒否する語
    password_deny_words: tuple[str, ...] = ()

    session_idle: timedelta = timedelta(hours=12)
    session_max: timedelta = timedelta(days=7)
    totp_step_max: timedelta = timedelta(minutes=5)
    setup_step_max: timedelta = timedelta(minutes=30)
    temp_password_ttl: timedelta = timedelta(hours=24)

    account_failure_limit: int = 10
    ip_failure_limit: int = 50
    lock_duration: timedelta = timedelta(minutes=15)

    token_ttl: timedelta = timedelta(days=14)

    max_file_bytes: int = 50 * 1024 * 1024
    min_free_bytes: int = 5 * 1024**3
    orphan_file_ttl: timedelta = timedelta(hours=24)
    bulk_download_limit: int = 30
    bulk_preview_limit: int = 200
    # 添付ファイルの保存容量。投稿済みと未投稿を、それぞれこの量まで残す
    storage_bytes_per_user: int = 100 * 1024 * 1024
    uploads_per_user: int = 2
    bulk_download_window: timedelta = timedelta(minutes=10)
    channels_per_hour: int = 30
    invitations_per_hour: int = 2000
    # リアクションと名前の変更を合わせた回数
    channel_changes_per_minute: int = 60

    clamav_host: str = "clamav"
    clamav_port: int = 3310

    syslog_host: str = ""
    syslog_port: int = 6514
    syslog_protocol: str = "tls"
    syslog_ca_file: str = ""

    backup_keep: int = 7

    db_path: Path = field(init=False)
    files_dir: Path = field(init=False)
    tmp_dir: Path = field(init=False)
    key_path: Path = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "db_path", self.data_dir / "db" / "chat.sqlite3")
        object.__setattr__(self, "files_dir", self.data_dir / "files" / "store")
        object.__setattr__(self, "tmp_dir", self.data_dir / "files" / "tmp")
        object.__setattr__(self, "key_path", self.key_dir / "totp.key")
        if self.syslog_protocol not in {"tls", "tcp", "udp"}:
            raise ConfigError("SYSLOG_PROTOCOL には tls、tcp、udp のいずれかを指定してください")

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            data_dir=Path(os.environ.get("DATA_DIR", "/data")),
            key_dir=Path(os.environ.get("KEY_DIR", "/keys")),
            backup_dir=Path(os.environ.get("BACKUP_DIR", "/backups")),
            initial_admin_id=os.environ.get("INITIAL_ADMIN_ID", "").strip() or "admin",
            totp_required=_bool("TOTP_REQUIRED", True),
            test_users=_int("TEST_USERS", 0, minimum=0),
            cookie_secure=_bool("COOKIE_SECURE", False),
            password_deny_words=tuple(
                word.strip()
                for word in os.environ.get("PASSWORD_DENY_WORDS", "").split(",")
                if word.strip()
            ),
            ip_failure_limit=_int("IP_FAILURE_LIMIT", 50),
            token_ttl=timedelta(days=_int("REGISTRATION_TOKEN_DAYS", 14)),
            min_free_bytes=_int("MIN_FREE_MB", 5 * 1024, minimum=0) * 1024 * 1024,
            bulk_download_limit=_int("BULK_DOWNLOAD_LIMIT", 30),
            clamav_host=os.environ.get("CLAMAV_HOST", "").strip() or "clamav",
            clamav_port=_int("CLAMAV_PORT", 3310),
            syslog_host=os.environ.get("SYSLOG_HOST", "").strip(),
            syslog_port=_int("SYSLOG_PORT", 6514),
            syslog_protocol=os.environ.get("SYSLOG_PROTOCOL", "").strip().lower() or "tls",
            syslog_ca_file=os.environ.get("SYSLOG_CA_FILE", "").strip(),
            backup_keep=_int("BACKUP_KEEP", 7),
        )
