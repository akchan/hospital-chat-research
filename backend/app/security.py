"""パスワード、トークン、二要素認証、暗号化。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from zxcvbn import zxcvbn

from app.logsafe import StartupError

# 紛らわしい 0 O 1 I L U を除く
TOKEN_ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ"  # noqa: S105
TOKEN_LENGTH = 16
PASSWORD_MIN = 13
PASSWORD_MAX = 128
TOTP_PERIOD = 30
# 業務でよく使う語。日本語のローマ字表記はzxcvbnの辞書にないため、別に調べる
# fmt: off
WORK_WORDS = (
    "hospital", "byouin", "byoin", "clinic", "iryou", "iryo", "medical", "kango", "kangobu",
    "kangoshi", "nurse", "doctor", "yakuzai", "yakkyoku", "pharmacy", "houshasen", "hoshasen",
    "radiology", "kensa", "rinsho", "shinryou", "shinryo", "naika", "geka", "jimu", "ikyoku",
    "byoutou", "daigaku", "kouza", "jouhou", "joho", "sentan", "nihon", "nippon", "password",
    "welcome", "admin",
)
# fmt: on
# 業務の語を除いた残りの文字がこの数より少なければ、拒否する
WORK_WORDS_REST = 5

_hasher = PasswordHasher()
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """対象がいない場合も同じ計算をして、応答時間からIDの有無を推測されないようにする。"""
    try:
        matched = _hasher.verify(password_hash or _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return False
    return matched and password_hash is not None


def password_problem(
    password: str, login_id: str, display_name: str = "", words: tuple[str, ...] = ()
) -> str | None:
    """条件を満たさない理由を返す。問題がなければNone。"""
    if len(password) < PASSWORD_MIN:
        return f"パスワードは{PASSWORD_MIN}文字以上にしてください"
    if len(password) > PASSWORD_MAX:
        return f"パスワードは{PASSWORD_MAX}文字以下にしてください"
    if not re.search(r"[A-Za-z]", password) or not re.search(r"[0-9]", password):
        return "パスワードには英字と数字の両方を入れてください"
    if login_id.lower() in password.lower():
        return "パスワードに職員番号を含めないでください"
    if _built_on_words(password, (*WORK_WORDS, *words)):
        return "施設名や部署名などの語に、数字や記号を足しただけのパスワードは使えません"
    # 長い入力では計算に1秒以上かかることがあるため、先頭だけを調べる
    if zxcvbn(password[:32], user_inputs=[login_id, display_name])["score"] < 3:
        return "推測されやすいパスワードです。別のパスワードにしてください"
    return None


def _built_on_words(password: str, words: tuple[str, ...]) -> bool:
    """語を含み、語と数字と記号を除くと文字がほとんど残らないかを返す。

    語を含まないパスワードは、文字が少なくてもzxcvbnの判定に任せる。
    """
    lowered = rest = password.casefold()
    for word in sorted(filter(None, (w.casefold() for w in words)), key=len, reverse=True):
        rest = rest.replace(word, " ")
    return rest != lowered and sum(char.isalpha() for char in rest) < WORK_WORDS_REST


def new_temp_password() -> str:
    while True:
        value = _random_code()
        if re.search(r"[A-Z]", value) and re.search(r"[0-9]", value):
            return format_code(value)


def _random_code() -> str:
    return "".join(secrets.choice(TOKEN_ALPHABET) for _ in range(TOKEN_LENGTH))


def format_code(value: str) -> str:
    return "-".join(value[i : i + 4] for i in range(0, len(value), 4))


def new_registration_token() -> str:
    return format_code(_random_code())


def normalize_registration_token(value: str) -> str:
    return re.sub(r"[\s\-]", "", value).upper()


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def digest(value: str) -> str:
    """十分に長い乱数の保存用。推測できる値には使わない。"""
    return hashlib.sha256(value.encode()).hexdigest()


class SecretBox:
    """TOTPの秘密鍵をAES-256-GCMで暗号化する。"""

    def __init__(self, key: bytes) -> None:
        self._aead = AESGCM(key)

    def encrypt(self, value: str, context: str) -> str:
        nonce = os.urandom(12)
        sealed = self._aead.encrypt(nonce, value.encode(), context.encode())
        return base64.b64encode(nonce + sealed).decode()

    def decrypt(self, value: str, context: str) -> str:
        raw = base64.b64decode(value)
        try:
            return self._aead.decrypt(raw[:12], raw[12:], context.encode()).decode()
        except InvalidTag as error:
            raise RuntimeError(
                "TOTPの秘密鍵を復号できません。暗号化用の鍵を確認してください"
            ) from error


def load_key(path: Path, *, allow_create: bool) -> bytes:
    if path.exists():
        key = path.read_bytes()
        if len(key) != 32:
            raise StartupError(f"暗号化用の鍵が壊れています: {path}")
        return key
    if not allow_create:
        raise StartupError(
            f"暗号化用の鍵がありません: {path}\n"
            "登録済みの二要素認証を復号できないため、起動を中止しました。"
            "保管しておいた鍵を戻してください。戻せない場合は、新しい鍵に交換してください"
            "（運用手順書の5.4）。"
        )
    return create_key(path)


def create_key(path: Path) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    key = AESGCM.generate_key(bit_length=256)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(key)
    return key


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, login_id: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=login_id, issuer_name="院内チャット")


def match_totp(secret: str, code: str, timestamp: float, last_step: int) -> int | None:
    """一致した時間枠の番号を返す。前後30秒まで許し、使用済みの時間枠は拒否する。"""
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    current = int(timestamp) // TOTP_PERIOD
    totp = pyotp.TOTP(secret)
    for step in (current, current - 1, current + 1):
        expected = totp.generate_otp(step)
        if step > last_step and hmac.compare_digest(expected, code):
            return step
    return None
