"""リクエストの形式。"""

from __future__ import annotations

import re
import unicodedata
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

LOGIN_ID = re.compile(r"[a-z0-9._-]{3,32}")


def clean_line(value: str) -> str:
    """1行の表示用文字列。制御文字と、表示の向きや見た目を偽装できる文字を拒否する。"""
    value = unicodedata.normalize("NFC", value).strip()
    if not value:
        raise ValueError("入力してください")
    if any(unicodedata.category(char) in {"Cc", "Cf", "Co", "Cs", "Zl", "Zp"} for char in value):
        raise ValueError("使用できない文字が含まれています")
    return value


def clean_login_id(value: str) -> str:
    value = value.strip().lower()
    if not LOGIN_ID.fullmatch(value):
        raise ValueError("半角英数字と . _ - の3〜32文字で入力してください")
    return value


Line50 = Annotated[str, Field(max_length=50), AfterValidator(clean_line)]
LoginId = Annotated[str, Field(max_length=64), AfterValidator(clean_login_id)]
RawPassword = Annotated[str, Field(min_length=1, max_length=256)]
# SQLiteの整数に収まらない値は、DBに渡す時点で例外になる
Id = Annotated[int, Field(ge=1, le=2**63 - 1)]
FileId = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
Ids = Annotated[list[Id], Field(min_length=1, max_length=100)]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterBody(Body):
    token: Annotated[str, Field(max_length=64)]
    login_id: LoginId
    display_name: Line50
    department: Line50
    password: RawPassword


class LoginBody(Body):
    login_id: Annotated[str, Field(max_length=64)]
    password: RawPassword


class CodeBody(Body):
    code: Annotated[str, Field(max_length=16)]


class PasswordBody(Body):
    current_password: RawPassword
    new_password: RawPassword


class ChannelBody(Body):
    name: Annotated[str, Field(max_length=50)] = ""
    member_ids: Annotated[list[Id], Field(max_length=499)] = []


class RenameBody(Body):
    name: Annotated[str, Field(max_length=50)] = ""


class InviteBody(Body):
    user_ids: Ids


class MemberBody(Body):
    user_id: Id


class LeaveBody(Body):
    # チャンネル管理者が退出するときの、次の管理者。省略すると自動で選ぶ
    successor_id: Id | None = None


class MessageBody(Body):
    body: Annotated[str, Field(max_length=4000)] = ""
    file_ids: Annotated[list[FileId], Field(max_length=5)] = []
    client_id: Annotated[str, Field(pattern=r"^[0-9A-Za-z-]{8,36}$")]


class ReadBody(Body):
    message_id: Id


class ReauthBody(Body):
    # 操作者本人の6桁コード。二要素認証を使わない設定では、操作者本人のパスワード
    credential: RawPassword


class TokenIssueBody(ReauthBody):
    count: Annotated[int, Field(ge=1, le=500)]


class DecideBody(Body):
    user_ids: Ids
    approve: bool


class ProfileBody(Body):
    display_name: Line50
    department: Line50


class AdminFlagBody(ReauthBody):
    is_admin: bool


class ConfirmationBody(ReauthBody):
    confirmation: Annotated[str, Field(max_length=200), AfterValidator(clean_line)]
