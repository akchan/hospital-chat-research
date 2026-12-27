"""リクエストの形式。"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

LOGIN_ID = re.compile(r"[a-z0-9._-]{3,32}")
# 画面に何も表示されないが、clean_lineが拒否する分類には当たらない文字
INVISIBLE = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\uffa0]")
# 漢字の異体字を選ぶためにも使う文字
VARIATION_SELECTOR = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
KANJI = ("CJK UNIFIED IDEOGRAPH", "CJK COMPATIBILITY IDEOGRAPH")


def clean_line(value: str) -> str:
    """1行の表示用文字列。制御文字と、表示の向きや見た目を偽装できる文字を拒否する。"""
    value = unicodedata.normalize("NFC", value).strip()
    if not value:
        raise ValueError("入力してください")
    if any(unicodedata.category(char) in {"Cc", "Cf", "Co", "Cs", "Zl", "Zp"} for char in value):
        raise ValueError("使用できない文字が含まれています")
    return value


def clean_name(value: str) -> str:
    """氏名と所属。表示されない文字を足して、他人と同じに見える別の名前を作れないようにする。

    未割り当ての文字（分類Cn）には、画面に描画しないと定められたものがあるため、すべて拒否する。
    """
    value = clean_line(value)
    previous = " "
    for char in value:
        lone = VARIATION_SELECTOR.match(char) and not unicodedata.name(previous, "").startswith(
            KANJI
        )
        if lone or INVISIBLE.match(char) or unicodedata.category(char) == "Cn":
            raise ValueError("使用できない文字が含まれています")
        previous = char
    return value


def clean_login_id(value: str) -> str:
    value = value.strip().lower()
    if not LOGIN_ID.fullmatch(value):
        raise ValueError("半角英数字と . _ - の3〜32文字で入力してください")
    return value


Line50 = Annotated[str, Field(max_length=50), AfterValidator(clean_name)]
LoginId = Annotated[str, Field(max_length=64), AfterValidator(clean_login_id)]
RawPassword = Annotated[str, Field(min_length=1, max_length=256)]
# SQLiteの整数に収まらない値は、DBに渡す時点で例外になる
Id = Annotated[int, Field(ge=1, le=2**63 - 1)]
FileId = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
Ids = Annotated[list[Id], Field(min_length=1, max_length=100)]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


# 検索と絞り込みの条件は、URLに入れるとブラウザの履歴や開発者ツールに残るため、本文で受け取る
Text50 = Annotated[str, Field(max_length=50)]


class UserSearchBody(Body):
    q: Text50 = ""
    page: Annotated[int, Field(ge=1, le=1000)] = 1
    exclude_channel: Id | None = None


class UserFilterBody(Body):
    status: Text50 = "registered"
    q: Text50 = ""
    department: Text50 = ""
    inactive: bool = False


class UserListBody(UserFilterBody):
    page: Annotated[int, Field(ge=1, le=100_000)] = 1


class AuditFilterBody(Body):
    actor: Text50 = ""
    action: Text50 = ""
    attention: bool = False
    since: datetime | None = None
    until: datetime | None = None


class AuditListBody(AuditFilterBody):
    page: Annotated[int, Field(ge=1, le=100_000)] = 1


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


class SuspendBody(Body):
    # 対象が管理者のときに必要。内容はReauthBodyと同じ
    credential: RawPassword | None = None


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
