"""never reuse session numbers"""

import sqlalchemy as sa
from alembic import op

from app.models import UtcDateTime

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    _rebuild(autoincrement=True)


def downgrade() -> None:
    _rebuild(autoincrement=False)


def _rebuild(*, autoincrement: bool) -> None:
    """SQLiteでは後からAUTOINCREMENTを付けられないため、表を作り直して中身を移す。"""
    op.drop_index("ix_sessions_user_id", "sessions")
    op.rename_table("sessions", "sessions_old")
    op.create_table(
        "sessions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("created_at", UtcDateTime(), nullable=False),
        sa.Column("last_seen_at", UtcDateTime(), nullable=False),
        sa.Column("totp_verified", sa.Boolean(), nullable=False),
        sa.Column("totp_pending", sa.String(length=255), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
        sqlite_autoincrement=autoincrement,
    )
    columns = "id, token_hash, user_id, created_at, last_seen_at, totp_verified, totp_pending"
    op.execute(f"INSERT INTO sessions ({columns}) SELECT {columns} FROM sessions_old")  # noqa: S608
    op.drop_table("sessions_old")
    op.create_index("ix_sessions_user_id", "sessions", ["user_id"])
