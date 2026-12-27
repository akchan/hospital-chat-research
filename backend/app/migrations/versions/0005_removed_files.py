"""remember attachments removed over the storage quota"""

import sqlalchemy as sa
from alembic import op

from app.models import UtcDateTime

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "removed_files",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("message_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("removed_at", UtcDateTime(), nullable=False),
        sa.ForeignKeyConstraint(["message_id"], ["messages.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_removed_files_message_id", "removed_files", ["message_id"])
    # 投稿のたびに本人のファイルの合計を調べるため、全件を読まずに済むようにする
    op.create_index("ix_files_uploader", "files", ["uploader_id", "message_id"])


def downgrade() -> None:
    op.drop_index("ix_files_uploader", "files")
    op.drop_table("removed_files")
