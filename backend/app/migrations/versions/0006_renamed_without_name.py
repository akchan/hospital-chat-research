"""erase channel names kept in rename events"""

from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 参加者が削除できないため、以前の名前に書かれた患者情報が残り続ける
    op.execute("UPDATE messages SET body = '' WHERE kind = 'renamed' AND body != ''")


def downgrade() -> None:
    """消した名前は戻せない。"""
