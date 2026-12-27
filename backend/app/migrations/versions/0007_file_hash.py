"""keep the hash of each attachment"""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 既存のファイルは読み直さない。起動が長く止まらないようにする
    op.add_column("files", sa.Column("sha256", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("files", "sha256")
