"""index audit entries that need attention"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_audit_attention", "audit_logs", ["id"], sqlite_where=sa.text("attention IS 1")
    )


def downgrade() -> None:
    op.drop_index("ix_audit_attention", "audit_logs")
