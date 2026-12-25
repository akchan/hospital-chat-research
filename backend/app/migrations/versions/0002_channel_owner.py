"""channel owner"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Alembicの標準の方法は表を作り直すため、参照している行があると失敗する。SQLiteの構文で列だけを足す
    op.execute("ALTER TABLE channels ADD COLUMN owner_id INTEGER REFERENCES users (id)")
    # 作成者が参加中なら作成者を、いなければ参加が最も早い人を管理者にする
    active = """
        SELECT memberships.user_id
        FROM memberships JOIN users ON users.id = memberships.user_id
        WHERE memberships.channel_id = channels.id
          AND memberships.left_at IS NULL
          AND users.status = 'approved'
    """
    op.execute(
        f"""
        UPDATE channels SET owner_id = coalesce(
            ({active} AND memberships.user_id = channels.created_by),
            ({active} ORDER BY memberships.id LIMIT 1)
        )
        """  # noqa: S608
    )


def downgrade() -> None:
    op.execute("ALTER TABLE channels DROP COLUMN owner_id")
