"""Add private contact and avatar settings."""
import sqlalchemy as sa
from alembic import context, op

from server.migrations.schema_guard import adopt_existing_table

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    if not context.is_offline_mode() and adopt_existing_table(op.get_bind(), "account_profile_details"):
        return
    op.create_table(
        "account_profile_details",
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("phone", sa.String(32), nullable=False),
        sa.Column("avatar_key", sa.String(32), nullable=True),
        sa.Column("avatar_image", sa.LargeBinary(), nullable=True),
    )


def downgrade():
    op.drop_table("account_profile_details")
