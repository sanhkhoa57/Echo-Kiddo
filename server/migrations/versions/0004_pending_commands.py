"""Persist unacknowledged device commands."""
import sqlalchemy as sa
from alembic import context, op

from server.migrations.schema_guard import adopt_existing_table

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    if not context.is_offline_mode() and adopt_existing_table(op.get_bind(), "pending_commands"):
        return
    op.create_table(
        "pending_commands",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("device_id", sa.String(36), sa.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("command_id", sa.String(32), unique=True, nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
    )
    op.create_index("idx_pending_commands_device_order", "pending_commands", ["device_id", "id"])


def downgrade():
    op.drop_table("pending_commands")
