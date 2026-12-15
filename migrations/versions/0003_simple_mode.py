"""Simple-mode columns: quarantine role, mod bot, setup flag.

Revision ID: 0003_simple_mode
Revises: 0002_drop_unused
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_simple_mode"
down_revision: str | None = "0002_drop_unused"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("guild_settings", sa.Column("quarantine_role_id", sa.BigInteger(), nullable=True))
    op.add_column("guild_settings", sa.Column("mod_bot_id", sa.BigInteger(), nullable=True))
    op.add_column(
        "guild_settings",
        sa.Column("setup_complete", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("guild_settings", "setup_complete")
    op.drop_column("guild_settings", "mod_bot_id")
    op.drop_column("guild_settings", "quarantine_role_id")
