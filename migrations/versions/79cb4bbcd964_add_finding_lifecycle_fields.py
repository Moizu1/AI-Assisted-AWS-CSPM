"""add finding lifecycle fields

Revision ID: 79cb4bbcd964
Revises: 1207bb477760
Create Date: 2026-12-08 15:53:33.543240
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "79cb4bbcd964"
down_revision: Union[str, Sequence[str], None] = "1207bb477760"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""

    # Add status with a temporary server default so existing records
    # receive OPEN when the column is created.
    op.add_column(
        "findings",
        sa.Column(
            "status",
            sa.String(length=30),
            nullable=False,
            server_default="OPEN",
        ),
    )

    # Remove the database-level default after existing records are populated.
    op.alter_column(
        "findings",
        "status",
        server_default=None,
    )

    op.add_column(
        "findings",
        sa.Column("assigned_to_id", sa.Integer(), nullable=True),
    )

    op.add_column(
        "findings",
        sa.Column(
            "resolved_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )

    op.add_column(
        "findings",
        sa.Column(
            "resolution_method",
            sa.String(length=20),
            nullable=True,
        ),
    )

    op.add_column(
        "findings",
        sa.Column(
            "verified_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )

    # Foreign key for finding assignment.
    op.create_foreign_key(
        "fk_findings_assigned_to_id_users",
        "findings",
        "users",
        ["assigned_to_id"],
        ["id"],
    )

    # Validate finding lifecycle statuses.
    op.create_check_constraint(
        "check_finding_status",
        "findings",
        "status IN ('OPEN', 'ASSIGNED', 'IN_PROGRESS', 'RESOLVED', 'VERIFIED')",
    )

    # Validate resolution methods.
    op.create_check_constraint(
        "check_resolution_method",
        "findings",
        "resolution_method IS NULL OR resolution_method IN ('MANUAL', 'AUTO')",
    )


def downgrade() -> None:
    """Downgrade schema."""

    op.drop_constraint(
        "check_resolution_method",
        "findings",
        type_="check",
    )

    op.drop_constraint(
        "check_finding_status",
        "findings",
        type_="check",
    )

    op.drop_constraint(
        "fk_findings_assigned_to_id_users",
        "findings",
        type_="foreignkey",
    )

    op.drop_column("findings", "verified_at")
    op.drop_column("findings", "resolution_method")
    op.drop_column("findings", "resolved_at")
    op.drop_column("findings", "assigned_to_id")
    op.drop_column("findings", "status")