"""Persist FLARE job stages, worker leases, and activity history."""

from alembic import op
import sqlalchemy as sa

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("users", sa.Column("token_version", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("analysis_jobs", sa.Column("stage", sa.String(32), nullable=True))
    op.add_column("analysis_jobs", sa.Column("lease", sa.String(64), nullable=True))
    op.add_column("analysis_jobs", sa.Column("lease_until", sa.DateTime(), nullable=True))
    op.add_column("analysis_jobs", sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"))
    op.create_table(
        "job_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("job_id", sa.Integer(), sa.ForeignKey("analysis_jobs.id"), nullable=False),
        sa.Column("stage", sa.String(32), nullable=False),
        sa.Column("detail", sa.String(512), nullable=True),
        sa.Column("timestamp", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_job_events_job_id", "job_events", ["job_id"])


def downgrade():
    op.drop_table("job_events")
    op.drop_column("users", "token_version")
    for column in ("attempts", "lease_until", "lease", "stage"):
        op.drop_column("analysis_jobs", column)
