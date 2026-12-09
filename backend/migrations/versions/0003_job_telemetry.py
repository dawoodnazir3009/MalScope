"""Store the latest performance snapshot for each dynamic demo."""

from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "job_telemetry",
        sa.Column("job_id", sa.Integer(), sa.ForeignKey("analysis_jobs.id"), primary_key=True),
        sa.Column("data", sa.JSON(), nullable=False),
    )


def downgrade():
    op.drop_table("job_telemetry")
