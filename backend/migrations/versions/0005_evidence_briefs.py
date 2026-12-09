"""Save evidence summaries beside the original FLARE report."""

from alembic import op
import sqlalchemy as sa

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "evidence_briefs",
        sa.Column("job_id", sa.Integer(), sa.ForeignKey("analysis_reports.job_id"), primary_key=True),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.Column("generated_at", sa.DateTime(), nullable=False),
    )


def downgrade():
    op.drop_table("evidence_briefs")
