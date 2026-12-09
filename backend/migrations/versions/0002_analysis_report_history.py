"""Keep a version of the static report for each completed analysis."""

from alembic import op
import sqlalchemy as sa


revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "analysis_reports",
        sa.Column("job_id", sa.Integer(), sa.ForeignKey("analysis_jobs.id"), primary_key=True),
        sa.Column("data", sa.JSON(), nullable=False),
    )
    op.execute(sa.text("""
        INSERT INTO analysis_reports (job_id, data)
        SELECT jobs.id, results.data
        FROM static_results AS results
        JOIN (
            SELECT sample_id, MAX(id) AS id
            FROM analysis_jobs
            WHERE kind = 'static' AND status = 'complete'
            GROUP BY sample_id
        ) AS jobs ON jobs.sample_id = results.sample_id
    """))


def downgrade():
    op.drop_table("analysis_reports")
