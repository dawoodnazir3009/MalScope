"""Keep the submitted filename and retire pending demo jobs."""

from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("analysis_jobs", sa.Column("original_filename", sa.String(255), nullable=True))
    op.execute(sa.text("""
        UPDATE analysis_jobs
        SET status = 'canceled', finished = CURRENT_TIMESTAMP,
            error = 'The automated demo was retired.'
        WHERE kind = 'flare_demo' AND status IN ('queued', 'running')
    """))


def downgrade():
    op.drop_column("analysis_jobs", "original_filename")
