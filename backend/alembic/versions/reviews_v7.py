"""Append-only findings linked to closed incidents."""
from alembic import op
from app.feedback import Finding

revision="reviews_v7"
down_revision="defender_v6"

def upgrade():
    bind=op.get_bind()
    Finding.__table__.create(bind,checkfirst=True)
    if bind.dialect.name=="postgresql":
        op.execute("CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON case_findings FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")

def downgrade():
    raise RuntimeError("Restore a snapshot to preserve review history")
