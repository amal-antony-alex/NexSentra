"""Immutable sign-in assessments for behavior review."""
from alembic import op
from app.behavior import Assessment

revision = "behavior_v11"
down_revision = "events_v10"


def upgrade():
    bind=op.get_bind()
    Assessment.__table__.create(bind,checkfirst=True)
    if bind.dialect.name=="postgresql":
        op.execute("CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON signin_assessments FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")


def downgrade():
    raise RuntimeError("Restore a snapshot to preserve behavior evidence")
