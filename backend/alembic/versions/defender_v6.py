"""Durable native dispatch reservations."""
from alembic import op
from app.defender import Dispatch

revision="defender_v6"
down_revision="reference_v5"

def upgrade():
    bind=op.get_bind()
    Dispatch.__table__.create(bind,checkfirst=True)
    if bind.dialect.name=="postgresql":
        op.execute("CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON defender_dispatches FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")

def downgrade():
    raise RuntimeError("Restore snapshot to preserve dispatch records")
