"""Durable Entra session revocation reservations."""
from alembic import op
from app.entra import Dispatch, Confirmation

revision="entra_v12"
down_revision="behavior_v11"

def upgrade():
    bind=op.get_bind()
    Dispatch.__table__.create(bind,checkfirst=True)
    Confirmation.__table__.create(bind,checkfirst=True)
    if bind.dialect.name=="postgresql":
        op.execute("CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON entra_dispatches FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")
        op.execute("CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON entra_confirmations FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")

def downgrade():
    raise RuntimeError("Restore a snapshot to preserve dispatch reservations")
