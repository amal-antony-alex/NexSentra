"""Retain original provider logs separately from alerts."""
from alembic import op
from app.events import Event

revision = "events_v10"
down_revision = "analytics_v9"


def upgrade():
    bind = op.get_bind()
    Event.__table__.create(bind, checkfirst=True)
    if bind.dialect.name == "postgresql":
        op.execute("CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON provider_events FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")


def downgrade():
    raise RuntimeError("Restore a snapshot to preserve provider evidence")
