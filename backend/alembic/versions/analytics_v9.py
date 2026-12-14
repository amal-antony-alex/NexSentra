"""Reviewed scheduled analytics and durable progress."""
from alembic import op
from app.analytics import Detector, Ruling, Schedule, Scan, Detection

revision = "analytics_v9"
down_revision = "monitoring_v8"


def upgrade():
    bind = op.get_bind()
    for model in (Detector, Ruling, Schedule, Scan, Detection):
        model.__table__.create(bind, checkfirst=True)
        if bind.dialect.name == "postgresql" and model != Schedule:
            op.execute(f"CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON {model.__tablename__} FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")
    op.create_index("ix_alerts_analytics_received", "alerts", ["created_at", "source"])


def downgrade():
    raise RuntimeError("Restore a snapshot to preserve detection history")
