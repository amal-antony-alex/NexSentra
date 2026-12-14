"""Forwarded identity records."""
from alembic import op
from app.signins import SignIn, FailureMatch

revision = "identity_v2"
down_revision = "operations_v1"

def upgrade():
    bind = op.get_bind()
    for model in (SignIn, FailureMatch):
        model.__table__.create(bind, checkfirst=True)
        if bind.dialect.name == "postgresql":
            op.execute(f"CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON {model.__tablename__} FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")

def downgrade():
    raise RuntimeError("Restore a snapshot to preserve sign-in evidence")
