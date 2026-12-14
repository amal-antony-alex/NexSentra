"""Immutable rule proposals and decisions."""
from alembic import op
from app.governance import Proposal, Review

revision="rules_v4"
down_revision="sessions_v3"

def upgrade():
    bind=op.get_bind()
    for model in (Proposal,Review):
        model.__table__.create(bind,checkfirst=True)
        if bind.dialect.name=="postgresql":
            op.execute(f"CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON {model.__tablename__} FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")

def downgrade():
    raise RuntimeError("Restore a snapshot to preserve review history")
