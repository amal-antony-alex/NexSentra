"""Versioned IOC and inventory snapshots."""
from alembic import op
from app.reference import Edition,Entry

revision="reference_v5"
down_revision="rules_v4"

def upgrade():
    bind=op.get_bind()
    for model in (Edition,Entry):
        model.__table__.create(bind,checkfirst=True)
        if bind.dialect.name=="postgresql":
            op.execute(f"CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON {model.__tablename__} FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")

def downgrade():
    raise RuntimeError("Restore snapshot to preserve intelligence history")
