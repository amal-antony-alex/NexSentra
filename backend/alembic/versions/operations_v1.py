"""Durable incident state and append-only journal."""
from alembic import op
from app.models.workflow import Workflow, Evidence, Journal, Job

revision = "operations_v1"
down_revision = "79a459354e9d"


def upgrade():
    bind = op.get_bind()
    for model in (Workflow, Evidence, Journal, Job):
        model.__table__.create(bind, checkfirst=True)
    if bind.dialect.name == "postgresql":
        op.execute("""CREATE OR REPLACE FUNCTION prevent_change() RETURNS trigger
        LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'append only'; END; $$""")
        for table in ("journal", "evidence", "approval_decisions", "incident_actions", "playbook_actions"):
            op.execute(f"CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON {table} FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")
    else:
        for verb in ("UPDATE","DELETE"):
            op.execute(f"CREATE TRIGGER immutable_{verb} BEFORE {verb} ON journal BEGIN SELECT RAISE(ABORT,'append only'); END")


def downgrade():
    raise RuntimeError("Restore the prior snapshot to preserve evidence")
