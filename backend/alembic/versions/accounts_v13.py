"""Local console identities."""
from alembic import op
from app.accounts import Account

revision = "accounts_v13"
down_revision = "entra_v12"


def upgrade():
    Account.__table__.create(op.get_bind(), checkfirst=True)


def downgrade():
    raise RuntimeError("Restore a snapshot to preserve console accounts")
