"""Short-lived browser sessions."""
from alembic import op
from app.identity import LoginSession

revision = "sessions_v3"
down_revision = "identity_v2"

def upgrade():
    LoginSession.__table__.create(op.get_bind(),checkfirst=True)

def downgrade():
    LoginSession.__table__.drop(op.get_bind())
