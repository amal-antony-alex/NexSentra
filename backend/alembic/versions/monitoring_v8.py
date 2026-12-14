"""Track worker readiness for aggregation across replicas."""
from alembic import op
from app.monitoring import Pulse

revision="monitoring_v8"
down_revision="reviews_v7"

def upgrade():
    Pulse.__table__.create(op.get_bind(),checkfirst=True)

def downgrade():
    Pulse.__table__.drop(op.get_bind())
