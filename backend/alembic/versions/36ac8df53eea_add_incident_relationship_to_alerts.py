"""add incident relationship to alerts

Revision ID: 36ac8df53eea
Revises: 
Create Date: 2026-09-09 18:20:25.413737

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '36ac8df53eea'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # The original migration history assumed application-created tables. On
    # a fresh database, create only the original seven tables. Existing installations
    # stamped at a later revision are not affected.
    from app.database.database import Base
    from app.models.alert import Alert
    from app.models.approval_decision import ApprovalDecision
    from app.models.incident import Incident
    from app.models.incident_action import IncidentAction
    from app.models.playbook_action import PlaybookAction
    from app.models.playbook_execution import PlaybookExecution
    from app.models.threat_intelligence import ThreatIntelligence
    baseline = (Alert, ApprovalDecision, Incident, IncidentAction, PlaybookAction,
                PlaybookExecution, ThreatIntelligence)
    Base.metadata.create_all(bind=op.get_bind(), tables=[model.__table__ for model in baseline])
    from sqlalchemy import inspect
    if "incident_id" not in {column["name"] for column in inspect(op.get_bind()).get_columns("alerts")}:
        with op.batch_alter_table("alerts") as batch_op:
            batch_op.add_column(sa.Column("incident_id", sa.Integer(), nullable=True))
            batch_op.create_foreign_key("fk_alerts_incident_id", "incidents", ["incident_id"], ["id"])

def downgrade() -> None:
    # Initial schema teardown is deliberately manual to prevent data loss.
    pass
