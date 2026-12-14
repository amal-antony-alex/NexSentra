"""add incident action audit trail

Revision ID: 560e09c38024
Revises: 06ae53f668c2
Create Date: 2026-09-09 22:48:42.439237

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '560e09c38024'
down_revision: Union[str, Sequence[str], None] = '06ae53f668c2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # incident_actions is part of the initial schema bootstrap.
    pass


def downgrade() -> None:
    pass
