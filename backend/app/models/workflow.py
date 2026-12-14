from datetime import datetime
from sqlalchemy import Column, Integer, String, JSON, DateTime, ForeignKey, Text
from app.database.database import Base


class Workflow(Base):
    __tablename__ = "workflows"
    id = Column(Integer, ForeignKey("incidents.id"), primary_key=True)
    correlation = Column(String(64), unique=True)
    stage = Column(String(32), nullable=False)
    owner = Column(String(100))
    policy = Column(JSON, nullable=False)
    revision = Column(Integer, nullable=False, default=1)
    classification = Column(String(40))
    closed = Column(DateTime)
    review_after = Column(DateTime)
    __mapper_args__ = {"version_id_col": revision}


class Evidence(Base):
    __tablename__ = "evidence"
    id = Column(Integer, ForeignKey("alerts.id"), primary_key=True)
    fingerprint = Column(String(64), unique=True)
    digest = Column(String(64))
    entity = Column(String(200), index=True)
    payload = Column(JSON)
    context = Column(JSON)


class Journal(Base):
    __tablename__ = "journal"
    id = Column(Integer, primary_key=True)
    case_id = Column(Integer, ForeignKey("incidents.id"), index=True)
    actor = Column(String(100), nullable=False)
    event = Column(String(100), nullable=False)
    detail = Column(Text)
    at = Column(DateTime, default=datetime.utcnow, index=True)


class Job(Base):
    __tablename__ = "jobs"
    id = Column(Integer, primary_key=True)
    case_id = Column(Integer, ForeignKey("incidents.id"), index=True)
    kind = Column(String(40), nullable=False)
    body = Column(JSON, nullable=False)
    state = Column(String(20), default="queued", index=True)
    attempts = Column(Integer, default=0)
    due = Column(DateTime, default=datetime.utcnow)
    receipt = Column(Text)
    token = Column(String(64), unique=True)
