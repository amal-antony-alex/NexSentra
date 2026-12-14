"""Read-only evidence from before the current alert, captured once at ingestion."""
from datetime import timedelta

from sqlalchemy import func

from app.models.alert import Alert
from app.models.threat_intelligence import ThreatIntelligence as Intel
from app.models.workflow import Evidence, Workflow


def snapshot(db, entity, observed, received, case_id, mode, indicators):
    from app.signins import SignIn

    # Use receipt dates for case history so a late backfill can be investigated.
    # Identity context instead describes the period leading up to the original event.
    since = received - timedelta(days=30)
    recent = db.query(Alert.incident_id, Evidence.entity, func.max(Alert.created_at).label("last_seen"),
                      Workflow.stage).select_from(Alert).join(Evidence, Evidence.id == Alert.id).join(
        Workflow, Workflow.id == Alert.incident_id).filter(
        Alert.created_at.between(since, received), Alert.incident_id != case_id,
        Workflow.policy["mode"].as_string() == mode)
    group = (Alert.incident_id, Evidence.entity, Workflow.stage)
    order = (func.max(Alert.created_at).desc(), Alert.incident_id.desc())
    previous = recent.filter(Evidence.entity == entity).group_by(*group).order_by(*order).limit(11).all()
    shared = []
    if indicators:
        shared = recent.join(Intel, Intel.alert_id == Alert.id).filter(
            Intel.ioc_value.in_(indicators), Evidence.entity != entity
        ).add_columns(Intel.ioc_value).group_by(*group, Intel.ioc_value).order_by(
            *order, Intel.ioc_value).limit(11).all()

    signins = db.query(SignIn).filter(SignIn.entity == entity,
        SignIn.observed >= observed - timedelta(days=30), SignIn.observed < observed)
    totals = signins.with_entities(SignIn.source, SignIn.failed, func.count(SignIn.key)).group_by(
        SignIn.source, SignIn.failed).order_by(SignIn.source, SignIn.failed).all()
    samples = signins.with_entities(SignIn.source, SignIn.observed, SignIn.failed, SignIn.location,
                                    SignIn.key).order_by(SignIn.observed.desc(), SignIn.key).limit(10).all()

    def link(row):
        return dict(case=row.incident_id, entity=row.entity, last_seen=row.last_seen,
                    stage=row.stage, **({"indicator": row.ioc_value} if "ioc_value" in row._mapping else {}))

    return dict(captured=received, observed=observed, mode=mode,
                previous=[link(row) for row in previous[:10]], previous_more=len(previous)>10,
                shared=[link(row) for row in shared[:10]], shared_more=len(shared)>10,
                authentication=[dict(source=source, outcome="failed" if failed else "successful", count=n)
                                for source, failed, n in totals],
                signins=[dict(source=r.source, observed=r.observed, outcome="failed" if r.failed else "successful",
                              location=r.location, key=r.key) for r in samples])
