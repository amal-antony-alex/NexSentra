"""No live Graph calls. Exercise Entra approval, reservation, polling and recovery."""
import os
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace as Obj
from unittest.mock import patch, Mock

from fastapi import HTTPException
from app import entra
from app.database.database import SessionLocal
from app.operations import Decision, Job, Telemetry, Workflow, decide, ingest, now

tenant = str(uuid.uuid4())
user = str(uuid.uuid4())
collector = "entra-test-collector"
request = Obj(state=Obj(actor=collector, role="automation"), headers={})
event = Telemetry(entity="analyst@example.test", source="entra", event_type="suspicious_login",
    severity="high", event_id=uuid.uuid4().hex, timestamp=now(), raw_log="Synthetic sign-in",
    attributes={"userId": user, "collectorTenant": tenant, "riskLevelDuringSignIn": "high", "statusCode": 0})

def review(db, flow, role, action):
    req = Obj(state=Obj(actor="test-" + role, role=role))
    return decide(flow.id, Decision(action=action, comment="Test review", revision=flow.revision), req, db)

with patch.dict(os.environ, ENTRA_ENABLED="true", ENTRA_TENANT_ID=tenant,
                ENTRA_USER_IDS=user, ENTRA_COLLECTOR_ACTOR=collector,
                ENTRA_CLIENT_ID="test", ENTRA_CLIENT_SECRET="test"), \
     SessionLocal() as db, \
     patch("app.operations.commit", side_effect=lambda s: s.flush()), \
     patch("app.entra.access_token", return_value="test-token"), \
     patch("app.entra.read_user") as read_user, \
     patch("requests.Session") as session_factory:
    assert not entra.select("other", "entra", "suspicious_login", event.attributes)
    assert not entra.select(collector, "entra", "suspicious_login", {**event.attributes, "statusCode": 1})
    assert not entra.select(collector, "entra", "suspicious_login", {**event.attributes, "riskLevelDuringSignIn": "medium"})
    result = ingest(event, request, db, event.model_dump(mode="json", exclude_none=True))
    flow = db.get(Workflow, result["incident"]["incident_id"])
    assert flow.stage == "pending" and flow.policy["provider"] == "entra"
    try:
        review(db, flow, "analyst", "approve")
    except HTTPException as error:
        assert error.status_code == 403
        db.refresh(flow)
    else:
        raise AssertionError("Entra CISO gate bypassed")
    review(db, flow, "ciso", "approve")
    contain = db.query(Job).filter_by(case_id=flow.id, kind="contain").one()

    session = session_factory.return_value
    session.post.return_value.status_code = 200
    session.post.return_value.json.return_value = {"value": True}
    baseline = datetime(2024, 1, 1, tzinfo=timezone.utc)
    changed = datetime.now(timezone.utc)
    read_user.side_effect = [baseline, baseline, baseline, changed]
    state, _ = entra.perform(contain, flow)
    assert state == "queued"
    assert session.post.call_count == 1
    assert session.post.call_args.args[0].endswith(f"/users/{user}/revokeSignInSessions")
    db.flush()

    # An acknowledged request waits for Graph convergence and never repeats POST.
    contain.attempts = 2
    read_user.side_effect = [baseline]
    assert entra.perform(contain, flow)[0] == "queued"
    assert session.post.call_count == 1
    read_user.side_effect = [changed]
    assert entra.perform(contain, flow)[0] == "completed"
    assert session.post.call_count == 1

    # A lost response is ambiguous: a changed timestamp cannot be attributed to this request.
    uncertain = Obj(kind="contain", token=uuid.uuid4().hex,
                    body={"policy": flow.policy, "approved_by": "test-ciso"}, attempts=1)
    read_user.side_effect = [baseline]
    session.post.side_effect = __import__("requests").Timeout("synthetic lost response")
    assert entra.perform(uncertain, flow)[0] == "failed"
    reads_before = read_user.call_count
    session.post.side_effect = None
    assert entra.perform(uncertain, flow)[0] == "failed"
    assert read_user.call_count == reads_before
    assert session.post.call_count == 2
    session.post.reset_mock(side_effect=True)

    contain.state, contain.receipt = "completed", changed.isoformat()
    recover = Obj(kind="recover", token=uuid.uuid4().hex,
                  body={"policy": flow.policy, "approved_by": "test-ciso"})
    db.flush()
    assert entra.perform(recover, flow, contain) == ("completed", "Sessions stay revoked; the user must sign in again")
    assert session.post.call_count == 0
print("Entra allowlist, CISO gate, acknowledged Graph revoke, ambiguous no-replay and recovery passed")
