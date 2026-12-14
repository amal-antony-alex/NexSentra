"""CISO-gated Microsoft Entra session revocation for an explicit user allowlist."""
from datetime import datetime, timedelta, timezone
import os
import re
from uuid import UUID

import requests
from sqlalchemy import Column, DateTime, Integer, String
from sqlalchemy.exc import IntegrityError

from app.database.database import Base, SessionLocal

GRAPH="https://graph.microsoft.com/v1.0"


class Dispatch(Base):
    # Immutable reservation is committed before the write request. Unknown results are never replayed.
    __tablename__="entra_dispatches"
    token=Column(String(64),primary_key=True)
    case_id=Column(Integer,nullable=False)
    tenant=Column(String(36),nullable=False)
    user_id=Column(String(36),nullable=False)
    reviewer=Column(String(100),nullable=False)
    requested=Column(DateTime(timezone=True),nullable=False)
    baseline=Column(DateTime(timezone=True))


class Confirmation(Base):
    # The Graph acknowledgement is append-only and separate from the reservation.
    __tablename__="entra_confirmations"
    token=Column(String(64),primary_key=True)
    accepted=Column(DateTime(timezone=True),nullable=False)


def allowed(tenant,user_id):
    if os.getenv("ENTRA_ENABLED")!="true":
        return False
    try:
        tenant=str(UUID(tenant))
        user_id=str(UUID(user_id))
        configured_tenant=str(UUID(os.getenv("ENTRA_TENANT_ID","")))
    except (ValueError,TypeError,AttributeError):
        return False
    if tenant!=configured_tenant:
        return False
    return user_id in {v.strip().lower() for v in os.getenv("ENTRA_USER_IDS","").split(",") if v.strip()}


def select(actor,source,event,attributes):
    user_id=attributes.get("userId")
    tenant=attributes.get("collectorTenant")
    if (not actor or actor!=os.getenv("ENTRA_COLLECTOR_ACTOR") or source!="entra"
            or event!="suspicious_login" or attributes.get("riskLevelDuringSignIn")!="high"
            or attributes.get("statusCode")!=0 or not allowed(tenant,user_id)):
        return None
    return {"provider":"entra","tenant":str(UUID(tenant)),"subject_id":str(UUID(user_id)),
            "mode":"live","approval":"ciso","name":"Entra session revocation",
            "actions":["revoke_sessions"]}


def reserve(job,flow,user_id,baseline):
    try:
        with SessionLocal.begin() as db:
            db.add(Dispatch(token=job.token,case_id=flow.id,tenant=flow.policy["tenant"],
                user_id=user_id,reviewer=job.body["approved_by"],requested=datetime.now(timezone.utc),
                baseline=baseline))
    except IntegrityError:
        return False
    return True


def was_accepted(token):
    with SessionLocal() as db:
        return db.get(Confirmation,token) is not None


def record_acceptance(token):
    try:
        with SessionLocal.begin() as db:
            db.add(Confirmation(token=token,accepted=datetime.now(timezone.utc)))
    except IntegrityError:
        # Another worker may have recorded the same acknowledgement after a lease race.
        if not was_accepted(token):
            raise


def access_token(tenant,session=None):
    client=os.environ.get("ENTRA_CLIENT_ID","")
    secret=os.environ.get("ENTRA_CLIENT_SECRET","")
    if not client or not secret:
        raise ValueError("Missing Entra response configuration")
    http=session or requests.Session()
    response=http.post(f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data={"client_id":client,"client_secret":secret,"scope":"https://graph.microsoft.com/.default",
              "grant_type":"client_credentials"},timeout=(3,10),allow_redirects=False)
    if response.status_code!=200 or not isinstance(response.json().get("access_token"),str):
        raise ValueError("Entra response authentication failed")
    return response.json()["access_token"]


def timestamp(value):
    if not value:
        return None
    if not isinstance(value,str):
        raise ValueError("Invalid Graph timestamp")
    result=datetime.fromisoformat(value.replace("Z","+00:00"))
    return result if result.tzinfo else result.replace(tzinfo=timezone.utc)


def read_user(session,headers,user_id):
    response=session.get(f"{GRAPH}/users/{user_id}",params={"$select":"id,userType,signInSessionsValidFromDateTime"},
                         headers=headers,timeout=(3,10),allow_redirects=False)
    if response.status_code!=200:
        raise ValueError("Entra user state unavailable")
    result=response.json()
    if result.get("id")!=user_id or result.get("userType")!="Member":
        raise ValueError("Entra target is not the approved member account")
    return timestamp(result.get("signInSessionsValidFromDateTime"))


def perform(job,flow,original=None):
    policy=flow.policy
    tenant=policy.get("tenant")
    user_id=policy.get("subject_id")
    if (not allowed(tenant,user_id) or policy.get("provider")!="entra" or policy.get("approval")!="ciso"
            or policy.get("mode")!="live" or policy.get("actions")!=["revoke_sessions"]
            or job.body.get("policy")!=policy or not job.body.get("approved_by")
            or job.body.get("approved_by")=="automation"):
        return "failed","Entra policy or allowlist changed"
    reservation_token=original.token if job.kind=="recover" and original else job.token
    with SessionLocal() as db:
        reservation=db.get(Dispatch,reservation_token)
    if job.kind=="recover":
        if (not original or original.state!="completed" or not original.receipt or not reservation
                or original.body.get("policy",{}).get("subject_id")!=user_id
                or reservation.tenant!=tenant or reservation.user_id!=user_id):
            return "failed","Missing verified Entra session revocation"
        return "completed","Sessions stay revoked; the user must sign in again"
    if job.kind!="contain":
        return "failed","Unsupported Entra operation"
    new_reservation=False
    if reservation:
        if (reservation.case_id!=flow.id or reservation.tenant!=tenant or reservation.user_id!=user_id
                or reservation.reviewer!=job.body["approved_by"]):
            return "failed","Entra dispatch reservation does not match the approved request"
    else:
        session=requests.Session()
        session.trust_env=False
        headers={"Authorization":"Bearer "+access_token(tenant,session)}
        baseline=read_user(session,headers,user_id)
        if baseline and baseline>datetime.now(timezone.utc)+timedelta(minutes=1):
            return "failed","Entra session timestamp is in the future"
        if not reserve(job,flow,user_id,baseline):
            return "failed","Reconcile the reserved Entra request before retrying"
        new_reservation=True
        with SessionLocal() as db:
            reservation=db.get(Dispatch,job.token)
    # A reservation without a durable Graph acknowledgement is ambiguous. Never resend or infer
    # success from a timestamp that another administrator or process could have changed.
    if new_reservation:
        try:
            response=session.post(f"{GRAPH}/users/{user_id}/revokeSignInSessions",headers=headers,
                                  timeout=(3,10),allow_redirects=False)
        except requests.RequestException:
            return "failed","Unconfirmed Entra submission; reconcile before any new action"
        if response.status_code!=200 or response.json().get("value") is not True:
            return "failed","Entra did not confirm session revocation"
        record_acceptance(job.token)
    elif not was_accepted(job.token):
        return "failed","Entra submission outcome is ambiguous; reconcile audit evidence before a new action"
    else:
        session=requests.Session()
        session.trust_env=False
        headers={"Authorization":"Bearer "+access_token(tenant,session)}
    current=read_user(session,headers,user_id)
    completed=bool(current and current>=reservation.requested-timedelta(seconds=5)
                   and (reservation.baseline is None or current>reservation.baseline))
    if completed:
        return "completed",current.isoformat()
    if job.attempts>=20:
        return "failed","Entra reconciliation window elapsed; do not replay the request"
    job.due=datetime.now(timezone.utc).replace(tzinfo=None)+timedelta(seconds=30)
    return "queued","Waiting for Entra session timestamp confirmation"
