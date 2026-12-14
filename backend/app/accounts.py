"""Optional password accounts for the same-origin console."""
import hashlib
import hmac
import logging
import secrets
import time
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import text, Boolean, Column, String, BigInteger

from app.database.database import Base, SessionLocal
from app import identity

router = APIRouter()
logger = logging.getLogger("nexsentra.accounts")
COOKIE = "nexsentra_local"
LOCAL = "password-v1"


class Account(Base):
    __tablename__ = "console_accounts"
    username = Column(String(64), primary_key=True)
    role = Column(String(16), nullable=False)
    verifier = Column(String(180), nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    last_login = Column(BigInteger)


def encode(password, salt):
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 600000)
    return salt + ":" + key.hex()


def principal(handle):
    if not handle or identity.provider.required == "true":
        return None
    with SessionLocal() as db:
        identity.scope(db, handle=handle)
        session = db.get(identity.LoginSession, identity.digest(handle))
        if session and session.config == LOCAL and session.expires > time.time():
            identity.scope(db, account=session.actor)
            user = db.get(Account, session.actor)
            if user and user.enabled and user.role == session.role:
                return user.username, user.role
    return None


def check_origin(request):
    if (not identity.provider.origin or request.headers.get("origin") != identity.provider.origin
            or request.headers.get("x-nexsentra") != "console"):
        raise HTTPException(403, "Use the configured console address")


class Credentials(BaseModel):
    username: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    password: SecretStr = Field(min_length=1, max_length=256)


@router.post("/auth/password")
def login(body: Credentials, request: Request, response: Response):
    check_origin(request)
    if identity.provider.required == "true":
        raise HTTPException(403, "Single sign-on required")
    now = int(time.time())
    handle = secrets.token_urlsafe(48)
    with SessionLocal.begin() as db:
        identity.scope(db, handle=request.cookies.get(COOKIE), new_handle=handle, account=body.username)
        user = db.get(Account, body.username, with_for_update=True)
        stored = user.verifier if user else "00"*16 + ":" + "00"*32
        candidate = encode(body.password.get_secret_value(), stored.split(":")[0])
        if not hmac.compare_digest(candidate, stored) or not user or not user.enabled:
            raise HTTPException(401, "Invalid username or password")
        user.last_login = now
        session = identity.LoginSession
        db.query(session).filter((session.expires <= now) | (session.handle ==
            identity.digest(request.cookies.get(COOKIE, "")))).delete(synchronize_session=False)
        db.add(session(handle=identity.digest(handle), actor=user.username,
                       role=user.role, expires=now+900, config=LOCAL))
    response.set_cookie(COOKIE, handle, max_age=900, httponly=True, samesite="strict",
                        secure=identity.provider.origin.startswith("https://"))
    response.delete_cookie(identity.SESSION, secure=True, httponly=True)
    return {"ok": True}


def admin(request):
    if request.state.role != "admin":
        raise HTTPException(403, "Administrator access required")


@router.get("/admin/accounts")
def list_accounts(request: Request):
    admin(request)
    with SessionLocal() as db:
        identity.scope(db, admin=True)
        session = identity.LoginSession
        return [dict(username=u.username, role=u.role, enabled=u.enabled, last_login=u.last_login,
                     sessions=db.query(session).filter(session.config == LOCAL,
                         session.actor == u.username, session.expires > time.time()).count())
                for u in db.query(Account).order_by(Account.username)]


class Change(BaseModel):
    action: Literal["enable", "disable", "revoke"]


@router.post("/admin/accounts/{username}")
def change(username: str, body: Change, request: Request):
    admin(request)
    with SessionLocal.begin() as db:
        identity.scope(db, admin=True)
        user = db.get(Account, username, with_for_update=True)
        if not user or user.role != "analyst":
            raise HTTPException(403, "Only analyst accounts can be managed here")
        if body.action != "revoke":
            user.enabled = body.action == "enable"
        if body.action != "enable":
            db.query(identity.LoginSession).filter_by(config=LOCAL, actor=username).delete()
        if db.get_bind().dialect.name == "postgresql":
            db.execute(text("""INSERT INTO account_audit(actor,action,subject,request_id)
                VALUES (:actor,:action,:subject,:request_id)"""),
                dict(actor=request.state.actor, action=body.action, subject=username, request_id=request.state.request_id))
    logger.info("administrator=%s action=%s analyst=%s", request.state.actor, body.action, username)
    return {"ok": True}
