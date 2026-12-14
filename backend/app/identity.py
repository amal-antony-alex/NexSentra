"""Optional, single-issuer OIDC login. Only opaque session handles reach the browser."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from urllib.parse import urlsplit, urlencode

import jwt
import requests
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import BigInteger, Column, String, text

from app.database.database import Base, SessionLocal

router = APIRouter(prefix="/auth")
SESSION = "__Host-nexsentra"
LOGIN = "__Host-nexsentra-login"
HUMAN = {"viewer", "analyst", "operator", "owner", "contributor", "admin", "ciso"}


class LoginSession(Base):
    __tablename__ = "login_sessions"
    handle = Column(String(64), primary_key=True)
    actor = Column(String(100), nullable=False)
    role = Column(String(24), nullable=False)
    config = Column(String(64), nullable=False)
    expires = Column(BigInteger, index=True, nullable=False)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Provider:
    def __init__(self):
        self.issuer = os.getenv("OIDC_ISSUER", "")
        self.client = os.getenv("OIDC_CLIENT_ID", "")
        self.secret = os.getenv("OIDC_CLIENT_SECRET", "")
        self.origin = os.getenv("CONSOLE_URL", "").rstrip("/")
        self.required = os.getenv("OIDC_REQUIRED", "false").lower()
        self.roles = json.loads(os.getenv("OIDC_ROLE_MAP") or "{}")
        self.claim = os.getenv("OIDC_ROLE_CLAIM") or "roles"
        self.amr = os.getenv("OIDC_REQUIRED_AMR", "")
        self.redirect = self.origin + "/api/auth/callback"
        if self.required not in {"true","false"}:
            raise ValueError("Use true or false for OIDC_REQUIRED")
        if not (self.issuer or self.client or self.secret or self.roles or self.required=="true"):
            return
        if not (self.client and self.secret and isinstance(self.roles,dict) and self.roles
                and all(key and value in HUMAN for key,value in self.roles.items())):
            raise ValueError("Missing OIDC settings or invalid role mapping")
        for url in (self.issuer,self.origin):
            parsed = urlsplit(url)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or
                    parsed.query or parsed.fragment or (url==self.origin and parsed.path)):
                raise ValueError("OIDC requires a secure issuer and HTTPS console origin")
        self.config = digest(json.dumps([self.issuer,self.client,self.roles,self.claim,self.amr,self.origin],sort_keys=True))

    def metadata(self):
        doc = get_json(self.issuer.rstrip("/")+"/.well-known/openid-configuration")
        if doc["issuer"] != self.issuer:
            raise ValueError("Issuer mismatch")
        for field in ["authorization_endpoint","token_endpoint","jwks_uri"]:
            url = urlsplit(doc[field])
            if url.scheme != "https" or not url.hostname or url.username is not None or url.fragment:
                raise ValueError("Invalid provider endpoint")
        return doc

    def validate(self, token, keys, nonce):
        header = jwt.get_unverified_header(token)
        candidates = [k for k in keys["keys"] if k.get("kid")==header.get("kid")
                      and k.get("kty")=="RSA" and k.get("use","sig")=="sig" and k.get("alg","RS256")=="RS256"]
        if not header.get("kid") or len(candidates)!=1:
            raise ValueError("Ambiguous issuer key")
        public = jwt.PyJWK.from_dict(candidates[0],algorithm="RS256").key
        claims = jwt.decode(token,public,algorithms=["RS256"],audience=self.client,issuer=self.issuer,
            options={"require":["exp","iat","sub","iss","aud","nonce"],"strict_aud":True})
        if (not claims["sub"] or claims["nonce"]!=nonce or claims.get("azp",self.client)!=self.client
                or int(claims["iat"])<time.time()-300):
            raise ValueError("Invalid login binding")
        if self.amr and (not isinstance(claims.get("amr"),list) or self.amr not in claims["amr"]):
            raise ValueError("Missing authentication method")
        values = claims.get(self.claim)
        if not isinstance(values,list):
            raise ValueError("Expected role array")
        roles = {self.roles[v] for v in values if v in self.roles}
        if len(roles)!=1:
            raise ValueError("Missing or ambiguous role")
        actor = "oidc-" + digest(json.dumps([self.issuer,claims["sub"]]))
        return actor,roles.pop(),min(int(claims["exp"]),int(time.time())+900)


provider = Provider()
FAILURES = (requests.RequestException, jwt.PyJWTError, TypeError, KeyError, ValueError, AttributeError, OverflowError)


def get_json(url):
    response = requests.get(url,timeout=(3,6),allow_redirects=False)
    if response.status_code != 200:
        raise ValueError("Provider unavailable")
    return response.json()


def scope(db, *, handle="", new_handle="", account="", admin=False):
    """Transaction-local context, reset automatically on pool return."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("""
            SELECT set_config('nexsentra.session', :handle, true),
                   set_config('nexsentra.new_session', :new, true),
                   set_config('nexsentra.account', :account, true),
                   set_config('nexsentra.account_admin', :admin, true)
        """), dict(handle=digest(handle) if handle else "", new=digest(new_handle) if new_handle else "",
                   account=account, admin="yes" if admin else "no"))


def principal(handle):
    if not provider.issuer or not handle:
        return None
    with SessionLocal() as db:
        scope(db, handle=handle)
        row = db.get(LoginSession,digest(handle))
        if row and row.config==provider.config and row.expires>time.time():
            return row.actor,row.role
    return None


@router.get("/options")
def options():
    return {"oidc":bool(provider.issuer),"required":provider.required=="true"}


@router.get("/login")
def login():
    if not provider.issuer:
        raise HTTPException(404)
    try:
        endpoint = provider.metadata()["authorization_endpoint"]
    except FAILURES:
        raise HTTPException(503,"Sign-in provider unavailable") from None
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    query = urlencode(dict(client_id=provider.client,scope="openid",response_type="code",
        redirect_uri=provider.redirect,nonce=digest("nonce"+verifier),state=digest("state"+verifier),
        code_challenge=challenge,code_challenge_method="S256"))
    response = RedirectResponse(endpoint+("&" if "?" in endpoint else "?")+query,status_code=303)
    response.set_cookie(LOGIN,verifier,secure=True,httponly=True,samesite="lax",max_age=300)
    return response


@router.get("/callback")
def callback(request:Request,code:str,state:str):
    verifier = request.cookies.get(LOGIN)
    if not provider.issuer or not verifier or not hmac.compare_digest(state.encode(),digest("state"+verifier).encode()):
        raise HTTPException(400,"Expired or invalid login request")
    try:
        doc = provider.metadata()
        response = requests.post(doc["token_endpoint"],data=dict(grant_type="authorization_code",code=code,
            client_id=provider.client,client_secret=provider.secret,redirect_uri=provider.redirect,
            code_verifier=verifier),timeout=(3,6),allow_redirects=False)
        if response.status_code!=200:
            raise ValueError("Code exchange rejected")
        actor,role,expiry = provider.validate(response.json()["id_token"],get_json(doc["jwks_uri"]),digest("nonce"+verifier))
    except FAILURES:
        raise HTTPException(403,"Identity or role could not be verified") from None
    handle = secrets.token_urlsafe(48)
    with SessionLocal.begin() as db:
        scope(db, handle=request.cookies.get(SESSION), new_handle=handle)
        db.query(LoginSession).filter((LoginSession.expires<=int(time.time())) |
            (LoginSession.handle==digest(request.cookies.get(SESSION,"")))).delete(synchronize_session=False)
        db.add(LoginSession(handle=digest(handle),actor=actor,role=role,expires=expiry,config=provider.config))
    result = RedirectResponse(provider.origin+"/",status_code=303)
    from app.accounts import COOKIE
    result.delete_cookie(COOKIE, secure=True, httponly=True)
    result.delete_cookie(LOGIN,secure=True,httponly=True)
    result.set_cookie(SESSION,handle,secure=True,httponly=True,samesite="lax",max_age=max(0,expiry-int(time.time())))
    return result


@router.post("/logout")
def logout(request:Request):
    from app.accounts import COOKIE, LOCAL, check_origin
    local = request.cookies.get(COOKIE)
    if local:
        check_origin(request)
        with SessionLocal.begin() as db:
            scope(db, handle=local)
            db.query(LoginSession).filter_by(handle=digest(local),config=LOCAL).delete()
    handle = request.cookies.get(SESSION)
    if handle:
        if request.headers.get("origin")!=provider.origin:
            raise HTTPException(403)
        with SessionLocal.begin() as db:
            scope(db, handle=handle)
            db.query(LoginSession).filter_by(handle=digest(handle)).delete()
    result=Response(status_code=204)
    result.delete_cookie(COOKIE, httponly=True, samesite="strict", secure=provider.origin.startswith("https://"))
    result.delete_cookie(SESSION,secure=True,httponly=True)
    return result
