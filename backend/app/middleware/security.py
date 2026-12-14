"""API key authorization, request IDs, and access audit logging."""

import os
import hashlib
import hmac
import logging
import re
import time
import uuid
from collections import OrderedDict
from math import ceil
from threading import Lock

from fastapi import Request
from fastapi.responses import JSONResponse

from app.settings import settings
from app import identity, accounts
from starlette.concurrency import run_in_threadpool

logger = logging.getLogger("nexsentra.access")
PUBLIC_PATHS = {"/", "/health", "/ready","/auth/password","/auth/options","/auth/login","/auth/callback","/auth/logout","/integrations/slack/actions"}
PROTECTED_PREFIXES = ("/api", "/alerts", "/incidents", "/playbooks", "/threat-intelligence", "/dashboard", "/integrations")
ADMIN_ACTIONS = {"/approve", "/reject", "/resolve", "/close", "/status"}
_RATE_BUCKETS = OrderedDict()
_RATE_LOCK = Lock()


def rate_limit(key, maximum, window=60):
    """Bound OIDC and failed API authentication attempts per source per process."""
    current = time.monotonic()
    with _RATE_LOCK:
        while _RATE_BUCKETS:
            _, (_, expiry) = next(iter(_RATE_BUCKETS.items()))
            if expiry > current:
                break
            _RATE_BUCKETS.popitem(last=False)
        count, expiry = _RATE_BUCKETS.get(key, (0, current + window))
        if expiry <= current:
            count, expiry = 0, current + window
        if count >= maximum:
            _RATE_BUCKETS.move_to_end(key)
            return max(1, ceil(expiry - current))
        _RATE_BUCKETS[key] = (count + 1, expiry)
        _RATE_BUCKETS.move_to_end(key)
        while len(_RATE_BUCKETS) > 20000:
            _RATE_BUCKETS.popitem(last=False)
    return 0


def secure_response(response, request_id):
    response.headers.update({
        "Cache-Control": "no-store",
        "X-Request-ID": request_id,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    })
    if identity.provider.origin.startswith("https://"):
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if settings.environment == "production":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'self'; object-src 'none'; "
            "frame-ancestors 'none'; form-action 'self'; script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
            "font-src 'self' data:; connect-src 'self'"
        )
    return response


async def security_middleware(request: Request, call_next):
    candidate_id = request.headers.get("X-Request-ID", "")
    request_id = candidate_id if re.fullmatch(r"[A-Za-z0-9._-]{1,100}", candidate_id) else str(uuid.uuid4())
    request.state.request_id = request_id
    request.state.actor = "anonymous"
    request.state.role = "anonymous"
    started = time.perf_counter()

    raw_path = request.url.path
    path = (raw_path[4:] if raw_path.startswith("/api/") else raw_path).rstrip("/") or "/"
    source_ip = request.client.host if request.client else "unknown"
    if path in {"/auth/login", "/auth/callback", "/auth/password"}:
        retry = rate_limit(("oidc", source_ip), 20)
        if retry:
            return secure_response(JSONResponse(status_code=429, content={"detail":"Too many sign-in attempts"},
                headers={"Retry-After":str(retry)}), request_id)
    protected_path = path not in PUBLIC_PATHS and not path.startswith("/assets/") and path not in {"/docs","/openapi.json","/redoc"}
    if protected_path:
        if settings.api_keys or identity.provider.issuer:
            authorization = request.headers.get("Authorization", "")
            supplied = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
            principal = None
            for name, role, secret in settings.api_keys:
                if hmac.compare_digest(supplied.encode(), secret.encode()):
                    if role in ("automation","monitor","cef_collector","m365_collector") or identity.provider.required!="true":
                        principal = (name, role)
            if not authorization:
                principal = await run_in_threadpool(accounts.principal, request.cookies.get(accounts.COOKIE))
                if not principal and identity.provider.issuer:
                    principal = await run_in_threadpool(identity.principal, request.cookies.get(identity.SESSION))
                if principal and request.method not in {"GET","HEAD","OPTIONS"}:
                    if request.headers.get("origin")!=identity.provider.origin or request.headers.get("x-nexsentra")!="console":
                        return secure_response(JSONResponse(status_code=403,content={"detail":"Untrusted browser request"}), request_id)
            if principal is None:
                retry = rate_limit(("auth-failure", source_ip), 60)
                if retry:
                    return secure_response(JSONResponse(status_code=429, content={"detail":"Too many authentication attempts"},
                        headers={"Retry-After":str(retry)}), request_id)
                return secure_response(JSONResponse(
                    status_code=401,
                    content={"detail": "Authentication required", "request_id": request_id},
                    headers={"WWW-Authenticate": "Bearer"},
                ), request_id)
            name, role = principal
            write = request.method not in {"GET","HEAD","OPTIONS"}
            ingest = path in {"/events","/alerts","/integrations/wazuh/webhook","/telemetry","/integrations/entra/signin","/integrations/cloudtrail/signin"}
            governance = (role in ("owner","contributor") and re.fullmatch(r"/reviews/[0-9]+",path)) or (role=="owner" and path in ("/rules","/analytics")) or (
                role=="contributor" and re.fullmatch(r"/(?:rules|analytics)/[0-9]+/reviews",path))
            if ((role=="monitor" and (path!="/monitoring" or request.method!="GET"))
                    or (role in ("cef_collector","m365_collector") and (request.method!="POST" or path!="/events"))
                    or (role=="automation" and not (write and ingest))
                    or (write and role in {"viewer","owner","contributor"} and not governance)
                    or (write and ingest and role=="operator")):
                return secure_response(JSONResponse(status_code=403, content={"detail":"Insufficient privileges"}), request_id)
            sensitive = path.split("/")[1] in {"alerts", "incidents", "cases", "playbooks"}
            if ((not write and sensitive and role not in {"admin","analyst","ciso","operator"})
                    or (path.startswith("/admin/") and role != "admin")
                    or (path.startswith("/reference/") and write and role != "admin")):
                return secure_response(JSONResponse(status_code=403, content={"detail":"Insufficient privileges"}), request_id)
            if role not in {"automation","monitor","cef_collector","m365_collector"}:
                retry = rate_limit(("console", name), 600)
                if retry:
                    return secure_response(JSONResponse(status_code=429, content={"detail":"Request limit exceeded"},
                        headers={"Retry-After":str(retry)}), request_id)
            request.state.actor = name
            request.state.role = role
        else:
            return secure_response(JSONResponse(status_code=503, content={"detail": "API authentication is not configured", "request_id": request_id}), request_id)

    if path == "/integrations/wazuh/webhook":
        secret = os.getenv("WAZUH_SIGNING_SECRET", "")
        if not secret:
            return secure_response(JSONResponse(status_code=503,content={"detail":"Signed intake unavailable"}),request_id)
        if request.headers.get("idempotency-key"):
            return secure_response(JSONResponse(status_code=400,content={"detail":"Use the signed event id"}),request_id)
        if secret:
            stamp = request.headers.get("x-nexsentra-timestamp","")
            signature = request.headers.get("x-nexsentra-signature","")
            if len(secret) < 32:
                return secure_response(JSONResponse(status_code=503,content={"detail":"Invalid signing configuration"}),request_id)
            if not re.fullmatch("[0-9]{10}", stamp) or abs(time.time()-int(stamp)) > 300:
                return secure_response(JSONResponse(status_code=401,content={"detail":"Expired or missing timestamp"}),request_id)
            expected = hmac.new(secret.encode(), stamp.encode()+b"."+await request.body(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected.encode(), signature.encode()):
                return secure_response(JSONResponse(status_code=401,content={"detail":"Invalid signature"}),request_id)
    if request.method in {"POST","PATCH","PUT"} and path.startswith("/reference/"):
        if request.headers.get("content-type","").split(";")[0].strip().lower() != "application/json":
            return secure_response(JSONResponse(status_code=415, content={"detail":"JSON required"}),request_id)
    response = await call_next(request)
    secure_response(response, request_id)
    duration_ms = round((time.perf_counter() - started) * 1000, 2)
    logger.info(
        "request_complete request_id=%s actor=%s role=%s method=%s path=%s status=%s duration_ms=%s",
        request_id, request.state.actor, request.state.role,
        request.method, ascii(request.url.path[:256]), response.status_code, duration_ms,
    )
    return response
