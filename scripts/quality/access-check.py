"""Run inside the isolated lab API. No vendor requests or production changes."""
import asyncio
import re
import uuid
import time
import requests
from starlette.requests import Request
from sqlalchemy import text
from app.database.database import SessionLocal
from app.main import app
from app.middleware.security import security_middleware
from app.settings import settings
from app import identity, accounts

assert not app.debug and not app.docs_url and not app.openapi_url
public = {"/health","/ready","/auth/login","/auth/options","/auth/callback","/auth/logout",
          "/auth/password","/integrations/slack/actions"}

async def protected():
    count = 0
    async def unexpected(req):
        raise AssertionError("Unexpected anonymous access: "+req.url.path)
    paths = app.openapi()["paths"]
    # The /api aliases are deliberately hidden from OpenAPI.
    routes = dict(paths)
    routes.update({"/api"+p:methods for p,methods in paths.items()
                   if p not in {"/system","/health","/ready"}})
    for path, methods in routes.items():
        if path.removeprefix("/api") in public:
            continue
        for method in methods:
            count += 1
            request = Request(dict(type="http", method=method.upper(), headers=[],
                                   path=re.sub(r"{[^}]+}", "1", path),query_string=b"",
                                   client=("lab-"+str(count),1234)))
            result = await security_middleware(request, unexpected)
            assert result.status_code == 401, path
    assert count > 80
    print(count, "protected route/method pairs checked for anonymous denial")

asyncio.run(protected())
keys = {role:key for _,role,key in settings.api_keys}
base = "http://127.0.0.1:8000/api"
def send(path,role="analyst",method="GET",**kwargs):
    return requests.request(method,base+path,headers={"Authorization":"Bearer "+keys[role],
        **kwargs.pop("headers",{})},timeout=5,allow_redirects=False,**kwargs)

assert send("/admin/accounts").status_code==403
assert send("/admin/accounts").headers["cache-control"]=="no-store"
assert send("/admin/accounts","admin").status_code==200
for path in ["/cases/1","/alerts/1","/incidents/1/alerts","/incidents/1/report"]:
    assert send(path,"viewer").status_code==403
assert send("/reference/assets","admin","POST",data="{}",headers={"Content-Type":"text/plain"}).status_code==415
assert send("/integrations/wazuh/webhook","automation","POST",json={}).status_code==401
assert send("/auth/password",method="POST",json={"username":"invalid user","password":"redaction-marker"}).status_code==422
assert "redaction-marker" not in send("/auth/password",method="POST",json={"password":"redaction-marker"}).text
print("Admin, evidence, import type, unsigned webhook and validation redaction checks passed")

handle = uuid.uuid4().hex
with SessionLocal() as db:
    assert db.scalar(text("SELECT count(*) FROM pg_tables WHERE schemaname='public' AND rowsecurity AND tablename IN ('console_accounts','login_sessions')")) == 2
    identity.scope(db,new_handle=handle)
    db.add(identity.LoginSession(handle=identity.digest(handle), actor="lab-demo",role="analyst",
                                 config=accounts.LOCAL,expires=int(time.time())+300))
    db.flush()
    assert db.query(identity.LoginSession).filter_by(handle=identity.digest(handle)).count()==0
    identity.scope(db,handle=handle)
    assert db.query(identity.LoginSession).filter_by(handle=identity.digest(handle)).count()==1
    db.rollback()
print("PostgreSQL runtime session isolation and scoped read passed")
