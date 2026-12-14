"""Isolated lab only. Exercise password login, revocation, disable and audit persistence."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
from urllib.request import Request, urlopen
from urllib.error import HTTPError

if os.environ.get("COMPOSE_PROJECT_NAME") != "nexsentra-lab" or os.environ.get("COMPOSE_ENV_FILES") != ".lab.env":
    raise SystemExit("Requires the disposable lab environment")
def sql(query, data=None):
    return subprocess.check_output(["docker","compose","exec","-T","db","psql","-U","nexsentra",
                                   "-XAt","-v","ON_ERROR_STOP=1","-v","account="+username,
                                   *(["-c",query] if data else [])],input=data or query+";\n",text=True).strip()

users=next(line.split("=",1)[1] for line in Path(".lab.env").read_text().splitlines() if line.startswith("NEXSENTRA_API_KEYS="))
key=next(secret for _,role,secret in (item.split(":",2) for item in users.split(",")) if role=="admin")
username="review_"+secrets.token_hex(8)
password=secrets.token_hex(32)
salt=secrets.token_bytes(16)
verifier=salt.hex()+":"+hashlib.pbkdf2_hmac("sha256",password.encode(),salt,600000).hex()
origin=os.getenv("CONSOLE_URL") or "http://localhost:8080"
def call(path,status,body=None,cookie=None,admin=False,source=origin):
    headers={"Content-Type":"application/json","Origin":source,"X-NexSentra":"console"}
    if cookie:
        headers["Cookie"]=cookie
    if admin:
        headers["Authorization"]="Bearer "+key
    req=Request("http://127.0.0.1:18081/api/"+path,data=json.dumps(body).encode() if body is not None else None,headers=headers)
    try:
        res=urlopen(req,timeout=10)
    except HTTPError as exc:
        res=exc
    with res:
        assert res.status==status,(path,res.status)
        return res.headers.get("set-cookie","").split(";")[0]

sql("COPY console_accounts(username,role,verifier,enabled) FROM STDIN CSV",f"{username},analyst,{verifier},true\n")
credentials={"username":username,"password":password}
manage="admin/accounts/"+username
try:
    call("auth/password",403,credentials,source="https://untrusted.example")
    cookie=call("auth/password",200,credentials)
    assert cookie.startswith("nexsentra_local=")
    call("workspace",200,cookie=cookie)
    call(manage,403,{"action":"disable"},cookie=cookie)
    call(manage,200,{"action":"revoke"},admin=True)
    call("workspace",401,cookie=cookie)
    call(manage,200,{"action":"disable"},admin=True)
    call("auth/password",401,credentials)
    call(manage,200,{"action":"enable"},admin=True)
    assert sql("SELECT count(*) FROM account_audit WHERE subject=:'account'")=="3"
    cookie=call("auth/password",200,credentials)
    call("auth/logout",204,{},cookie=cookie)
    call("workspace",401,cookie=cookie)
    print("Password login, CSRF, role denial, revocation, suspension, audit history and logout passed")
finally:
    sql("DELETE FROM login_sessions WHERE actor=:'account' AND config='password-v1'")
    sql("DELETE FROM console_accounts WHERE username=:'account' AND role='analyst'")
