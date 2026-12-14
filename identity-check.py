"""Use a generated signing key and mocked IdP transport against staging PostgreSQL."""
import asyncio
from http.cookies import SimpleCookie
import json
import os
import time
from unittest.mock import patch, Mock
from urllib.parse import urlsplit, parse_qs

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
from fastapi import Request, HTTPException, Response

from app import identity as auth
from app.middleware.security import security_middleware
from app.settings import settings

issuer="https://id.example.test"
origin="https://soc.example.test"
client="test-console"
key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
keys={"keys":[dict(json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())),kid="current")]}
metadata=dict(issuer=issuer,authorization_endpoint=issuer+"/login",token_endpoint=issuer+"/token",jwks_uri=issuer+"/keys")


def request(cookies, method="GET", headers=None):
    entries={"cookie":"; ".join(k+"="+v for k,v in cookies.items()),**(headers or {})}
    return Request({"type":"http","method":method,"scheme":"https","path":"/api/workspace",
        "headers":[(k.encode(),v.encode()) for k,v in entries.items()],"query_string":b""})


def cookie(response,name):
    for header in response.headers.getlist("set-cookie"):
        jar=SimpleCookie(header)
        if name in jar:
            assert jar[name]["secure"] and jar[name]["httponly"] and jar[name]["path"]=="/"
            return jar[name].value
    raise AssertionError("Missing cookie")


async def accept(req):
    assert req.state.role=="analyst" and req.state.actor.startswith("oidc-")
    return Response(status_code=200)


def status(req):
    return asyncio.run(security_middleware(req,accept)).status_code


def signed(claims):
    return jwt.encode(claims,key,algorithm="RS256",headers={"kid":"current"})


with patch.dict(os.environ,OIDC_ISSUER=issuer,OIDC_CLIENT_ID=client,OIDC_CLIENT_SECRET="test",
        OIDC_ROLE_MAP='{"ir":"analyst","lead":"ciso"}',OIDC_REQUIRED="true",
        OIDC_ROLE_CLAIM="roles",OIDC_REQUIRED_AMR="mfa",CONSOLE_URL=origin), patch.object(
        auth,"get_json",side_effect=lambda url:keys if url.endswith("/keys") else metadata), patch.object(
        auth.requests,"post") as exchange, patch.object(auth,"provider",auth.Provider()):
    start=auth.login()
    query=parse_qs(urlsplit(start.headers["location"]).query)
    verifier=cookie(start,auth.LOGIN)
    assert query["code_challenge_method"]==["S256"] and verifier not in start.headers["location"]
    login=request({auth.LOGIN:verifier})
    state=query["state"][0]
    try:
        auth.callback(login,"code","wrong")
    except HTTPException as e:
        assert e.status_code==400
    else:
        raise AssertionError("Missing state check")
    exchange.assert_not_called()
    now=int(time.time())
    claims=dict(iss=issuer,aud=client,sub="test-user",roles=["ir"],amr=["mfa"],nonce=query["nonce"][0],
                iat=now,exp=now+1200)
    exchange.return_value.status_code=200
    for invalid in [dict(iss="other"),dict(aud="other"),dict(exp=now-1),dict(amr=[]),dict(nonce="other"),
                    dict(roles=["lead","ir"]),dict(roles=["unassigned"]),dict(azp="other")]:
        exchange.return_value.json.return_value={"id_token":signed({**claims,**invalid})}
        try:
            auth.callback(login,"code",state)
        except HTTPException as e:
            assert e.status_code==403
        else:
            raise AssertionError("Invalid claims accepted")
    exchange.return_value.json.return_value={"id_token":signed(claims)}
    result=auth.callback(login,"code",state)
    assert exchange.call_args.kwargs["data"]["code_verifier"]==verifier
    browser={auth.SESSION:cookie(result,auth.SESSION)}
    assert status(request(browser))==200
    assert status(request(browser,"POST"))==403
    assert status(request(browser,"POST",{"origin":origin,"x-nexsentra":"console"}))==200
    human=next(secret for _,role,secret in settings.api_keys if role=="admin")
    assert status(request({},"GET",{"authorization":"Bearer "+human}))==401
    auth.logout(request(browser,"POST",{"origin":origin}))
    assert status(request(browser))==401
print("Signed OIDC login, role and MFA checks, origin binding, key restrictions and logout passed")
