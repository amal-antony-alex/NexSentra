"""Production response headers, unauthenticated access and static-file exposure checks."""
from pathlib import Path
import os
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from app.middleware.security import rate_limit
from app.settings import Settings, settings


def request(path, *, method="GET", headers=None, content=None):
    req = Request("http://127.0.0.1:8000" + path, data=content, headers=headers or {}, method=method)
    try:
        response = urlopen(req, timeout=5)
    except HTTPError as exc:
        response = exc
    return response.status, response.headers

required = {
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}

for path in ("/", "/api/workspace", "/docs", "/.env", "/.git/config",
             "/nexsentra-preupgrade.dump", "/assets/index.js.map"):
    sensitive = path in ("/docs", "/.env", "/.git/config", "/nexsentra-preupgrade.dump", "/assets/index.js.map")
    auth = {"Authorization": "Bearer " + settings.api_keys[0][2]} if sensitive else None
    status, headers = request(path, headers=auth)
    for name, value in required.items():
        assert headers.get(name) == value, (path, name)
    assert headers.get("x-request-id")
    if path == "/api/workspace":
        assert status == 401
        assert headers.get("www-authenticate") == "Bearer"
    if path in ("/docs", "/.env", "/.git/config", "/nexsentra-preupgrade.dump", "/assets/index.js.map"):
        assert status == 404, (path, status)
    if path == "/":
        assert "content-security-policy" in headers

status, headers = request("/api/workspace", headers={"Origin": "https://untrusted.example"})
assert status == 401
assert "access-control-allow-origin" not in headers

for _ in range(58):
    assert request("/api/workspace")[0] == 401
status, headers = request("/api/workspace")
assert status == 429 and int(headers["retry-after"]) > 0
for name, value in required.items():
    assert headers.get(name) == value, (name, headers.get(name))

status, headers = request("/api/telemetry", method="POST", content=b"x" * (1_048_577))
assert status == 413
for name, value in required.items():
    assert headers.get(name) == value, (name, headers.get(name))

assert not list(Path("public").rglob("*.map")), "Production source maps are present"
assert rate_limit(("security-check", "source"), 2, 60) == 0
assert rate_limit(("security-check", "source"), 2, 60) == 0
assert rate_limit(("security-check", "source"), 2, 60) > 0
base_env = {
    "NEXSENTRA_ENV": "production",
    "NEXSENTRA_DATABASE_URL": "postgresql+psycopg://nexsentra_runtime:placeholder@db/nexsentra",
    "NEXSENTRA_API_KEYS": "security-check:viewer:" + "a" * 64,
}
for unsafe_origin in ("*", "http://console.example.org", "https://console.example.org/path"):
    with patch.dict(os.environ, {**base_env, "NEXSENTRA_CORS_ORIGINS": unsafe_origin}):
        try:
            Settings.from_environment()
        except ValueError:
            pass
        else:
            raise AssertionError("Unsafe production CORS origin was accepted")
with patch.dict(os.environ, {**base_env, "NEXSENTRA_CORS_ORIGINS": "https://console.example.org"}):
    assert Settings.from_environment().cors_origins == ("https://console.example.org",)
print("Security headers cover success, auth failure and 404; API auth throttling, CORS, sensitive files and source maps checked")
