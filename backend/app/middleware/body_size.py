"""Bound the size of request bodies before framework parsers allocate them."""
import re
import uuid

from starlette.responses import JSONResponse
from app.middleware.security import secure_response


class BodyTooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    def __init__(self, app, max_bytes=1_048_576):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        lengths = [value.decode("ascii", "ignore") for name, value in scope["headers"]
                   if name.lower() == b"content-length"]
        if len(lengths) > 1 or (lengths and not re.fullmatch(r"[0-9]{1,12}", lengths[0])):
            response = JSONResponse(status_code=400, content={"detail":"Invalid Content-Length"})
            await secure_response(response, str(uuid.uuid4()))(scope, receive, send)
            return
        if lengths and int(lengths[0]) > self.max_bytes:
            response = JSONResponse(status_code=413, content={"detail":"Request body exceeds 1 MiB"})
            await secure_response(response, str(uuid.uuid4()))(scope, receive, send)
            return

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise BodyTooLarge()
            return message

        started = False

        async def tracked_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except BodyTooLarge:
            if started:
                return
            response = JSONResponse(status_code=413, content={"detail":"Request body exceeds 1 MiB"})
            await secure_response(response, str(uuid.uuid4()))(scope, receive, send)
