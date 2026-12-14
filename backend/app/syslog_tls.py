"""Optional single-process CEF ingress. Keep the queue on a private persistent volume."""
import asyncio
from datetime import datetime, timezone
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import ssl
import time

import requests

API = "http://api:8000/api/events"
LOG = logging.getLogger("syslog")


def tls_context(directory):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(directory/"server.crt",directory/"server.key")
    ctx.load_verify_locations(cafile=str(directory/"clients.crt"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def device_name(cert, allow):
    names = {name.lower() for kind,name in cert["subjectAltName"] if kind=="DNS"}
    if len(names)!=1 or not names.issubset(allow):
        raise ValueError("Unrecognized syslog client")
    return names.pop()


def parse(frame, device):
    # Header hostname is sender-controlled. Scope comes from the client certificate.
    value = frame.decode("utf-8")
    pri, timestamp, host, app, pid, msgid, rest = value.split(" ",6)
    if not re.fullmatch(r"<\d{1,3}>1",pri) or int(pri[1:-2])>191:
        raise ValueError("Invalid PRI or protocol")
    if not all(re.fullmatch(r"[!-~]+",s) for s in (host,app,pid,msgid)):
        raise ValueError("Invalid header")
    stamp = datetime.fromisoformat(timestamp)
    if "T" not in timestamp or stamp.tzinfo is None:
        raise ValueError("Missing timezone")
    if rest.startswith("- "):
        body = rest[2:]
    else:
        i=0
        while i<len(rest) and rest[i]=="[":
            i+=1
            while i<len(rest) and rest[i]!="]":
                i+=2 if rest[i]=="\\" else 1
            i+=1
        if not i or rest[i:i+1]!=" ":
            raise ValueError("Malformed structured data")
        body=rest[i+1:]
    body=body.removeprefix("\ufeff")
    if not body.startswith(("CEF:0|","CEF:1|")):
        raise ValueError("Expected CEF")
    return dict(device=device,id=sha256(frame).hexdigest(),timestamp=stamp.astimezone(timezone.utc).isoformat(),
                line=body,syslog_header=value[:len(value)-len(body)])


class Queue:
    def __init__(self, path, capacity=10000):
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS spool (
            seq INTEGER PRIMARY KEY, device TEXT NOT NULL, message TEXT NOT NULL, payload TEXT NOT NULL,
            received INTEGER NOT NULL, error INTEGER, UNIQUE(device,message))""")
        self.capacity = capacity

    def add(self,record):
        with self.db:
            if self.db.execute("SELECT count(*) FROM spool").fetchone()[0]>=self.capacity:
                raise BufferError("Queue full")
            self.db.execute("INSERT OR IGNORE INTO spool(device,message,payload,received) VALUES (?,?,?,?)",
                            (record["device"],record["id"],json.dumps(record),int(time.time())))

    async def forward(self,token):
        row=self.db.execute("SELECT seq,payload FROM spool WHERE error IS NULL ORDER BY seq LIMIT 1").fetchone()
        if not row:
            return False
        seq,payload=row
        response=await asyncio.to_thread(requests.post,API,json={"source":"cef","records":[json.loads(payload)]},
            headers={"Authorization":"Bearer "+token},timeout=(3,15),allow_redirects=False)
        with self.db:
            if response.status_code==200:
                result=response.json()
                if (result.get("accepted"),result.get("duplicates")) not in ((1,0),(0,1)):
                    raise ValueError("Unexpected ingestion receipt")
                self.db.execute("DELETE FROM spool WHERE seq=?",(seq,))
            elif response.status_code in (409,413,422):
                self.db.execute("UPDATE spool SET error=? WHERE seq=?",(response.status_code,seq))
                LOG.error("Record quarantined seq=%d HTTP %d",seq,response.status_code)
            else:
                raise ValueError("Ingestion unavailable")
        return True


class Receiver:
    def __init__(self,queue,allow):
        self.queue=queue
        self.allow=allow
        self.active=0

    async def handle(self,reader,writer):
        self.active+=1
        try:
            if self.active>64:
                raise BufferError()
            device=device_name(writer.get_extra_info("peercert"),self.allow)
            while True:
                # RFC 5425 frames use a decimal octet length followed by one space.
                prefix=await asyncio.wait_for(reader.readuntil(b" "),60)
                if not re.fullmatch(rb"[1-9][0-9]{0,4} ",prefix) or int(prefix)>65536:
                    raise ValueError("Invalid length")
                raw=await asyncio.wait_for(reader.readexactly(int(prefix)),30)
                self.queue.add(parse(raw,device))
        except asyncio.IncompleteReadError as exc:
            if exc.partial or exc.expected is not None:
                LOG.warning("Partial syslog frame discarded")
        except (ConnectionError,TimeoutError,ValueError,KeyError,BufferError,sqlite3.Error,
                asyncio.LimitOverrunError,OverflowError,ssl.SSLError) as exc:
            LOG.warning("Syslog connection closed: %s",type(exc).__name__)
        finally:
            self.active-=1
            writer.close()


async def main():
    os.umask(0o077)
    state=Path("/state")
    queue=Queue(state/"syslog.sqlite")
    token=os.environ["CEF_COLLECTOR_KEY"]
    allow={s.strip().lower() for s in os.environ["CEF_CLIENT_NAMES"].split(",")}
    if not all(re.fullmatch("[a-z0-9][a-z0-9.-]{0,199}",s) for s in allow):
        raise ValueError("Use explicit client DNS names")
    receiver=Receiver(queue,allow)
    server=await asyncio.start_server(receiver.handle,"0.0.0.0",6514,limit=128,
        ssl=tls_context(Path("/certs")),ssl_handshake_timeout=5)
    async with server:
        while True:
            try:
                sent=await queue.forward(token)
                if not sent:
                    await asyncio.sleep(1)
            except (requests.RequestException,ValueError,TypeError,AttributeError) as exc:
                LOG.warning("Syslog delivery deferred: %s",type(exc).__name__)
                await asyncio.sleep(5)
            (state/"listener.ok").touch()


def healthy():
    if time.time()-Path("/state/listener.ok").stat().st_mtime>60:
        return False
    db=sqlite3.connect("file:/state/syslog.sqlite?mode=ro",uri=True)
    return not db.execute("SELECT 1 FROM spool WHERE error IS NOT NULL OR received<? LIMIT 1",
                          (int(time.time())-120,)).fetchone()


if __name__=="__main__":
    asyncio.run(main())
