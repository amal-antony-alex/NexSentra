"""Run inside the staging API container. Local ephemeral CA, real TLS and real PostgreSQL."""
import asyncio
from datetime import datetime,timedelta,timezone
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from app import syslog_tls as syslog
from app.settings import settings


def cert(name,issuer=None):
    key=ec.generate_private_key(ec.SECP256R1())
    subject=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,name)])
    now=datetime.now(timezone.utc)
    ca,signer=(issuer[0].subject,issuer[1]) if issuer else (subject,key)
    built=(x509.CertificateBuilder().subject_name(subject).issuer_name(ca).public_key(key.public_key())
           .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
           .not_valid_after(now+timedelta(hours=1))
           .add_extension(x509.BasicConstraints(ca=not issuer,path_length=None),critical=True)
           .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
                key_encipherment=False,data_encipherment=False,key_agreement=False,
                key_cert_sign=not issuer,crl_sign=not issuer,encipher_only=None,decipher_only=None),critical=True)
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]),critical=False)
           .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),critical=False))
    return built.sign(signer,hashes.SHA256()),key


def write(folder,name,pair):
    certificate,key=pair
    (folder/(name+".crt")).write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (folder/(name+".key")).write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))


async def exercise(folder):
    credentials={role:secret for _,role,secret in settings.api_keys}
    token=credentials["cef_collector"]
    headers={"Authorization":"Bearer "+token}
    assert requests.get(syslog.API,headers=headers,timeout=5).status_code==403
    assert requests.post(syslog.API,headers=headers,json={"source":"m365","records":[{}]},timeout=5).status_code==403
    assert requests.post(syslog.API.replace("/events","/telemetry"),headers=headers,json={},timeout=5).status_code==403
    ca=cert("test authority")
    for name in ["server","allowed","other"]:
        write(folder,name,cert(name+".example",ca))
    (folder/"clients.crt").write_bytes(ca[0].public_bytes(serialization.Encoding.PEM))
    path=folder/"spool.sqlite"
    q=syslog.Queue(path,4)
    receiver=syslog.Receiver(q,{"allowed.example"})
    server=await asyncio.start_server(receiver.handle,"127.0.0.1",0,ssl=syslog.tls_context(folder),limit=128)
    marker=uuid4().hex
    frame=('<14>1 2026-01-01T00:00:00Z spoofed vendor - - [test@123 a="b"] '
           'CEF:0|Lab|Gateway|1|fw-deny|Test é|4|act=deny src=192.0.2.77 suser='+marker).encode()
    wire=str(len(frame)).encode()+b" "+frame
    async def emit(client,data):
        tls=ssl.create_default_context(cafile=str(folder/"clients.crt"))
        if client:
            tls.load_cert_chain(folder/(client+".crt"),folder/(client+".key"))
        try:
            reader,writer=await asyncio.open_connection("127.0.0.1",server.sockets[0].getsockname()[1],
                                                       ssl=tls,server_hostname="server.example")
            writer.write(data)
            await writer.drain()
            await asyncio.sleep(.1)
            writer.close()
            await writer.wait_closed()
        except (ssl.SSLError,ConnectionError):
            if client=="allowed":
                raise
        await asyncio.sleep(.1)
    async with server:
        await emit(None,wire)
        await emit("other",wire)
        assert q.db.execute("SELECT count(*) FROM spool").fetchone()[0]==0
        await emit("allowed",wire+wire)
        assert q.db.execute("SELECT count(*) FROM spool").fetchone()[0]==1
    with patch("app.syslog_tls.requests.post",side_effect=requests.ConnectionError):
        try:
            await q.forward(token)
        except requests.ConnectionError:
            pass
        else:
            raise AssertionError("Expected outage")
    q.db.close()
    recovered=syslog.Queue(path)
    assert await recovered.forward(token)
    recovered.add(syslog.parse(frame,"allowed.example"))
    assert await recovered.forward(token)
    assert not await recovered.forward(token)
    receipt=requests.get(syslog.API,params={"entity":marker},
        headers={"Authorization":"Bearer "+credentials["viewer"]},timeout=5).json()
    assert len(receipt["rows"])==1
    row=receipt["rows"][0]
    assert row["scope"]=="allowed.example" and row["outcome"]=="blocked"
    recovered.add({"id":"bad","device":"allowed.example"})
    assert await recovered.forward(token)
    assert recovered.db.execute("SELECT error FROM spool").fetchone()[0]==422
    recovered.db.close()


with TemporaryDirectory() as tmp:
    asyncio.run(exercise(Path(tmp)))
print("CEF mutual TLS, denied clients, certificate identity, disk recovery, duplicate receipt and quarantine passed")
