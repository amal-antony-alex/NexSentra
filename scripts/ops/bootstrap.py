"""Generate private, installation-specific Docker settings once."""
from pathlib import Path
from secrets import token_hex
import os
import argparse

parser=argparse.ArgumentParser()
parser.add_argument("--lab",action="store_true")
args=parser.parse_args()
target=".lab.env" if args.lab else ".env"
collectors={"cef_collector":"local-cef","m365_collector":"m365-00000000-0000-4000-8000-000000000001"} if args.lab else {}
if args.lab and os.path.isfile(target):
    lab=Path(target)
    lines=lab.read_text().splitlines()
    if not any(entry.startswith("WAZUH_SIGNING_SECRET=") for entry in lines):
        lines.append("WAZUH_SIGNING_SECRET="+token_hex(32))
        lab.write_text("\n".join(lines)+"\n")
    missing={role:name for role,name in collectors.items() if not any(":"+role+":" in entry for entry in lines)}
    if missing:
        for index,entry in enumerate(lines):
            if entry.startswith("NEXSENTRA_API_KEYS="):
                for role,name in missing.items():
                    lines[index]+=f",{name}:{role}:"+token_hex(32)
                tmp=lab.with_suffix(".pending.env")
                with tmp.open("x") as out:
                    os.chmod(tmp,0o600)
                    out.write("\n".join(lines)+"\n")
                tmp.replace(lab)
                break
    raise SystemExit(0)

roles = "admin ciso analyst viewer automation operator owner contributor monitor".split()
roles.extend(collectors)
with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
    print("WAZUH_SIGNING_SECRET=" + token_hex(32), file=f)
    print("REPLICATION_PASSWORD=" + token_hex(32), file=f)
    print("RUNTIME_PASSWORD=" + token_hex(32), file=f)
    print("POSTGRES_PASSWORD=" + token_hex(32), file=f)
    print("NEXSENTRA_API_KEYS=" + ",".join(f"{collectors.get(role, 'local-'+role)}:{role}:{token_hex(32)}" for role in roles), file=f)
print(f"Created {target}. Use the local-admin secret from this file to sign in.")
