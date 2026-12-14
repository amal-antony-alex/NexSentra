"""Create a local console identity on the current Compose installation."""
import argparse
import getpass
import hashlib
import re
import secrets
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("username")
parser.add_argument("role", choices=["admin", "analyst"])
args = parser.parse_args()
if not re.fullmatch("[a-z][a-z0-9_]{0,63}", args.username):
    parser.error("Use a lowercase name with letters, digits and underscores.")
password = getpass.getpass("Password: ")
if not 8 <= len(password) <= 256 or password != getpass.getpass("Confirm password: "):
    parser.error("Passwords must match and contain 8–256 characters.")
salt = secrets.token_bytes(16)
key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
line = f"{args.username},{args.role},{salt.hex()}:{key.hex()},true"
subprocess.run(["docker", "compose", "exec", "-T", "db", "psql", "-U", "nexsentra",
                "-v", "ON_ERROR_STOP=1", "-c",
                "COPY console_accounts(username,role,verifier,enabled) FROM STDIN CSV"],
               input=line+"\n", text=True, check=True)
