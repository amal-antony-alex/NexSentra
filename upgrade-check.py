"""Exercise a release database upgrade and separately restore its pre-upgrade snapshot."""
import os
import secrets
import subprocess

project = "nexsentra-upgrade-" + secrets.token_hex(8)
environment = {
    "PATH": os.environ["PATH"],
    "POSTGRES_PASSWORD": secrets.token_hex(32),
    "RUNTIME_PASSWORD": secrets.token_hex(32),
    "NEXSENTRA_API_KEYS": "drill:viewer:" + secrets.token_hex(32),
    "NEXSENTRA_IMAGE": "nexsentra:local",
}


def compose(*args, data=None):
    command = ["docker", "compose", "--env-file", "/dev/null", "-p", project,
               "-f", "docker-compose.yml", *args]
    return subprocess.run(command, env=environment, check=True, input=data,
                          stdout=subprocess.PIPE, timeout=150).stdout


def database(*args, data=None):
    return compose("exec", "-T", "db", *args, data=data)


def query(statement, target="nexsentra"):
    return database("psql", "-U", "nexsentra", "-d", target, "-XAt",
                    "-v", "ON_ERROR_STOP=1", "-c", statement).decode().strip()


version = "SELECT version_num FROM alembic_version"
marker = "SELECT detail FROM journal WHERE event='upgrade_test'"
try:
    compose("up", "-d", "--no-build", "--wait", "db")
    compose("run", "--rm", "--no-deps", "-T", "migrate", "python", "-m", "alembic",
            "upgrade", "defender_v6")
    assert query(version) == "defender_v6"
    assert query("SELECT to_regclass('case_findings') IS NULL") == "t"
    query("INSERT INTO journal(actor,event,detail,at) VALUES('lab','upgrade_test','before',now())")
    snapshot = database("pg_dump", "-U", "nexsentra", "-Fc", "nexsentra")
    compose("run", "--rm", "--no-deps", "-T", "migrate")
    assert query(marker) == "before"
    assert query("SELECT to_regclass('provider_events') IS NOT NULL AND "
                 "NOT has_table_privilege('nexsentra_runtime','provider_events','UPDATE')") == "t"
    assert query("SELECT to_regclass('case_findings') IS NOT NULL AND "
                 "to_regclass('worker_pulses') IS NOT NULL") == "t"
    assert query("SELECT to_regclass('entra_dispatches') IS NOT NULL AND "
                 "to_regclass('entra_confirmations') IS NOT NULL AND "
                 "NOT has_table_privilege('nexsentra_runtime','entra_dispatches','UPDATE') AND "
                 "NOT has_table_privilege('nexsentra_runtime','entra_confirmations','UPDATE')") == "t"
    assert query("SELECT has_table_privilege('nexsentra_runtime','case_findings','INSERT') AND "
                 "NOT has_table_privilege('nexsentra_runtime','case_findings','UPDATE')") == "t"
    query("INSERT INTO journal(actor,event,detail,at) VALUES('lab','upgrade_test','after',now())")
    query("CREATE DATABASE rollback_test")
    database("pg_restore", "-U", "nexsentra", "--exit-on-error", "-d", "rollback_test", data=snapshot)
    assert query(version, "rollback_test") == "defender_v6"
    assert query(marker, "rollback_test") == "before"
    assert query("SELECT count(*) FROM journal WHERE event='upgrade_test'") == "2"
    assert query("SELECT to_regclass('case_findings') IS NULL", "rollback_test") == "t"
    print("Schema upgrade, immutable Entra dispatches, runtime grants, journal preservation and separate v6 restore passed")
finally:
    compose("down", "--volumes", "-t", "5")
