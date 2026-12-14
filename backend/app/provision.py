"""Run only in the migration container."""
import os
import re
from alembic import command
from alembic.config import Config
from app.database.database import engine

def provision():
    command.upgrade(Config("alembic.ini"), "head")
    password = os.environ["RUNTIME_PASSWORD"]
    if not re.fullmatch("[0-9a-f]{64}", password):
        raise ValueError("Expected a 32-byte hex runtime password")
    with engine.begin() as db:
        run = db.exec_driver_sql
        if not run("SELECT 1 FROM pg_roles WHERE rolname='nexsentra_runtime'").scalar():
            run("CREATE ROLE nexsentra_runtime LOGIN")
        run(f"ALTER ROLE nexsentra_runtime PASSWORD '{password}'")
        run("GRANT USAGE ON SCHEMA public TO nexsentra_runtime")
        run("GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO nexsentra_runtime")
        run("REVOKE ALL ON alembic_version FROM nexsentra_runtime")
        run("REVOKE UPDATE ON journal, evidence, signins, failure_matches, rule_proposals, rule_reviews, reference_entries, reference_editions, defender_dispatches, entra_dispatches, entra_confirmations, case_findings, detectors, detector_rulings, detector_scans, detector_matches, provider_events, signin_assessments FROM nexsentra_runtime")
        run("REVOKE UPDATE ON account_audit FROM nexsentra_runtime")
        run("REVOKE INSERT, UPDATE ON console_accounts FROM nexsentra_runtime")
        run("GRANT UPDATE(enabled, last_login) ON console_accounts TO nexsentra_runtime")
        run("GRANT DELETE ON login_sessions TO nexsentra_runtime")
        run("REVOKE UPDATE ON login_sessions FROM nexsentra_runtime")
        run("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO nexsentra_runtime")

if __name__ == "__main__":
    provision()
