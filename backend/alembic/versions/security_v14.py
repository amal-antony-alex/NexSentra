"""Scope runtime access to console identities and sessions."""
from alembic import op

revision = "security_v14"
down_revision = "accounts_v13"


def upgrade():
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE console_accounts ENABLE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY account_scope ON console_accounts USING (
        username = current_setting('nexsentra.account', true)
        OR current_setting('nexsentra.account_admin', true) = 'yes'
    )""")
    op.execute("ALTER TABLE login_sessions ENABLE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY session_scope ON login_sessions USING (
        handle = current_setting('nexsentra.session', true)
        OR expires <= extract(epoch from now())
        OR (config = 'password-v1' AND current_setting('nexsentra.account_admin', true) = 'yes')
    ) WITH CHECK (handle = current_setting('nexsentra.new_session', true))""")
    op.execute("""CREATE TABLE account_audit (
        id bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(),
        actor varchar(100) NOT NULL, action varchar(24) NOT NULL,
        subject varchar(64) NOT NULL, request_id varchar(100) NOT NULL)""")
    op.execute("CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON account_audit FOR EACH STATEMENT EXECUTE FUNCTION prevent_change()")


def downgrade():
    raise RuntimeError("Restore a snapshot to preserve access history")
