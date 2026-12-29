from pathlib import Path

import psycopg
from psycopg import sql

from backend.app.core.config import settings

SCHEMA_FILE = Path(__file__).with_name("schema.sql")
APP_ROLE = "ledger_app"
TABLES = ("audit_receipts", "audit_batches", "used_requests", "revoked_delegations", "agent_memories")


def main() -> None:
    if not settings.DATABASE_ADMIN_URL or not settings.LEDGER_APP_PASSWORD:
        raise SystemExit("DATABASE_ADMIN_URL and LEDGER_APP_PASSWORD must be set in .env")

    role = sql.Identifier(APP_ROLE)
    with psycopg.connect(settings.DATABASE_ADMIN_URL, autocommit=True, connect_timeout=5) as conn:
        conn.execute(SCHEMA_FILE.read_text(encoding="utf-8"))

        exists = conn.execute(
            "SELECT 1 FROM pg_roles WHERE rolname = %s", (APP_ROLE,)
        ).fetchone()
        verb = "ALTER" if exists else "CREATE"
        conn.execute(
            sql.SQL("{} ROLE {} LOGIN PASSWORD {}").format(
                sql.SQL(verb), role, sql.Literal(settings.LEDGER_APP_PASSWORD)
            )
        )

        conn.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(role))
        for table in TABLES:
            name = sql.Identifier(table)
            conn.execute(sql.SQL("REVOKE ALL ON {} FROM {}").format(name, role))
            conn.execute(sql.SQL("GRANT SELECT, INSERT ON {} TO {}").format(name, role))
            conn.execute(sql.SQL("REVOKE ALL ON users FROM {}").format(role))
            conn.execute(sql.SQL("GRANT SELECT ON users TO {}").format(role))

    print("Database initialised.")


if __name__ == "__main__":
    main()