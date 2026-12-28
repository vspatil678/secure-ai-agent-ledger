# Database

For PostgreSQL setup, first configure `DATABASE_ADMIN_URL`,
`LEDGER_APP_PASSWORD`, and `DATABASE_URL`; see the
[root installation guide](../README.md#3-configure-the-local-services).

Execution: `python -m database.init_db` -> [init_db.py](init_db.py) loads
[schema.sql](schema.sql), creates or updates the `ledger_app` role, and grants
application permissions -> [../storage/postgres.py](../storage/postgres.py)
and [../auth/users.py](../auth/users.py) use the configured application
connection. This command changes the configured database; use it only where
authorized.
