from typing import Callable

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

CONNECT_TIMEOUT_SECONDS = 5


def _connect(dsn: str):
    return psycopg.connect(dsn, connect_timeout=CONNECT_TIMEOUT_SECONDS)


class PostgresChainStore:
    """Per-workflow ordered records. Appends are serialised per workflow by an advisory lock."""

    def __init__(self, dsn: str, table: str, order_col: str, lock_prefix: str):
        self._dsn = dsn
        self._table = sql.Identifier(table)
        self._order_col = sql.Identifier(order_col)
        self._order_name = order_col
        self._lock_prefix = lock_prefix

    def append(self, workflow_id: str, build: Callable[[dict | None], dict | None]) -> dict | None:
        with _connect(self._dsn) as conn:
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                (self._lock_prefix + workflow_id,),
            )
            row = conn.execute(
                sql.SQL(
                    "SELECT record FROM {} WHERE workflow_id = %s ORDER BY {} DESC LIMIT 1"
                ).format(self._table, self._order_col),
                (workflow_id,),
            ).fetchone()

            record = build(row[0] if row else None)
            if record is None:
                return None

            conn.execute(
                sql.SQL("INSERT INTO {} (workflow_id, {}, record) VALUES (%s, %s, %s)").format(
                    self._table, self._order_col
                ),
                (workflow_id, record[self._order_name], Jsonb(record)),
            )
            return record

    def list_workflow(self, workflow_id: str) -> list[dict]:
        with _connect(self._dsn) as conn:
            rows = conn.execute(
                sql.SQL("SELECT record FROM {} WHERE workflow_id = %s ORDER BY {}").format(
                    self._table, self._order_col
                ),
                (workflow_id,),
            ).fetchall()
        return [row[0] for row in rows]

    def workflow_activity(self, since):
        with _connect(self._dsn) as conn:
            rows = conn.execute(
                sql.SQL(
                    "SELECT workflow_id, max(created_at) FROM {} "
                    "GROUP BY workflow_id HAVING max(created_at) >= %s"
                ).format(self._table),
                (since,),
            ).fetchall()
        return [(row[0], row[1]) for row in rows]


def new_receipt_store(dsn: str) -> PostgresChainStore:
    return PostgresChainStore(dsn, "audit_receipts", "sequence_no", "receipt:")


def new_batch_store(dsn: str) -> PostgresChainStore:
    return PostgresChainStore(dsn, "audit_batches", "batch_no", "batch:")

class PostgresRevocationStore:
    def __init__(self, dsn: str):
        self._dsn = dsn

    def revoke(self, delegation_id: str) -> None:
        with _connect(self._dsn) as conn:
            conn.execute(
                "INSERT INTO revoked_delegations (delegation_id) VALUES (%s) "
                "ON CONFLICT DO NOTHING",
                (delegation_id,),
            )

    def is_revoked(self, delegation_id: str) -> bool:
        with _connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT 1 FROM revoked_delegations WHERE delegation_id = %s",
                (delegation_id,),
            ).fetchone()
        return row is not None


class PostgresSeenStore:
    def __init__(self, dsn: str):
        self._dsn = dsn

    def mark_seen(self, key: tuple[str, str]) -> bool:
        with _connect(self._dsn) as conn:
            cur = conn.execute(
                "INSERT INTO used_requests (delegation_id, request_id) VALUES (%s, %s) "
                "ON CONFLICT DO NOTHING",
                key,
            )
            return cur.rowcount == 1