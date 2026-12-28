# Storage

1. [factory.py](factory.py) selects memory or PostgreSQL implementations
   according to backend settings.
2. [memory.py](memory.py) provides ephemeral receipt, batch, revocation, and
   replay stores.
3. [postgres.py](postgres.py) provides PostgreSQL-backed implementations.

[../audit/](../audit/README.md) and [../gateway/](../gateway/README.md) use
these stores. Set up the database with
[../database/init_db.py](../database/init_db.py) before selecting PostgreSQL.
In-memory data is process-local and does not survive restart.
