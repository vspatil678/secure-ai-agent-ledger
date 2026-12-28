# Authentication

## Login and request sequence

1. [../backend/app/api/routes/auth.py](../backend/app/api/routes/auth.py)
   receives credentials and uses [ratelimit.py](ratelimit.py),
   [users.py](users.py), and [passwords.py](passwords.py).
2. A successful login is audited and [tokens.py](tokens.py) issues a
   short-lived bearer token.
3. [deps.py](deps.py) checks the token, reloads the user and role, and enforces
   viewer, operator, or admin access on protected routes.

[create_user.py](create_user.py) is an administrative CLI that creates,
updates, or disables PostgreSQL users. See the [installation guide](../README.md#4-start-postgresql-and-create-an-account).
The in-memory user store is separate and is not populated by this CLI.
