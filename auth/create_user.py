import argparse
import getpass

import psycopg

from auth.passwords import MIN_PASSWORD_LENGTH, hash_password
from auth.users import ROLES, USERNAME_RE
from backend.app.core.config import settings

# run by an administrator. It uses the admin database URL, which the API never sees.
def main() -> None:
    parser = argparse.ArgumentParser(description="Create, update or disable a ledger user")
    parser.add_argument("--username", required=True)
    parser.add_argument("--role", choices=ROLES, help="required unless --disable")
    parser.add_argument("--disable", action="store_true", help="disable the account")
    args = parser.parse_args()

    if not settings.DATABASE_ADMIN_URL:
        raise SystemExit("DATABASE_ADMIN_URL must be set in .env")
    username = args.username.strip().lower()
    if not USERNAME_RE.match(username):
        raise SystemExit("Username: 3-64 chars of a-z, 0-9, '.', '_' or '-', starting with a letter or digit")

    with psycopg.connect(settings.DATABASE_ADMIN_URL, connect_timeout=5) as conn:
        if args.disable:
            cur = conn.execute(
                "UPDATE users SET disabled = TRUE, updated_at = now() WHERE username = %s", (username,)
            )
            if cur.rowcount != 1:
                raise SystemExit("No such user")
            print(f"Disabled {username}.")
            return

        if not args.role:
            raise SystemExit("--role is required")
        password = getpass.getpass(f"Password for {username} (min {MIN_PASSWORD_LENGTH} chars): ")
        if password != getpass.getpass("Repeat password: "):
            raise SystemExit("Passwords do not match")
        try:
            hashed = hash_password(password)
        except ValueError as exc:
            raise SystemExit(str(exc)) from None

        conn.execute(
            "INSERT INTO users (username, role, password_hash) VALUES (%s, %s, %s) "
            "ON CONFLICT (username) DO UPDATE SET role = EXCLUDED.role, "
            "password_hash = EXCLUDED.password_hash, disabled = FALSE, updated_at = now()",
            (username, args.role, hashed),
        )
    print(f"Saved {username} with role {args.role}.")


if __name__ == "__main__":
    main()