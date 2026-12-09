"""Create and manage SentinelX dashboard accounts from an operator terminal."""
import argparse
import getpass
import hashlib
import secrets
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.utils.auth import DB_PATH, _connect, create_user


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="create an account")
    create.add_argument("--role", choices=("admin", "analyst"), default="analyst")
    sub.add_parser("list", help="list usernames and roles")
    disable = sub.add_parser("disable", help="disable an account")
    disable.add_argument("username")
    enable = sub.add_parser("enable", help="enable an account")
    enable.add_argument("username")
    reset = sub.add_parser("reset-password", help="set a new password")
    reset.add_argument("username")
    args = parser.parse_args()

    try:
        if args.command == "create":
            username = input("New username: ").strip()
            password = getpass.getpass("Password (12+ characters): ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                raise ValueError("Passwords do not match.")
            create_user(username, password, args.role)
            print(f"Created {args.role} account '{username}'. Database: {DB_PATH}")
        elif args.command == "list":
            with _connect() as conn:
                for username, role, active in conn.execute(
                    "SELECT username,role,active FROM users ORDER BY username"
                ):
                    print(f"{username}\t{role}\t{'active' if active else 'disabled'}")
        elif args.command in {"disable", "enable"}:
            active = int(args.command == "enable")
            with _connect() as conn:
                cursor = conn.execute(
                    "UPDATE users SET active=? WHERE username=?", (active, args.username)
                )
                if not cursor.rowcount:
                    raise ValueError(f"No such account: {args.username}")
            print(f"{args.username}: {'enabled' if active else 'disabled'}")
        else:
            password = getpass.getpass("New password (12+ characters): ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm or len(password) < 12:
                raise ValueError("Passwords must match and contain at least 12 characters.")
            salt = secrets.token_bytes(16)
            digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
            with _connect() as conn:
                cursor = conn.execute(
                    "UPDATE users SET salt=?,password_hash=? WHERE username=?",
                    (salt, digest, args.username),
                )
                if not cursor.rowcount:
                    raise ValueError(f"No such account: {args.username}")
                conn.execute("DELETE FROM login_attempts WHERE username=?", (args.username,))
            print(f"Password updated for {args.username}.")
    except (ValueError, sqlite3.IntegrityError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
