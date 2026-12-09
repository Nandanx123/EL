"""Small, local account store for the Streamlit deployment.

Accounts are provisioned by an operator with scripts/manage_users.py. Passwords
are stored as salted PBKDF2-HMAC-SHA256 hashes; no default account is created.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[2]
DB_PATH = Path(os.environ.get("SENTINELX_USERS_DB", ROOT / "data" / "users.sqlite3"))
ITERATIONS = 310_000
SESSION_SECONDS = 12 * 60 * 60
LOCK_SECONDS = 15 * 60
MAX_FAILURES = 5


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY COLLATE NOCASE,
        salt BLOB NOT NULL, password_hash BLOB NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin', 'analyst')),
        active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS login_attempts (
        username TEXT PRIMARY KEY COLLATE NOCASE,
        failures INTEGER NOT NULL DEFAULT 0, last_failure REAL NOT NULL DEFAULT 0
    )""")
    return conn


def create_user(username: str, password: str, role: str = "analyst") -> None:
    username = username.strip()
    if not 3 <= len(username) <= 64 or any(c.isspace() for c in username):
        raise ValueError("Username must be 3–64 characters with no spaces.")
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters.")
    if role not in {"admin", "analyst"}:
        raise ValueError("Role must be admin or analyst.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    with _connect() as conn:
        conn.execute(
            "INSERT INTO users(username,salt,password_hash,role) VALUES(?,?,?,?)",
            (username, salt, digest, role),
        )


def authenticate(username: str, password: str) -> dict | None:
    username = username.strip()
    attempt_key = username or "<empty>"
    now = time.time()
    with _connect() as conn:
        row = conn.execute(
            "SELECT salt,password_hash,role,active FROM users WHERE username=?",
            (attempt_key,),
        ).fetchone()
        failures = conn.execute(
            "SELECT failures,last_failure FROM login_attempts WHERE username=?",
            (attempt_key,),
        ).fetchone()
        if failures and failures[0] >= MAX_FAILURES and now - failures[1] < LOCK_SECONDS:
            return None
        salt, expected, role, active = row if row else (b"sentinelx-dummy-salt", b"", "", 0)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
        valid = bool(row and active and hmac.compare_digest(actual, expected))
        if valid:
            conn.execute("DELETE FROM login_attempts WHERE username=?", (username,))
            return {"username": username, "role": role, "expires": now + SESSION_SECONDS}
        count = (failures[0] if failures and now - failures[1] < LOCK_SECONDS else 0) + 1
        conn.execute(
            "INSERT INTO login_attempts(username,failures,last_failure) VALUES(?,?,?) "
            "ON CONFLICT(username) DO UPDATE SET failures=excluded.failures,last_failure=excluded.last_failure",
            (attempt_key, count, now),
        )
    return None


def require_login() -> dict | None:
    """Render sign-in if needed and stop the current page until authenticated."""
    user = st.session_state.get("auth_user")
    if user and user.get("expires", 0) > time.time():
        return user
    st.session_state.pop("auth_user", None)
    st.markdown("## SentinelX sign in")
    st.caption("Use the account created by the project administrator.")
    if not DB_PATH.exists():
        st.error("No accounts exist yet. In PowerShell, create the first admin with: `python scripts/manage_users.py create --role admin`")
        st.stop()
    with st.form("sentinelx_login"):
        username = st.text_input("Username", autocomplete="username")
        password = st.text_input("Password", type="password", autocomplete="current-password")
        submitted = st.form_submit_button("Sign in", type="primary", use_container_width=True)
    if submitted:
        user = authenticate(username, password)
        if user:
            st.session_state["auth_user"] = user
            st.rerun()
        st.error("Sign-in failed. Check your credentials or wait 15 minutes after repeated failed attempts.")
    st.stop()


def render_account_sidebar() -> None:
    user = st.session_state.get("auth_user")
    if not user:
        return
    st.sidebar.caption(f"Signed in: **{user['username']}** · {user['role']}")
    if st.sidebar.button("Sign out", use_container_width=True):
        st.session_state.pop("auth_user", None)
        st.rerun()
