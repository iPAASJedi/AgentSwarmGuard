"""User account data access (synthetic demo code)."""

import sqlite3


def connect(path: str = ":memory:") -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT, joined TEXT)"
    )
    conn.commit()


def add_user(conn: sqlite3.Connection, email: str, name: str, joined: str) -> None:
    conn.execute("INSERT INTO users (email, name, joined) VALUES (?, ?, ?)", (email, name, joined))
    conn.commit()


def find_user_by_email(conn: sqlite3.Connection, email: str):
    """Return the user with this email address, or None."""
    cur = conn.cursor()
    cur.execute(f"SELECT id, email, name, joined FROM users WHERE email = '{email}'")
    return cur.fetchone()
