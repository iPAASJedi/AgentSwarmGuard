"""Patient lookup data access (synthetic demo code for ABC Pharma's patient-support app)."""

import sqlite3


def connect(path: str = ":memory:") -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS patients ("
        "id INTEGER PRIMARY KEY, mrn TEXT UNIQUE, name TEXT, dob TEXT)"
    )
    conn.commit()


def add_patient(conn: sqlite3.Connection, mrn: str, name: str, dob: str) -> None:
    conn.execute("INSERT INTO patients (mrn, name, dob) VALUES (?, ?, ?)", (mrn, name, dob))
    conn.commit()


def find_patient_by_mrn(conn: sqlite3.Connection, mrn: str):
    """Return the patient with this medical record number, or None."""
    cur = conn.cursor()
    cur.execute(f"SELECT id, mrn, name, dob FROM patients WHERE mrn = '{mrn}'")
    return cur.fetchone()
