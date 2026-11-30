import os
import sqlite3
from pathlib import Path

DATABASE_PATH = os.getenv("DATABASE_PATH", str(Path(__file__).parent.parent / "db.sqlite3"))

EXPECTED_RECORD_COUNT = 500

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL
);
"""


def get_connection() -> sqlite3.Connection:
    # Read at call time so tests and scripts can point DATABASE_PATH elsewhere.
    conn = sqlite3.connect(os.getenv("DATABASE_PATH", DATABASE_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()


def init_db():
    conn = get_connection()
    conn.executescript(SCHEMA_SQL)
    conn.close()
