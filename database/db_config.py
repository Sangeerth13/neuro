import sqlite3
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ids.readiness import readiness
import os

# Path to the SQLite database file
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "neuroshield.db")

def get_connection():
    """Returns a new SQLite connection with row factory enabled."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # allows dict-like row access
    conn.execute("PRAGMA journal_mode=WAL")  # better concurrent read/write
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

def init_db():
    """Creates all tables if they don't already exist."""
    schema_path = os.path.join(BASE_DIR, "schema.sql")
    conn = get_connection()
    with open(schema_path, "r") as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()
    print(f"[DB] Database initialized at: {DB_PATH}")
    readiness.mark_ready("db")

if __name__ == "__main__":
    init_db()
