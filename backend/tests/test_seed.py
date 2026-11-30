import sqlite3

import seed
from app.db import EXPECTED_RECORD_COUNT


def test_seed_inserts_expected_count(tmp_path, monkeypatch):
    db_path = tmp_path / "seed.sqlite3"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))

    seed.seed()
    seed.seed()  # re-seeding must not duplicate rows

    conn = sqlite3.connect(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
    finally:
        conn.close()
    assert count == EXPECTED_RECORD_COUNT
