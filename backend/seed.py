import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from app.db import get_connection, init_db

RECORD_COUNT = 500


def seed():
    init_db()
    conn = get_connection()
    conn.execute("DELETE FROM records")
    base = datetime(2024, 1, 1)
    records = [(base + timedelta(hours=i)).isoformat() for i in range(RECORD_COUNT)]
    conn.executemany("INSERT INTO records (created_at) VALUES (?)", [(r,) for r in records])
    conn.commit()
    conn.close()
    print(f"Seeded {RECORD_COUNT} records.")


if __name__ == "__main__":
    seed()
