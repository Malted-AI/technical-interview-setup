import sqlite3

from fastapi import APIRouter, Depends

from ..db import get_db

EXPECTED_RECORD_COUNT = 500

router = APIRouter()


@router.get("/status")
def status(db: sqlite3.Connection = Depends(get_db)):
    try:
        count = db.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        return {
            "db": "connected",
            "record_count": count,
            "expected_count": EXPECTED_RECORD_COUNT,
            "seeded": count == EXPECTED_RECORD_COUNT,
        }
    except Exception:
        return {
            "db": "error",
            "record_count": 0,
            "expected_count": EXPECTED_RECORD_COUNT,
            "seeded": False,
        }
