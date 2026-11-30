import logging
import sqlite3
from typing import Annotated

from fastapi import APIRouter, Depends

from ..db import EXPECTED_RECORD_COUNT, get_db

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/status")
def status(db: Annotated[sqlite3.Connection, Depends(get_db)]):
    try:
        count = db.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        return {
            "db": "connected",
            "record_count": count,
            "expected_count": EXPECTED_RECORD_COUNT,
            "seeded": count == EXPECTED_RECORD_COUNT,
        }
    except sqlite3.Error:
        logger.exception("Status check failed to query the database")
        return {
            "db": "error",
            "record_count": 0,
            "expected_count": EXPECTED_RECORD_COUNT,
            "seeded": False,
        }
