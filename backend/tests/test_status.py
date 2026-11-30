from app.db import EXPECTED_RECORD_COUNT


def test_status_empty_db(client):
    response = client.get("/api/status")
    assert response.status_code == 200
    data = response.json()
    assert data["db"] == "connected"
    assert data["record_count"] == 0
    assert data["expected_count"] == EXPECTED_RECORD_COUNT
    assert data["seeded"] is False


def test_status_seeded_db(client, db):
    from datetime import datetime, timedelta

    base = datetime(2024, 1, 1)
    records = [(base + timedelta(hours=i)).isoformat() for i in range(EXPECTED_RECORD_COUNT)]
    db.executemany("INSERT INTO records (created_at) VALUES (?)", [(r,) for r in records])
    db.commit()

    response = client.get("/api/status")
    assert response.status_code == 200
    data = response.json()
    assert data["db"] == "connected"
    assert data["record_count"] == EXPECTED_RECORD_COUNT
    assert data["seeded"] is True


def test_status_error_is_reported(client, db):
    db.execute("DROP TABLE records")

    data = client.get("/api/status").json()
    assert data["db"] == "error"
    assert data["seeded"] is False
