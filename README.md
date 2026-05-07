# Technical Interview — Malted AI

Welcome, and thanks for taking the time to interview with us! 👋

This repository is your starting point for the Malted AI technical interview. Before the session begins, the only goal is to get everything running correctly — the status page at [http://localhost:4173](http://localhost:4173) will confirm that your environment is set up as expected.

When the interview starts, your interviewer will send you an `interview.patch` file. Drop it in the root of this repository and run `bash apply_patch.sh` — this will reset the repo to a clean state and apply the task. After that, re-run the setup steps from the [Setup](#setup) section below (rebuild, re-seed, and bring Docker Compose back up). Your interviewer will walk you through this step at the time.

## Stack

| Layer    | Tech                                          |
| -------- | --------------------------------------------- |
| Backend  | Python 3.12, FastAPI, SQLite (stdlib sqlite3) |
| Frontend | TypeScript, React, Vite                       |
| Tooling  | Docker, Docker Compose                        |

## Prerequisites

- Git
- Docker and Docker Compose
- Python 3.11+ and uv (for local development)
- Node.js 22+ and npm (for local development)

## Setup

```bash
docker compose build
docker compose run --rm backend python seed.py
docker compose up
```

Visit [http://localhost:4173](http://localhost:4173) — you should see a green "Setup completed successfully!" message.

Visit [http://localhost:8000/api/health](http://localhost:8000/api/health) — should return `{"status":"ok"}`.

## Stopping

```bash
docker compose down
```

To fully reset (wipe the database and clear cached volumes):

```bash
rm -f backend/db.sqlite3
docker compose down -v
```

## API

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/health` | Health check |
| `GET` | `/api/status` | DB connectivity and seeded record count |

## Running tests

```bash
docker compose run --rm backend pytest
```

## Local development (without Docker)

**Backend:**
```bash
cd backend
uv sync
source .venv/bin/activate  # Windows: .venv\Scripts\activate
python seed.py
uvicorn app.main:app --reload
```

**Frontend:**
```bash
cd client
npm install
npm run dev
```
