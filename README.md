# Technical Interview — Malted AI

Welcome, and thanks for taking the time to interview with us! 👋

This repository is your starting point for the Malted AI technical interview. Before the session begins, the only goal is to get everything running correctly — the status page at [http://localhost:4173](http://localhost:4173) will confirm that your environment is set up as expected.

When the interview starts, your interviewer will send you an `interview.patch` file. Drop it in the root of this repository and run `bash apply_patch.sh` — this will reset the repo to a clean state and apply the task. After that, re-run the setup steps from the [Setup](#setup) section below (rebuild, re-seed, and bring Docker Compose back up) — the script prints the exact commands. Your interviewer will walk you through this step at the time.

> **Windows users:** run `bash apply_patch.sh` from **Git Bash** (included with Git for Windows) rather than Command Prompt or PowerShell.

## A Few Notes

- **No AI tools** — please disable AI-powered code completion (e.g. GitHub Copilot, Tabnine, Cursor, etc.) for the duration of the interview.
- **Search is fine** — Google and any other reference material (docs, Stack Overflow, etc.) are all encouraged.
- **We're here to help** — if you get stuck or have questions at any point, just ask your interviewer.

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
- Node.js 22.12+ and npm (for local development)

You can verify that `bash` and `git` are available by running:

```bash
bash --version
git --version
```

Both should print version info without errors. If either fails on Windows, make sure you're running from **Git Bash**.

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

If a new dependency doesn't seem to be picked up after a rebuild, recreate the containers and their volumes with `docker compose up --build -V`.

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

## Viewing the database

The SQLite database file lives at `backend/db.sqlite3` and is created after you run `seed.py`.

**Option 1 — Online viewer**

Open [https://inloop.github.io/sqlite-viewer/](https://inloop.github.io/sqlite-viewer/) and drag-and-drop `backend/db.sqlite3` onto the page.

**Option 2 — sqlite3 CLI**

Install `sqlite3` if not already available then open the database:

```bash
sqlite3 backend/db.sqlite3
```

Useful commands inside the prompt:

```
.tables          -- list all tables
.schema records  -- show the schema for a specific table
SELECT * FROM records; 
.quit
```


## Running tests

```bash
docker compose run --rm backend pytest
```

Lint and type checks:

```bash
docker compose run --rm backend ruff check .
docker compose run --rm frontend npm run typecheck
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

## For maintainers: supply-chain inventory

The `sbom/` directory holds CycloneDX inventories. CI regenerates them on every push to `main`. If they drift, it opens a pull request.

| File | Contents |
| --- | --- |
| `client.cdx.json` | npm dependencies from `package-lock.json`, with integrity hashes and licences |
| `backend.cdx.json` | Python runtime dependencies, with licences, the dependency graph, and `uv.lock` hashes |
| `*-image.cdx.json` | OS and language packages in the `linux/amd64` Docker images (syft) |
| `cbom.cdx.json` | Cryptography Bill of Materials from the Rust tool in [`cbom/`](cbom/README.md) |

To regenerate locally (needs Docker, npm, uv, jq and cargo):

```bash
scripts/sbom.sh                 # or SKIP_IMAGES=1 scripts/sbom.sh
```

Security checks run in `.github/workflows/security.yml`.
