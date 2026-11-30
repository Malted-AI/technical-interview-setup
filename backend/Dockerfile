FROM python:3.12-slim
WORKDIR /app

# Apply Debian security updates the base image has not picked up yet.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /usr/local/bin/uv

# Keep the virtualenv outside /app: docker-compose bind-mounts ./backend over
# /app, so a venv there would be hidden (or need a volume that goes stale when
# a patch adds dependencies). Rebuilding the image is enough to pick up new deps.
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1

COPY pyproject.toml uv.lock ./
# Cache mount keeps uv's download cache out of the image layers.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project

COPY . .

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
