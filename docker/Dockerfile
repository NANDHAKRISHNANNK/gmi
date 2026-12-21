FROM python:3.13-slim

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml README.md alembic.ini ./
COPY src ./src
COPY migrations ./migrations

RUN uv sync --no-dev

ENV PYTHONPATH=/app/src

CMD ["uv", "run", "uvicorn", "governed_memory.api.rest:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
