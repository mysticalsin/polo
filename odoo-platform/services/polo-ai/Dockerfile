FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    POLO_AI_HOST=0.0.0.0 \
    POLO_AI_PORT=8000

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
        tesseract-ocr \
        ocrmypdf \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 polo && useradd --uid 10001 --gid polo --shell /usr/sbin/nologin --create-home polo

WORKDIR /app

COPY pyproject.toml requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

RUN chown -R polo:polo /app
USER polo

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
    CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1

CMD ["sh", "-c", "uvicorn app.main:app --host ${POLO_AI_HOST:-0.0.0.0} --port ${POLO_AI_PORT:-${PORT:-8000}}"]
