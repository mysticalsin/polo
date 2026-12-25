# syntax=docker/dockerfile:1.7
ARG PYTHON_IMAGE=python:3.12-slim-bookworm

# Stage 1: Isolated production venv builder (pytest, respx, hypothesis strictly excluded)
FROM ${PYTHON_IMAGE} AS builder

WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.prod.txt ./
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install -r requirements.prod.txt

# Stage 2: Shared non-root runtime base with production /opt/venv (no app source yet)
FROM ${PYTHON_IMAGE} AS runtime-base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    POLO_AI_HOST=0.0.0.0 \
    POLO_AI_PORT=4003

RUN groupadd --gid 10001 polo \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home polo

WORKDIR /app
COPY --from=builder --chown=10001:10001 /opt/venv /opt/venv

EXPOSE 4003

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
    CMD ["/opt/venv/bin/python", "-c", "import os, urllib.request; port = os.getenv('POLO_AI_PORT', '4003'); urllib.request.urlopen(f'http://127.0.0.1:{port}/livez', timeout=3)"]

CMD ["/opt/venv/bin/uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "4003"]

# Stage 2A: Minimal API runtime without OCR binaries (--target runtime-lite)
FROM runtime-base AS runtime-lite
COPY --chown=10001:10001 app/ /app/app/
USER polo

# Stage 2B: Full OCR runtime with Tesseract + OCRmyPDF (default final target; apt layer cached across app edits!)
FROM runtime-base AS runtime-ocr

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
        tesseract-ocr \
        ocrmypdf

COPY --chown=10001:10001 app/ /app/app/
USER polo
