# MirageGate honeypot — Python 3.12 + FastAPI (isolated container, AGENTS.md §1).
# Hardened: non-root dedicated user, no package cache, read-only-friendly,
# no shell tooling beyond the runtime itself.
FROM python:3.12-slim

# Don't write .pyc files, unbuffered logs for the streaming callback path.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install pinned dependencies first (layer caching).
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code only — no test files, no docs in the image.
COPY app.py .

# Dedicated non-root user; nologin shell, no home write access needed.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin mirage \
    && chown -R mirage:mirage /app
USER mirage

EXPOSE 8089

HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=10s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8089/healthz', timeout=3)"

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8089"]