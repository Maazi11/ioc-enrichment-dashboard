# IOC Enrichment Dashboard: container image
# Build:  docker build -t iocdash .
# Run:    docker compose up -d      (published on 127.0.0.1:5000 only)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY feeds ./feeds
RUN pip install -e ".[server]" \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin iocdash

# No API keys are baked into the image: pass ABUSEIPDB_API_KEY / VT_API_KEY / URLHAUS_AUTH_KEY at runtime (.env).
USER 10001
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=3).status == 200 else 1)"
CMD ["waitress-serve", "--listen=0.0.0.0:5000", "--threads=4", "--call", "iocdash.web:create_app"]
