FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    GEMINI_STORE_INTERACTIONS=false \
    AGENTSHIELD_COOKIE_SECURE=true \
    AGENTSHIELD_DEV_DEMO_LOGIN=false \
    AGENTSHIELD_EMAIL_BACKEND=sandbox \
    AGENTSHIELD_AUDIT_LOG=/tmp/audit_logs/audit.jsonl \
    AGENTSHIELD_SQLITE_PATH=/tmp/audit_logs/agentshield.db \
    AGENTSHIELD_UPLOADS_DIR=/tmp/uploads_storage

RUN groupadd --gid 10001 agentshield \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin agentshield

WORKDIR /app

COPY pyproject.toml ./
COPY src ./src

RUN pip install --no-cache-dir ".[gcp]" \
    && mkdir -p /tmp/audit_logs /tmp/uploads_storage \
    && chmod 700 /tmp/audit_logs /tmp/uploads_storage \
    && chown -R agentshield:agentshield /tmp/audit_logs /tmp/uploads_storage

USER agentshield

EXPOSE 8080

CMD ["sh", "-c", "exec uvicorn agentshield.app:app --host 0.0.0.0 --port ${PORT:-8080}"]
