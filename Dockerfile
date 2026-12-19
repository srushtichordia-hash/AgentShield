FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    GEMINI_STORE_INTERACTIONS=false \
    AGENTSHIELD_AUDIT_LOG=/tmp/audit_logs/audit.jsonl

RUN groupadd --gid 10001 agentshield \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin agentshield

WORKDIR /app

COPY pyproject.toml ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && mkdir -p /tmp/audit_logs \
    && chmod 700 /tmp/audit_logs \
    && chown -R agentshield:agentshield /app /tmp/audit_logs

USER agentshield

EXPOSE 8080

CMD ["sh", "-c", "exec uvicorn agentshield.app:app --host 0.0.0.0 --port ${PORT:-8080}"]
