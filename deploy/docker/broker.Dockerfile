# AgentCap broker: holds the only path to AWS credentials (STS AssumeRole per lease).
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN pip install "fastapi>=0.110" "uvicorn>=0.28" "pydantic>=2" "httpx>=0.27" "boto3>=1.30" \
        "cryptography>=42" "prometheus_client>=0.20" "redis>=5"
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin agentcap && mkdir /data && chown 10001 /data
WORKDIR /app
COPY broker/ broker/
COPY policy/ policy/
COPY shared/ shared/
COPY risk/ risk/
COPY scripts/seed_demo_bucket.py scripts/seed_demo_bucket.py
COPY agent/demo.py agent/demo.py
RUN touch agent/__init__.py && rm -f broker/*.db
USER 10001
ENV DATABASE_PATH=/data/agentcap.db PORT=8000
EXPOSE 8000
CMD ["python", "-m", "broker"]
