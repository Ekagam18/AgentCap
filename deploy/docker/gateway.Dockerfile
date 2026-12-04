# AgentCap gateway (PEP). No AWS SDK, no cloud credentials.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN pip install "fastapi>=0.110" "uvicorn>=0.28" "pydantic>=2" "httpx>=0.27" \
        "cryptography>=42" "prometheus_client>=0.20"
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin agentcap
WORKDIR /app
COPY gateway/ gateway/
COPY policy/ policy/
COPY shared/ shared/
USER 10001
ENV PORT=8443
EXPOSE 8443
CMD ["python", "-m", "gateway"]
