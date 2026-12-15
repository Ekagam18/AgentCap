# AgentCap agent runtime. Deliberately contains no AWS SDK and no broker code:
# the only way it can act on the cloud is by asking the gateway.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN pip install "httpx>=0.27"
RUN useradd --uid 10002 --create-home --shell /usr/sbin/nologin agent
WORKDIR /app
COPY agent/ agent/
# Provider-neutral LLM client only (httpx); no keys, no broker code.
COPY shared/__init__.py shared/llm.py shared/
USER 10002
# Keep the pod alive; run tasks with `kubectl exec ... python -m agent ask "..."`.
CMD ["python", "-c", "import time\nwhile True: time.sleep(3600)"]
