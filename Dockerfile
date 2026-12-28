FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml requirements.txt README.md LICENSE soc_agent_cli.py ./
COPY agent ./agent
COPY collectors ./collectors
COPY config ./config
COPY eval ./eval
COPY graph ./graph
COPY orch ./orch
COPY scripts ./scripts
COPY tools ./tools
COPY triage ./triage
COPY verify ./verify
COPY tests/fixtures ./tests/fixtures

RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir --no-deps . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin socagent \
    && mkdir -p /app/logs \
    && chown -R socagent:socagent /app

USER socagent

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["soc-agent", "demo", "--host", "0.0.0.0", "--port", "8000", "--no-browser"]
