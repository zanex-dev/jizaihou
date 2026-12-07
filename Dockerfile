# Optional container image for MCP registries/sandboxes (Glama, Smithery, Docker MCP).
# Local installs require zero Docker or third-party packages: pip install -e . --no-deps
FROM python:3.15-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    JIZAIHOU_HOME=/tmp/jizaihou_data

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY jizaihou ./jizaihou

RUN pip install --no-cache-dir --no-deps .

ENTRYPOINT ["jizai", "mcp"]
