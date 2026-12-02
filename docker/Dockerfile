# syntax=docker/dockerfile:1.7
# Build: docker build -f docker/Dockerfile -t icx-mcp:0.1.0 .

# ---- build stage: produce wheels for the app and all deps -------------------
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --wheel-dir /wheels .

# ---- runtime stage -----------------------------------------------------------
FROM python:3.12-slim AS runtime
LABEL org.opencontainers.image.source="https://github.com/caseyrobb/fastiron-mcp-server" \
      org.opencontainers.image.description="MCP server for Ruckus ICX (FastIron) switches: RESTCONF first, SSH fallback" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    ICX_TRANSPORT=streamable-http ICX_HTTP_HOST=0.0.0.0 ICX_HTTP_PORT=8000
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app
COPY --from=build /wheels /wheels
RUN pip install --no-index --find-links=/wheels icx-mcp && rm -rf /wheels
WORKDIR /app
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1
ENTRYPOINT ["icx-mcp"]
