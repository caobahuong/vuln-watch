FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin vulnwatch \
    && mkdir -p /data /conf && chown vulnwatch /data
COPY --from=build /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    VULNWATCH_DB=/data/vulnwatch.db \
    VULNWATCH_WATCHLIST=/conf/watchlist.yml \
    VULNWATCH_CONFIG=/conf/config.yml \
    VULNWATCH_UI_HOST=0.0.0.0
USER vulnwatch
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s --retries=3 \
    CMD ["vulnwatch", "healthcheck"]
ENTRYPOINT ["vulnwatch"]
CMD ["run"]
