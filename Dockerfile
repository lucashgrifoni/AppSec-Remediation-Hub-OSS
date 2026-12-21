FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS base

FROM base AS build
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY samples ./samples
COPY src ./src
RUN uv sync --locked --no-dev --no-editable --no-cache --no-python-downloads

FROM base AS runtime
COPY --from=build /app/.venv /app/.venv
RUN mkdir /workspace && chown 65532:65532 /workspace
WORKDIR /workspace
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/workspace
USER 65532:65532
ENTRYPOINT ["/app/.venv/bin/arh"]
