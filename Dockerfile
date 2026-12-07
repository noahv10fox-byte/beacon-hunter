# Beacon Hunter — minimal, non-root container image.
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY beacon_hunter ./beacon_hunter
RUN pip install .

# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 hunter
USER hunter

ENTRYPOINT ["beacon-hunter"]
CMD ["selftest"]
