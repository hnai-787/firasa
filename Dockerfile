# syntax=docker/dockerfile:1
# Base image pinned by digest (python:3.13-slim, multi-arch index). Update with: docker pull python:3.13-slim && docker image inspect python:3.13-slim --format '{{index .RepoDigests 0}}'
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/home/firasa
WORKDIR /app
RUN groupadd --gid 10001 firasa \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin firasa \
    && install -d -m 0750 -o firasa -g firasa /data
# Every dependency, including transitive ones and the build backend, is installed only if its hash matches the lock.
COPY requirements-docker.lock requirements-build.lock ./
RUN python -m pip install --no-cache-dir --require-hashes -r requirements-docker.lock \
    && python -m pip install --no-cache-dir --require-hashes -r requirements-build.lock
COPY pyproject.toml README.md LICENSE ./
COPY firasa/ ./firasa/
RUN python -m pip install --no-cache-dir --no-deps --no-build-isolation . \
    && rm -rf /app/build /app/firasa.egg-info /app/firasa /app/pyproject.toml /app/README.md /app/LICENSE /app/requirements-*.lock
COPY examples/ ./examples/
COPY fixtures/ ./fixtures/
USER 10001:10001
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=3); assert r.status == 200"]
ENTRYPOINT ["python", "-m", "firasa"]
CMD ["--db", "/data/firasa.sqlite3", "serve", "--host", "0.0.0.0", "--port", "8765"]

FROM runtime AS test
USER root
COPY requirements-docker-test.lock ./
RUN python -m pip install --no-cache-dir --require-hashes -r requirements-docker-test.lock
COPY tests/ ./tests/
USER 10001:10001
HEALTHCHECK NONE
ENTRYPOINT ["python", "-m", "pytest"]
CMD ["-q", "-o", "cache_dir=/tmp/firasa-pytest-cache"]

# Keep the default docker build target the minimal runtime, not the test image.
FROM runtime AS release
