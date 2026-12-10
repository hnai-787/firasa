# syntax=docker/dockerfile:1
FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/home/cornsweet
WORKDIR /app
RUN groupadd --gid 10001 cornsweet \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin cornsweet \
    && install -d -m 0750 -o cornsweet -g cornsweet /data
COPY requirements-docker.txt ./
RUN python -m pip install --no-cache-dir -r requirements-docker.txt
COPY pyproject.toml ./
COPY cornsweet/ ./cornsweet/
RUN python -m pip install --no-cache-dir --no-deps . \
    && rm -rf /app/build /app/cornsweet.egg-info /app/cornsweet /app/pyproject.toml
COPY examples/ ./examples/
COPY fixtures/ ./fixtures/
USER 10001:10001
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=3); assert r.status == 200"]
ENTRYPOINT ["python", "-m", "cornsweet"]
CMD ["--db", "/data/cornsweet.sqlite3", "serve", "--host", "0.0.0.0", "--port", "8765"]

FROM runtime AS test
USER root
COPY requirements-docker-test.txt ./
RUN python -m pip install --no-cache-dir -r requirements-docker-test.txt
COPY tests/ ./tests/
USER 10001:10001
HEALTHCHECK NONE
ENTRYPOINT ["python", "-m", "pytest"]
CMD ["-q", "-o", "cache_dir=/tmp/cornsweet-pytest-cache"]

# Keep the default docker build target the minimal runtime, not the test image.
FROM runtime AS release
