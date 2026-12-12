# Local Docker deployment

The container packages the existing offline FiRasa prototype. It does not add radio access, monitor mode, a live capture backend, or empirical research results. **Live scanning is not available in the container**: the Scan page says so and the scan API answers 503. Run FiRasa directly on the host (see the README) to scan; the container is for offline analysis. Docker Compose v2 and a current Docker Engine / Docker Desktop (Linux containers) are required. The base image is `python:3.13-slim`, pinned by digest in the Dockerfile. Every Python dependency, transitive ones and the setuptools build backend included, is installed from hash-locked files (`requirements-docker.lock`, `requirements-docker-test.lock`, `requirements-build.lock`) with `pip --require-hashes`. To update a lock, edit the matching `.txt` input and recompile it inside the base image with `pip-compile --generate-hashes --allow-unsafe --strip-extras`, then run `pip-audit --require-hashes --disable-pip -r` on the result. The image, Compose lifecycle, persistence and browser workflow were executed and verified locally; see `../local-verification/REPORT.md`.

## Start a local workspace

From the directory containing `compose.yaml`:

```sh
docker compose config
docker compose up --build -d
docker compose ps
docker compose logs --tail=100 firasa
```

Open http://127.0.0.1:8765/ when the service is healthy. The initial operational workspace is empty. `/healthz` checks that the assessment database can be read and passed its startup integrity check; it returns 503 if not. The health check does not certify detection quality.

The published port is bound to **host loopback only**. The application listens on all interfaces *inside* the container so that Docker can forward that port; the native CLI continues to bind to loopback by default. The service has no remote authentication: do not use public ports, host networking, reverse proxies, a shared Docker network or expose it to untrusted containers/users. Host/origin checks and the local request token are not a network authentication boundary.

The default service runs as UID/GID 10001, drops capabilities, uses a read-only root filesystem, has a temporary `/tmp`, is capped at 512 MiB of memory with swap disabled (`mem_limit`/`memswap_limit`) and 128 processes/threads (`pids_limit`), and stores SQLite plus its WAL/SHM files in the `workspace` named volume at `/data`. There is no privileged mode, radio-device mount, host network or Docker socket mount. No raw capture directory is mounted by default. Upload only authorized AP management evidence using the local interface.

## Upgrading from CORNSWEET

FiRasa was previously called CORNSWEET. Two things changed for existing deployments:

- The database file is now `firasa.sqlite3`. If only the old `cornsweet.sqlite3` exists in the same folder, FiRasa opens it in place and prints a note; nothing is renamed or copied.
- `compose.yaml` now fixes the project name to `firasa`, so the default volume is `firasa_workspace`. A volume created by the old default project (usually `cornsweet_workspace`) is not deleted, but is no longer attached. To keep using it, copy it with the service stopped:

```sh
docker compose down
docker run --rm -v cornsweet_workspace:/from:ro -v firasa_workspace:/to python:3.13-slim cp -a /from/. /to/
docker compose up -d
```

Projects started with an explicit `-p` name keep their volumes as before.

## Optional synthetic demo (separate workspace)

Stop the operational service first to free the same host port:

```sh
docker compose down
docker compose -p firasa-demo up --build -d
docker compose -p firasa-demo exec firasa python -m firasa --db /data/firasa.sqlite3 demo
docker compose -p firasa-demo exec firasa python -m firasa --db /data/firasa.sqlite3 runs
docker compose -p firasa-demo exec firasa python -m firasa --db /data/firasa.sqlite3 replay 1
```

The demo command requires an empty workspace and does not overwrite existing records. Its seven fixture runs are synthetic, not measured wireless events. Use a fresh Compose project name if the demo has already been seeded. To return to the real workspace, stop the demo (`docker compose -p firasa-demo down`) and start the default project (`docker compose up -d`). Both named volumes persist independently.

## Test the container image

```sh
docker build --target test -t firasa:0.1.0-test .
docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --cap-drop ALL --security-opt no-new-privileges firasa:0.1.0-test
```

The test target adds pytest and HTTPX, neither of which is required in the final runtime image. TestClient does not need external network access. No physical adapter is needed for these tests.

## Stop, rebuild, and preserve data

```sh
docker compose down
docker compose up --build -d
```

`down` preserves the named volume. Do not use `down -v`, `docker volume prune`, or remove volumes unless you have explicit permission to destroy their contents. For a consistent backup, stop the service and back up the named volume, including SQLite sidecar files if present; test restoration separately. Do not copy a live SQLite database alone while WAL is active. Take a backup before Docker Desktop updates or restarts: during acceptance testing, a QA volume lost run records at the Docker Desktop/WSL2 storage layer (see `../local-verification/REPORT.md` §9.3). At startup the service runs `PRAGMA integrity_check`; if it fails, `/healthz` returns 503 with `"reason":"integrity"` and the container reports `unhealthy`. Restore from backup rather than continuing to write to a damaged database.

## Troubleshooting

- If Docker cannot start: verify Docker Desktop/Engine is running and Linux containers are selected.
- If port 8765 is occupied: identify the owner; do not terminate unrelated services. Use a reviewed local Compose override with a different **loopback** host port if necessary.
- If health is unhealthy: inspect logs, `docker inspect`, volume permissions and database health. Do not run as root or remove the volume to bypass the issue.
- If dependencies cannot resolve: record the exact error, check package availability/compatibility and propose a tested dependency change; do not silently unpin.
- If image build cannot access a registry: report the network/registry blocker. No successful container build can be inferred from passing host tests.

See `CLAUDE_LOCAL_VALIDATION.md` for the independent acceptance test prompt.
