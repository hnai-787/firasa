# Claude Code — Independent local acceptance and Docker verification

Act as the independent senior software engineer and QA reviewer for CORNSWEET. The repository is a defensive, offline-first wireless AP identity assessment prototype. ChatGPT has added Docker packaging; 38 host-side tests pass, but the Docker image, Compose lifecycle and full browser workflow were not verified in its environment. Do not treat those claims as proof; inspect and verify independently. Work in the actual local repository and execute tests, not just propose commands.

## 1. Understand the implementation and preserve the workspace

Read README.md, pyproject.toml, Dockerfile, compose.yaml, .dockerignore, requirements-docker*.txt, docs/DOCKER.md, docs/ARCHITECTURE.md, docs/VERIFICATION.md, docs/RESEARCH_AND_VALIDATION.md, docs/AGENTS.md, the core code and tests. Record git status if available; preserve existing user edits. Determine OS, Docker Engine/Desktop, Compose v2, Python and available browser tooling. Verify Docker uses Linux containers and the daemon is reachable. Check port 8765 and existing CORNSWEET services/volumes without stopping or changing unrelated resources. Use a dedicated disposable Compose project name, e.g. `cornsweet-qa`, with fresh test data. Do not use operational or personal wireless recordings. Use only existing explicitly synthetic fixtures and ordinary offline parser fixtures, or user-provided authorized evidence if available. Do not relabel synthetic data as real. No radio scanning, monitor-mode changes, traffic interception, attack generation, or credential collection is part of this acceptance task.

## 2. Build and inspect the packaging

Execute (adapt shell syntax to OS):

```sh
docker version
docker compose version
docker compose -p cornsweet-qa config
docker build --target test -t cornsweet:0.1.0-test .
docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --cap-drop ALL --security-opt no-new-privileges cornsweet:0.1.0-test
docker compose -p cornsweet-qa up --build -d
docker compose -p cornsweet-qa ps
docker compose -p cornsweet-qa logs --tail=100 cornsweet
```

If the port is already in use, use a local, loopback-only Compose override for this QA project and document it. Do not stop unrelated containers. Inspect the built image and running container: confirm image architecture, installed Python and package/dependency versions, `pip check`, image size, non-root UID/GID, health check, effective port mapping, persistent volume ownership and write access, read-only root filesystem, dropped capabilities and absence of privileged mode, host networking, device or Docker socket mounts. Verify the installed package contains the HTML resource and imports from site-packages. Review .dockerignore and image contents for unintended databases, credentials or user capture files. Confirm the root filesystem is not writable and /data is writable by the service user. Check the host port is loopback-only. Do not broaden network exposure to fix a test. Record resolved image IDs and dependency versions; note that the base tag and direct pins are not a complete reproducible lock.

## 3. Verify the application end-to-end

Wait for healthy status using bounded polling, capture logs if unhealthy, then verify `GET /healthz` returns 200 and `{"status":"ok"}`. Verify the local UI loads, `/api/runs`, `/api/inventory`, and `/api/candidates` return appropriate results for a clean database. Seed only the isolated QA database:

```sh
docker compose -p cornsweet-qa exec -T cornsweet python -m cornsweet --db /data/cornsweet.sqlite3 demo
docker compose -p cornsweet-qa exec -T cornsweet python -m cornsweet --db /data/cornsweet.sqlite3 runs
docker compose -p cornsweet-qa exec -T cornsweet python -m cornsweet --db /data/cornsweet.sqlite3 replay 1
docker compose -p cornsweet-qa exec -T cornsweet python -m cornsweet --db /data/cornsweet.sqlite3 evaluate /app/fixtures/manifest.json
```

Check seven demo runs, inspect all verdicts and reasons against actual fixture expectations, verify synthetic provenance and lack of synthetic change candidates, replay every run, validate JSON and CSV exports, and check evaluation provenance and abstention handling. Check the UI using an actual local browser (Playwright or existing tools, if available): Captures, Approved Inventory, Findings, Change Review; verify navigation, visible content, synthetic import and invalid import handling, filters/refresh if implemented, downloads, console errors and failed requests. Use temporary QA records to test inventory validation. Test approval/rejection and stale-candidate guards using the existing isolated software tests; do not fabricate real review evidence or seed the operational database. If browser tools are unavailable, distinguish API coverage from actual browser coverage. Capture genuine screenshots only if the browser test is executed.

## 4. Defensive reliability and persistence

Verify invalid host headers, cross-origin and missing-token mutation requests are rejected; malformed/oversized uploads fail gracefully; no raw client data or credentials are retained; synthetic data does not authorize trust changes. Check health behavior on simulated DB failure using the existing test suite; do not corrupt an operational database. Confirm SQLite records and stored replay hashes survive `docker compose -p cornsweet-qa restart` and `docker compose -p cornsweet-qa down` followed by `up -d` without `-v`. Compare run IDs, hashes and profile counts before and after. Check clean SIGTERM shutdown and restart, examine logs, and record idle resource usage. If dependency audit tooling is available, run a read-only audit, record findings and tool limitations; do not claim security certification. Review local-only security model, including the fact that host-header checks are not authentication and the service must not be attached to untrusted networks.

## 5. Fix, retest and report

When a reproducible defect is found, isolate the root cause, implement the smallest maintainable fix, add a regression test, and rerun the entire suite plus affected container and browser tests. No unnecessary redesign, cloud services, GPU, new features or weakening security settings. Do not change the detection policy just to improve test metrics; document any research discrepancy instead. Keep prior source and fixtures intact unless a justified fix requires a change. If Docker, dependencies, browser or tools are unavailable, record the exact blocker and continue with feasible checks. Never mark an unexecuted test as passed. Do not claim real RF monitoring or empirical detection performance.

Produce `local-verification/REPORT.md` with environment versions, tested image ID, exact commands and actual outputs (or references to sanitized logs), expected versus observed behavior, pass/fail/blocked/not-run status per test, defects and fixes, file changes, container security and resource observations, persistence verification, browser evidence if available, and outstanding limitations. Include `local-verification/` logs as appropriate, excluding secrets and personal data. End with an explicit GO/NO-GO for **local offline prototype use**, separately from live hardware and academic research validation. Leave the QA workspace running only if appropriate; otherwise stop the QA service with `docker compose -p cornsweet-qa down` without removing its volume. Never prune Docker resources or destroy user data. Give the owner concise reproducible launch instructions and the final verification summary.
