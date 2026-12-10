# Verification record — v0.1.0

## Executed checks

Environment: Linux execution container, Python 3.13.5, FastAPI 0.128.2, Uvicorn 0.48.0, HTTPX 0.28.1, pytest 9.0.2. No attached wireless radio and no installed TShark, dumpcap or Kismet. No real captures were collected.

| Check | Observed result |
|---|---|
| `python -m pytest -q` | 34 passed; output in `examples/test-results.txt` |
| `python -m compileall -q cornsweet` | Passed |
| JavaScript syntax (`node --check` on UI script) | Passed |
| Package build and isolated target install with pip, without dependencies | Passed; installed CLI reports 0.1.0; packaged HTML resource exists |
| Demo seed | Seven explicitly synthetic condition runs generated |
| CLI replay | Matching stored and recomputed output digest; `examples/synthetic-replay.json` |
| CLI JSON export | Generated `examples/synthetic-finding.json` |
| CLI session evaluation | Generated `examples/synthetic-evaluation.json`; synthetic provenance |
| CLI completed-file handoff, two consecutive runs | Both returned the same run ID (exact hash deduplication) |
| FastAPI TestClient | HTTP smoke test passed; tested page, history, replay, export, mutation token/origin checks, host restriction and import error handling |
| Uvicorn startup | Started and shut down successfully on loopback |
| Chromium browser smoke | Blocked at navigation to loopback by `ERR_BLOCKED_BY_ADMINISTRATOR`; no successful full browser flow or UI screenshot claimed |
| Physical sensor, live monitoring, Kismet comparison, real capture validation | Not executed / not implemented as applicable |

Automated checks cover normal/malformed offline capture fixtures, byte order, PCAPNG, basic Radiotap, RSN/PMF, privacy exclusion, input limits, seven normalized conditions, multiple APs, synthetic provenance gating, historical replay, approval/rejection/stale candidate handling, append-only trust, missingness, declared coverage gaps, scope, deduplication, CSV escaping and session evaluation. These are software checks, not a security certification or empirical detection benchmark. The parser has not been independently cross-validated using real-world captures. Frontend runtime and accessibility require testing on the user's own browser. Python 3.11+ compatibility is intended; only 3.13.5 was actually exercised here.

## Known blockers

Direct radio management, capture health and actual channel coverage telemetry are not delivered. The offline reader is intentionally narrow. Real experiment data, full comparator, statistical claims, publication-grade validation and academic acceptance remain outstanding. The local UI is not production hardened. The repository contains no operational capture or database, no fabricated screenshots, and no attack implementation.


## Docker packaging revision

Added Dockerfile (runtime/release and test targets), Compose, Docker dependency files, build context exclusions, explicit container bind option and database readiness endpoint. Native serving still defaults to loopback; proxy headers are disabled. Executed in the development environment: **38/38 tests passed** (including four new container-facing tests), Python compilation, Compose YAML parsing and static key checks, plus a native Uvicorn process smoke test using an explicit container-style bind and local HTTP requests to health, demo runs and replay. Docker, Podman and a Docker daemon socket are unavailable in this environment. The image build, `docker compose config`, container runtime, filesystem/volume permissions, published port isolation, persistence across container recreation and browser workflow remain **not run**. Direct dependencies are pinned, not fully locked; image digest and dependency resolution require local validation. No hardware-dependent feature was added. See `DOCKER.md` and `CLAUDE_LOCAL_VALIDATION.md`.


## Independent local acceptance (Docker Desktop, Windows 11)

Executed by an independent reviewer on Windows 11 / Docker Desktop 29.9.2 (WSL2 Linux engine, x86_64), Compose v5.6.1, host Python 3.12.10, image Python 3.13.18, with Chromium (built-in browser pane) for the UI. Full evidence, commands and outputs: `local-verification/REPORT.md` and `local-verification/logs/`.

Executed and passed: host suite and hardened container suite (`--network none --read-only --cap-drop ALL --security-opt no-new-privileges`), `docker compose config`, image build (release and test targets), health, non-root UID 10001, read-only root, dropped capabilities, loopback-only host port, `/data` volume permissions, demo seeding, replay of all runs, JSON/CSV export, evaluation provenance and abstention handling, real-browser workflow on all four tabs, defensive HTTP tests, persistence across `restart`, `down`/`up` and image upgrade, SIGTERM shutdown, and a `pip-audit` dependency audit.

Defects found and fixed with regression tests (`tests/test_regressions.py`; the suite now has 44 tests): UTF-8 resource and manifest decoding on Windows (D1); a test-only `testserver` host in the production allowlist (D2); a missing run returned 400 instead of 404 (D3); a Host guard bypass through the reconstructed URL (D4); vulnerable Starlette 0.50.0, upgraded to FastAPI 0.166.0 with Starlette 1.10.0 and pytest 9.0.3 (D5). Hardware, live RF and empirical detection performance remain **not run**.
