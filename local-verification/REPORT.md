# CORNSWEET v0.1.0 — Independent Local Acceptance Report

**Date:** 2026-12-11 · **Scope:** Docker packaging, Compose lifecycle, API/CLI/browser workflows, persistence, container security, dependency integrity · **Spec:** `docs/CLAUDE_LOCAL_VALIDATION.md`

Every result below was produced by commands executed in this environment. Logs are in `local-verification/logs/` (local usernames and LAN addresses are redacted). Screenshots in `local-verification/screenshots/` are genuine captures from the browser test. No real wireless captures were used. All analysed data is the bundled synthetic fixtures or explicitly labelled QA records. No radio, monitor-mode, interception or attack activity took place.

---

## 1. Verdict

| Use | Decision |
|---|---|
| **Local offline prototype use** (single trusted operator, loopback only, Docker or native) | **GO**, with the fixes in §5 applied (current workspace state) |
| Live hardware / RF monitoring | **NO-GO / not assessed.** Not implemented; nothing was tested. |
| Academic research validation (empirical detection performance) | **NO-GO / not assessed.** Only synthetic fixtures exist, and the metrics are smoke metrics. |

The delivered bundle as received would have been a **conditional GO**. It worked correctly in Docker, but it had a Windows encoding defect (D1), Host-guard weaknesses (D2 and D4) and a vulnerable transitive dependency (D5). All of these are fixed, covered by regression tests and re-verified in the rebuilt containers.

## 2. Environment

| Item | Value |
|---|---|
| Host OS | Windows 11 Pro 10.0.26300 (x64) |
| Docker | Client/Engine 29.9.2, Docker Desktop, context `desktop-linux`; OSType=linux, x86_64, kernel 6.18.58.1-microsoft-standard-WSL2, 8 CPUs, 7.7 GiB |
| Compose | v5.6.1 (Compose v2 CLI plugin) |
| Host Python | 3.12.10 (venv in a temporary directory, outside the project) |
| Image Python | 3.13.18 on `python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7` |
| Browser | Chromium-based built-in browser pane of the Claude desktop app (real DOM, real clicks, console and network capture) |
| Audit tool | pip-audit (PyPI/OSV advisory data, queried 2026-12-11) |

Initial state: there was no git repository and no CORNSWEET containers, images or volumes, and port 8765 was free. Unrelated containers and volumes (postgres and others) were left untouched, and nothing was pruned. The bundle was extracted to `C:\projects\wireless-security-project\CORNSWEET`. A local git baseline commit was made so that every change is auditable. Isolated Compose project: **`cornsweet-qa`** (volume `cornsweet-qa_workspace`).

## 3. Images tested

| Image | Before fixes | After fixes (final) |
|---|---|---|
| `cornsweet:0.1.0-docker` (release) | `sha256:817fdb3b1824…` · 200 MB on disk | `sha256:c97cb52e28dfdfe3bbe45ace4b65f240b0b9245291119ba2b4d88785d1c38ca0` · 201 MB on disk (~48.5 MB compressed content) |
| `cornsweet:0.1.0-test` | `sha256:3e66da31635e…` · 221 MB | `sha256:c1e1c3c8eb634310066919faeb74c00826244d38ec0f776566779fc531bea89e` |

Final resolved runtime set (`logs/19-runtime-freeze-after-fix.txt`): fastapi 0.166.0, starlette 1.10.0, uvicorn 0.48.0, pydantic 2.14.4, pydantic_core 2.50.5, anyio 4.16.0, h11 0.16.0, click 8.5.1, idna 3.21, typing_extensions 4.16.0, typing-inspection 0.4.5, annotated-types 0.8.0, annotated-doc 0.0.7, opentelemetry-api 1.46.1 (new transitive dependency of FastAPI ≥0.16x; API-only, no SDK or exporter installed, so it sends no telemetry). Test-only additions: pytest 9.0.3, httpx 0.28.1. `pip check`: no broken requirements.

**Reproducibility caveat:** the base image is referenced by tag, and only the direct dependencies plus Starlette are pinned. Transitive dependencies are resolved at build time, so this is **not** a complete reproducible lock. For byte-reproducible builds, pin the base image by digest (shown above) and use a hashed lock file.

## 4. Test matrix

Status key: PASS = executed and met expectation · FIXED = defect found, fixed and re-verified · NOT RUN = out of scope or not executable here.

### 4.1 Build and automated tests

| # | Test | Command / evidence | Result |
|---|---|---|---|
| B1 | Host suite, as delivered (Win/Py3.12) | `pytest -q` → `logs/01-host-pytest-baseline.txt` | PASS, 38/38 (the suite did not cover D1–D4) |
| B2 | `docker compose -p cornsweet-qa config` | `logs/02-compose-config.txt` | PASS. Port `127.0.0.1:8765`, read_only, cap_drop ALL, no-new-privileges, tmpfs, named volume |
| B3 | Build test target | `docker build --target test -t cornsweet:0.1.0-test .` → `logs/03-build-test.txt` | PASS (4m05s cold) |
| B4 | Hardened container test run | `docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --cap-drop ALL --security-opt no-new-privileges cornsweet:0.1.0-test` → `logs/04-container-pytest.txt` | PASS, 38/38, exit 0 |
| B5 | `docker compose -p cornsweet-qa up --build -d` + health polling | `logs/05-compose-up.txt` | PASS, healthy on the 3rd poll (~6 s) |
| B6 | Regression tests against unfixed code | `logs/15-regressions-before-fix.txt` | 5 failed / 1 passed, as expected (reproduces D1–D4) |
| B7 | Host suite after fixes | `logs/16-host-pytest-after-fix.txt` | PASS, **44/44** |
| B8 | Container suite after rebuild | `logs/17-*.txt`, `logs/18-container-pytest-after-fix.txt` | PASS, **44/44**, exit 0 |
| B9 | Redeploy after fixes | `logs/20-redeploy-after-fix.txt` | PASS, healthy |
| B10 | Native Windows server smoke after fix | `logs/21-native-windows-smoke.txt` | PASS. Correct UTF-8 title, 0 mojibake markers, replay match |

### 4.2 Container security inspection (`logs/06-container-inspect.txt`, re-checked in `logs/20`)

| Check | Observed | Result |
|---|---|---|
| Architecture | linux/amd64 | PASS |
| User | `uid=10001(cornsweet) gid=10001(cornsweet)`; image `User=10001:10001` | PASS |
| Capabilities | CapInh/Prm/Eff/Bnd/Amb all `0000000000000000`; `CapAdd=[]` | PASS |
| no-new-privileges / seccomp | `NoNewPrivs: 1`, `Seccomp: 2` (filtering) | PASS |
| Privileged / host net / devices / PID / IPC | `Privileged=false`, own bridge network, `Devices=[]`, private PID/IPC | PASS |
| Docker socket / extra mounts | Only mount: volume `cornsweet-qa_workspace` → `/data` | PASS |
| Read-only root | `touch /app/x`, `touch /usr/x` → `Read-only file system`; `/` is mounted `ro` | PASS |
| `/data` writable by service user | `/data` is `cornsweet:cornsweet 0750`; write test succeeded | PASS |
| `/tmp` | tmpfs `rw,nosuid,nodev,noexec,size=64m` | PASS |
| Host port | `netstat`: `127.0.0.1:8765 LISTENING` only. Probes of every host IPv4 address (LAN, Hyper-V/WSL vSwitch, link-local) on :8765 were unreachable | PASS |
| Health check | `python urllib → /healthz`, interval 30 s, timeout 5 s, start 15 s, 3 retries | PASS |
| Package from site-packages | `cornsweet.__file__ = /usr/local/lib/python3.13/site-packages/cornsweet/__init__.py`; `ui.html` resource present (15,327 B); source tree removed from `/app` | PASS |
| Image contents | `/app` holds only `examples/`, `fixtures/`, `requirements-docker.txt`; no DBs, captures, keys or `.env` (`*.pem` hits are only system CA bundles). `.dockerignore` excludes DBs, captures, keys, env files, zips and `local-verification/` | PASS |
| Locale | `LANG=C.UTF-8`, preferred encoding UTF-8 (this is why D1 does not show inside the container) | Info |
| Resource limits | No `mem_limit` / `pids_limit` in Compose (`Memory=0`, `PidsLimit=nil`) | Observation (see §7) |

### 4.3 Application, API and CLI (`logs/07-api-cli.txt`, `logs/09-verdicts-exports.txt`, `logs/08-evaluate.json`)

| # | Test | Expected | Observed | Result |
|---|---|---|---|---|
| A1 | `GET /healthz` (clean DB) | 200 `{"status":"ok"}` | same | PASS |
| A2 | `/api/runs`, `/api/candidates` (clean) | `[]` | `[]` | PASS |
| A3 | `/api/inventory` (clean) | empty groups/profiles, policy v1 | same | PASS |
| A4 | `GET /` | HTML UI | 200 `text/html; charset=utf-8` | PASS |
| A5 | `demo` seeding | 7 synthetic runs | run_ids 1–7, provenance `synthetic` | PASS |
| A6 | `demo` on a seeded DB | refuse | `Error: Demo requires a fresh, separate database`, exit 2 | PASS |
| A7 | `runs` CLI | 7 runs | 7 runs listed | PASS |
| A8 | `replay` every run (CLI + API) | `match: true` | 7/7 match (plus runs 8 and 9 later) | PASS |
| A9 | Verdicts vs fixture design | C0 2×consistent · C1 consistent (approved maintenance record effective at C1 time) · C2 suspicious (unregistered BSSID, complete inventory) · C3 suspicious (PMF conflict) · C4 suspicious (security+PMF) · C5 consistent · C6 inconclusive (missing fields, limited obs.) | exactly as expected; reason codes in `logs/09` | PASS |
| A10 | Synthetic data cannot create change candidates | `/api/candidates == []` after demo and synthetic imports | `[]` | PASS |
| A11 | JSON export | run_id, snapshot, output, matching `output_hash`; attachment filename | all 7 runs match | PASS |
| A12 | CSV export | one row per event; `text/csv`; provenance column `synthetic`; formula escaping covered by unit test | all 7 runs pass | PASS |
| A13 | `evaluate /app/fixtures/manifest.json` | synthetic provenance, warning text, abstentions counted as misses | `provenance: synthetic`; recall: allowlist 0.25, fixed_profile 0.75, cornsweet 0.75; fixed_profile `inconclusive_rate` 0.286, counted in FN | PASS |

**Research discrepancy (documented, not changed):** C5's ground-truth label is `suspicious`, but the detector says `consistent`. This is the documented "indistinguishable clone" limit (`docs/RESEARCH_AND_VALIDATION.md`). The detection policy was **not** altered to improve metrics. None of these numbers are empirical performance.

### 4.4 Browser (real Chromium; `screenshots/01–05`)

| # | Flow | Observed | Result |
|---|---|---|---|
| U1 | Load UI, Captures tab with history | Rendered correctly; 7 runs listed | PASS (`01-captures-docker.jpg`) |
| U2 | Inspect → Findings (run 4 / C3) | Synthetic banner, counts, `suspicious`, observed AP table | PASS (`02-findings-run4-C3.jpg`) |
| U3 | Verify replay button | "Historical replay matches stored decision hash." | PASS |
| U4 | Run selector change + JSON/CSV links | Shows C4; exports return 200 with `attachment; filename="cornsweet-run-5.json/csv"` | PASS |
| U5 | Approved inventory: empty submit | Error "SSID must be printable UTF-8, 1–32 bytes" | PASS |
| U6 | Inventory: QA group via real typing | "Network version 2 recorded."; listed in version history | PASS |
| U7 | Profile: invalid BSSID / missing security / valid | "Invalid BSSID" → "A known approved security policy is required" → "Profile version 5 recorded." | PASS (`03-inventory-qa-profile.jpg`) |
| U8 | Upload a synthetic fixture with **"Authorized recording"** selected | Stored as `synthetic`, synthetic banner shown, 0 candidates. The file declaring synthetic provenance overrides the UI choice | PASS (`04-import-synthetic-forced.jpg`) |
| U9 | Upload a garbage `.pcap` | "Unsupported capture format"; button re-enabled; no run created | PASS |
| U10 | Analyze with no file | "Choose a capture file." | PASS |
| U11 | Change review tab | "No operational change candidates…" | PASS |
| U12 | Console / network | Console showed only the four 400 responses caused by deliberate invalid submissions; no JS exceptions; every other request returned 200 | PASS |
| U13 | Post-fix re-run (new image) | Upload POST passes the new Origin check (200); replay OK; validation 400 (not 403); no mojibake | PASS (`05-after-fix-import-C4.jpg`) |

Notes:
- The browser pane cannot drive the OS file-chooser dialog. File contents were attached to the `<input type=file>` through a `DataTransfer` object, and then the real **Analyze** button was clicked.
- Approval and rejection were **not** exercised in the browser, because creating a non-synthetic candidate would have meant relabelling synthetic data as a recording. They are covered by the existing isolated unit tests (`test_drift_approval_and_replay`, `test_reject`, `test_stale_review`; all pass).
- The 10-second Captures auto-refresh rebuilds the history table. This is harmless, but it can make an in-flight click land on a replaced element.

### 4.5 Defensive behaviour (`logs/10-defensive-http.txt`, `logs/14`, `logs/20`)

| Test | Before fix | After fix | Result |
|---|---|---|---|
| Foreign `Host: evil.example` (DNS rebinding) | 403 | 403 | PASS |
| `Host: testserver` (test-only name) | **200** | 403 | FIXED (D2) |
| Non-`/` request-target `@127.0.0.1/api/runs` + foreign Host | **404**: passed the Host guard, failed only at routing | 403 | FIXED (D4) |
| POST without token / wrong token | 403 / 403 | same | PASS |
| POST with valid token + cross Origin / `Origin: null` | 403 / 403 | same | PASS |
| CORS preflight | 403, no `Access-Control-*` headers | same | PASS |
| Malformed JSON / JSON array / 50k-deep nesting | 400 / 400 / 413 or 400 | same | PASS |
| 70 KB JSON body (>64 KiB) | 413 | same | PASS |
| 32 MiB + 1 B upload | 413 | same | PASS |
| Truncated PCAP, invalid JSON capture, bad provenance | 400 each | same | PASS |
| `GET /api/runs/999` | **400** | 404 | FIXED (D3) |
| Unknown export format / non-int id / `/docs` | 404 / 422 / 404 | same | PASS |
| Security headers | nosniff, DENY, no-store, no-referrer, strict CSP | same | PASS |
| Health on DB failure | covered by `test_health_database_failure` (503) | same | PASS (unit test; no DB was corrupted) |
| Raw data retention | Packet bytes not persisted (`test_privacy_ignores_data`); only normalized metadata is stored | — | PASS (unit test) |
| Service healthy after abuse | `{"status":"ok"}` | same | PASS |

### 4.6 Persistence and lifecycle (`logs/11-persistence-lifecycle.txt`, `logs/20`)

State fingerprint: run IDs, input SHA-256s, output hashes, group/profile counts and IDs, candidate count, and replay of every run (`scripts/snapshot_state.py`).

| Test | Result |
|---|---|
| `docker compose -p cornsweet-qa restart` | Healthy in ~6 s; fingerprint **byte-identical**; all replays match: PASS |
| `stop` (SIGTERM via tini) | Graceful in 1.8 s; logs `Shutting down … Application shutdown complete`. Exit code 143, because uvicorn re-raises the received SIGTERM after a clean shutdown. No OOM: PASS |
| `down` (no `-v`) then `up -d` | Volume retained; fingerprint **byte-identical**: PASS |
| Image upgrade (rebuilt image, same volume) | Fingerprint **byte-identical**; new runs 9+ appended: PASS |

### 4.7 Resources (idle, `logs/11`)

CPU 0.26–0.50 %, memory ≈ 35 MiB, 3 PIDs. The `/data` database was 92 KiB after 8 runs. Image: ≈ 201 MB on disk. Cold build: ~4 min, dominated by the base-image pull and dependency installs. No load or throughput benchmark was run.

### 4.8 Dependency audit (`logs/13-dependency-audit.txt`, `logs/20`)

| Set | Before | After |
|---|---|---|
| Runtime | **starlette 0.50.0: 5 advisories**: PYSEC-2026-161 (CVE-2026-48710, Host-header path injection), PYSEC-2026-248 (CVE-2026-54282, `request.url.hostname` attacker-controllable), PYSEC-2026-249 (CVE-2026-54283, urlencoded form limits), PYSEC-2026-2280 (CVE-2026-48817, HTTPEndpoint method dispatch), PYSEC-2026-2281 (CVE-2026-48818, Windows StaticFiles SSRF) | **No known vulnerabilities** |
| Test-only | pytest 9.0.2: PYSEC-2026-1845 | **No known vulnerabilities** (9.0.3) |

Of these, PYSEC-2026-248 directly affected CORNSWEET's Host guard (see D4). The others concern features CORNSWEET does not use (StaticFiles, HTTPEndpoint, form parsing) or are covered by the D4 fix. Limitations: pip-audit checks only published advisories for the Python package set. It does not scan the Debian base-image OS packages and is not a security certification.

## 5. Defects and fixes

| ID | Severity | Defect (root cause) | Fix | Regression test |
|---|---|---|---|---|
| D1 | Medium (Windows native) | `ui.html` and the evaluation manifest were read with `read_text()`, which uses the platform default encoding. On Windows (cp1252) the UI showed mojibake (`Â·`, `â€”`), and non-ASCII manifests could raise `UnicodeDecodeError`. Hidden in Docker by `LANG=C.UTF-8`. | Explicit `encoding='utf-8'` in `webapp.py` and `evaluation.py` | `test_d1_ui_served_as_utf8_independent_of_locale`, `test_d1_manifest_read_as_utf8` (both failed before the fix on the Windows host) |
| D2 | Medium | The production Host allowlist included `testserver` (Starlette TestClient's default host). A single-label name can be answered by an attacker on a hostile LAN (LLMNR/mDNS/search-domain DNS), which re-opens DNS rebinding: the attacker page reads the token from `/` and passes the Origin check. | Removed it. Tests now use `TestClient(base_url='http://127.0.0.1:8765')` | `test_d2_test_only_hostname_not_trusted`, `test_d2_mutation_origin_must_match_validated_host` |
| D3 | Low | `Run not found` was a generic `InputError` → HTTP 400 | `NotFound(InputError)` → 404 in the web handler. CLI behaviour is unchanged (exit 2) | `test_d3_missing_run_is_404` |
| D4 | Low (defence-in-depth) | The Host guard read `request.url.hostname`, which Starlette rebuilds from Host + path. A non-`/` request-target (e.g. `@127.0.0.1/…`) let a foreign Host pass the guard. No data route was reachable this way, because routing uses the raw path, so this was not a data exposure. | Validate the raw `Host` header against `^(127.0.0.1\|localhost\|[::1])(:port)?$` (case-insensitive), require `scope.path` to start with `/`, and compare Origin with `http://<validated host>` | `test_d4_host_guard_not_bypassed_by_request_target` + live probe (`scripts/host_bypass_probe.py`) |
| D5 | Medium | Vulnerable transitive Starlette 0.50.0 (FastAPI 0.128.x caps Starlette < 1.0) and pytest 9.0.2 | `fastapi==0.166.0`, explicit `starlette==1.10.0`, `pytest==9.0.3`; `pyproject.toml` floors raised (`fastapi>=0.135`, `starlette>=1.3.1,<2`, `pytest>=9.0.3`) | Full suites (44/44 host and container) + pip-audit clean |

### Files changed (see `git diff cdaa572`)

- `cornsweet/webapp.py`: Host and Origin validation, NotFound → 404, UTF-8 resource read
- `cornsweet/core.py`: `NotFound` exception for missing runs
- `cornsweet/evaluation.py`: UTF-8 manifest read
- `tests/test_regressions.py` (new, 6 tests); `tests/test_web_eval.py`, `tests/test_docker_contract.py`: loopback `base_url` (required by D2)
- `requirements-docker.txt`, `requirements-docker-test.txt`, `requirements-tested.txt`, `pyproject.toml`: dependency updates (D5)
- `README.md`, `docs/DOCKER.md`, `docs/VERIFICATION.md`: replaced the "not yet verified" statements with the verified status
- `local-verification/`: this report, logs, scripts, screenshots

Detection policy, fixtures, Dockerfile, Compose file and the UI were **not** changed.

## 6. Security model review

- The service is designed for **one trusted local operator**. The Host check, Origin check and per-process token protect against browser-borne attacks: DNS rebinding, CSRF and cross-origin reads. They are **not authentication**. Any local process or user that can reach `127.0.0.1:8765` can fetch `/`, read the token and mutate the inventory. Do not run it on a shared multi-user host, and never publish the port beyond loopback, attach it to an untrusted Docker network or put a reverse proxy in front of it.
- Inside the container the server binds `0.0.0.0`. Isolation depends entirely on Compose publishing `127.0.0.1:8765`. Changing that to `8765:8765` would expose an unauthenticated service to the LAN.
- Append-only SQLite triggers prevent accidental edits but not a privileged local user. There is no encryption at rest, and the database contains SSIDs/BSSIDs, so treat the volume and exports as sensitive.
- The CSP allows `'unsafe-inline'` scripts because the UI is a single inline page. All rendering uses `textContent`, which limits the impact.

## 7. Remaining limitations and recommendations (not defects fixed here)

1. ~~No Compose `mem_limit` / `pids_limit`.~~ Resolved in §9: `mem_limit: 512m`, `memswap_limit: 512m`, `pids_limit: 128`. Peak was measured for a maximum-observation JSON import only; a maximum-size 32 MiB pcap was not measured.
2. Builds are not reproducible: tag-based base image and an unhashed transitive set. Pin by digest and use a hashed lock if the build must be reproducible.
3. The Debian base-image OS packages were not CVE-scanned (no image scanner available offline). Run `docker scout cves` or Trivy before wider use.
4. Run output hashes depend on recorded-time snapshots, so the same demo seeded in two databases gives different hashes. This is by design (bitemporal); replay is verified per database.
5. The parser has not been cross-validated against real captures, and no fuzzing campaign, load test, live RF path, Kismet comparison or empirical evaluation was run. All of these stay **NOT RUN**.
6. Accessibility was not formally audited; only basic semantic roles were seen in the accessibility tree.

## 8. Launch instructions (owner)

From the `CORNSWEET` directory, with Docker Desktop running in Linux-container mode:

```powershell
docker compose up --build -d
docker compose ps
```

Open http://127.0.0.1:8765/ once `ps` shows `(healthy)`. The operational workspace starts empty and lives in the `cornsweet_workspace` volume. Stop the service without losing data with `docker compose down` (never add `-v`).

Optional synthetic demo in its own workspace (stop the main project first; both use port 8765):

```powershell
docker compose -p cornsweet-demo up --build -d
docker compose -p cornsweet-demo exec -T cornsweet python -m cornsweet --db /data/cornsweet.sqlite3 demo
```

Container test suite:

```powershell
docker build --target test -t cornsweet:0.1.0-test .
docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --cap-drop ALL --security-opt no-new-privileges cornsweet:0.1.0-test
```

### QA workspace disposition

The `cornsweet-qa` service was stopped with `docker compose -p cornsweet-qa down`. Its volume `cornsweet-qa_workspace` (synthetic demo plus QA records only) and both images were **kept**. To remove them later, run `docker volume rm cornsweet-qa_workspace`.

## 9. Follow-up (2026-12-11): Compose resource limits and operator UI v2

### 9.1 Resource limits (`compose.yaml`, `logs/24-limits-and-load.txt`)

| Check | Result |
|---|---|
| `compose.yaml` | `mem_limit: 512m`, `memswap_limit: 512m` (no swap), `pids_limit: 128` |
| Container HostConfig / cgroup | `Memory=536870912`, `MemorySwap=536870912`, `PidsLimit=128`; `memory.max=536870912`, `memory.swap.max=0`, `pids.max=128` |
| Maximum-observation import (20,000 synthetic observations, 5.6 MB JSON) | HTTP 200 in 2.1 s; cgroup `memory.peak` 125 MiB (44 MiB before); `oom=0`, `oom_kill=0`. 512 MiB leaves about 4× headroom |
| Idle after restart | 49 MiB / 512 MiB, 3 PIDs |
| Not measured | A maximum-size (32 MiB, 100,000-packet) pcap import |

New static test `tests/test_ui_static.py::test_compose_sets_memory_and_pid_limits` (skipped inside the test image, which does not contain `compose.yaml`).

### 9.2 Operator UI v2 (`cornsweet/ui.html`)

The single-file UI was redesigned against the existing API. There are no API, CSP or detection-policy changes.

- **Workflow navigation:** Approved inventory → Import evidence → Findings → Change review. The page location is kept in the URL hash, and the nav shows a pending-review count and a health indicator.
- **Import:**
  - drag-and-drop, plus an explicit evidence-source choice with no default;
  - client-side size check;
  - the Analyze button stays disabled until a file and a source are chosen.
- **Findings:**
  - run list with per-run verdict tallies, and a proportional verdict bar;
  - events sorted suspicious → inconclusive → consistent;
  - every reason code explained in plain language;
  - approved vs. observed values compared field by field, with mismatches highlighted;
  - supporting frames, copy-hash, replay verification and JSON/CSV download;
  - a hatched banner on synthetic runs.
- **Inventory:** labelled forms with inline validation (BSSID format, required fields, integer ranges), plus a register grouped by SSID and BSSID that shows a version timeline with changed fields highlighted.
- **Change review:** the raw-JSON textarea is replaced by a structured decision form (reject or approve).
  - Approval is prefilled from the **current approved version**, never from the capture.
  - It refuses a no-op approval.
  - The server-side checks are unchanged.
- **Branding:** palette and rail symbol from the CORNSWEET Hybrid Master Kit. Per the kit's guidance for small sizes, the utility vector was used, embedded inline because the CSP blocks image loads; its wifi arcs were recoloured white for the dark rail.
- **Safety:**
  - All data is rendered through DOM nodes and `textContent`.
  - New static tests check that the UI uses no HTML-parsing sinks and loads nothing remote.
- **Large runs:** the observed-AP table is built only when opened, capped at 250 rows and filterable. With 20,000 APs, opening a run went from 3,041 ms to 61 ms.
- **Responsive and accessible:** works on mobile (375 px, no horizontal overflow); visible focus, `aria-live` toasts, and reduced motion respected.

**Browser verification (real Chromium, built-in pane):**
- **Native scratch database:**
  - every view rendered;
  - the import flow was driven through the real UI;
  - change review was exercised on a disposable database only, with an input file named `QA-UI-TEST-not-a-measurement.json` (sensor `qa-ui-test`);
  - it covered validation errors, the no-op guard and an approval that recorded profile version 5.
  
  That record is a UI test, not a measurement, and the scratch database lives outside the project.
- **QA container:** every view rendered, with no console errors.

Screenshots: `screenshots/06–10`. Screenshots 09 and 10 were taken before the brand palette was applied.

Tests:
- host: 48 passed (`logs/22`);
- hardened container: 47 passed, 1 skipped (the Compose test, by design; `logs/23`).

### 9.3 D6: QA workspace lost its run records silently (investigated; storage-layer cause not reproduced)

**Symptom.** When the QA stack was restarted for this follow-up, `cornsweet-qa_workspace` still held its 2 network and 5 profile versions, but **0 runs, candidates, reviews and imports**. Earlier logs (`logs/07`, `logs/11`, `logs/20`) show 8 or more runs persisting across restart, `down`/`up` and an image upgrade. `/healthz` still returned 200, and the UI simply showed an empty history.

**Forensics** (read-only, on a copy of the database):
- The volume (created 13:36:56Z) and the database file (born 13:36:58Z) are the originals.
- The file was last modified at 13:51:10Z, shortly before the earlier session ended.
- `PRAGMA integrity_check` reports **pages 12–22 "never used"**. These are orphaned pages that are not on the freelist (`freelist_count=0`), and they still contain the old run payloads (`C0.json`, `C6.json`, …).
- The `runs` b-tree root is an empty leaf.

So the newer version of the root page was lost while its child pages survived. That is a lost write below SQLite. Neither an application `DELETE` nor `DROP TABLE` produces it, because a drop puts pages on the freelist. The app already runs SQLite with `synchronous=FULL` in WAL mode (verified in the container), so every commit was fsynced.

**Timeline** (from Windows and Docker Desktop logs):
- Windows did not sleep, reboot or crash after the earlier session.
- The Docker VM shut down gracefully at 13:58:45Z ("disks synced").
- Docker Desktop was relaunched and then quit at 15:09Z.
- The VM's 1 TiB data disk reported `EXT4-fs (sdd): recovery complete` at that boot. It does so at **every** Docker Desktop boot in the logs, including later boots that lost nothing, so that message alone is not the cause.

**Reproduction attempts** (both on disposable volumes, 7 synthetic demo runs plus later in-place writes, as in the QA session):

| Attempt | Result |
|---|---|
| (1) Hard-terminate the Docker VM (`wsl --terminate docker-desktop`) 2 s after the writes | Not reproduced. 7 runs, integrity ok |
| (2) `down`, wait 90 s, `docker desktop stop` / `start` (the same graceful path as 13:58Z) | Not reproduced. 7 runs, integrity ok |

**Conclusion.** The root cause is **not determined**. The evidence points to the Docker Desktop/WSL2 storage path rather than CORNSWEET code, but it could not be reproduced on demand.

**Fix in CORNSWEET (D6): make this failure loud instead of silent.**
- New `Store.integrity()` runs `PRAGMA integrity_check`.
- `create_app` checks once at startup and logs the problems.
- `/healthz` then returns **503** `{"status":"unavailable","reason":"integrity"}`, so the container goes `unhealthy`.
- The UI health indicator reads "Database integrity check failed".

**Verification** (`logs/25-integrity-check.txt`):
- Regression test `test_d6_damaged_database_reports_unhealthy` reproduces the exact QA damage: runs root reset to an empty leaf, children orphaned. Against the code before the fix, that database returned 0 runs and `/healthz` 200.
- On the real damaged QA volume, the fixed image is `unhealthy` (HTTP 503) and logs "Page 12: never used …".
- A healthy control volume stays at 200.

**Limits.**
- The check runs at startup only.
- It detects structural damage. It cannot detect a loss that leaves an older but self-consistent database.
- The UI integrity message was not exercised in the browser.

**Recommendation:** back up the volume (stopped service, including sidecar files) before Docker Desktop updates or restarts. See `docs/DOCKER.md`.

Tests:
- host: 49 passed;
- hardened container: 48 passed, 1 skipped (`logs/25`).

### 9.4 QA disposition

The QA stack was stopped with `docker compose -p cornsweet-qa down`. The volume was kept **as forensic evidence of D6**: it holds the damaged database plus one synthetic load-test run. The two disposable repro volumes, created for the reproduction attempts and containing synthetic demo data only, were removed. Test image tag: `cornsweet:0.1.0-test`.

## 10. Rename to FiRasa (follow-up)

The project was renamed from CORNSWEET to **FiRasa** after this verification. Sections 1–9 and the files in `logs/` and `screenshots/` are historical records: they keep the old name, commands and image tags as they were executed.

What changed:
- **Package and CLI:** `cornsweet` became `firasa` (`python -m firasa`). The request header is `X-FiRasa-Token`.
- **Data:** the default database file is `firasa.sqlite3`. When only a `cornsweet.sqlite3` exists beside it, it is opened in place, not replaced; a regression test covers this.
- **Compose:** the project name is fixed to `firasa`, so the default volume is `firasa_workspace`. `docs/DOCKER.md` explains how to copy data from an old default volume.
- **Synthetic demo:** the fictional network is now `FIRASA-DEMO`. `examples/synthetic-*.json` were regenerated from the demo, and are still synthetic.
- **UI:** it uses the FiRasa Essence Mark brand kit v1.0: logo, palette, system fonts, and status glyphs alongside the status colours.
- **Tab icon:** the kit's 16 px icon is served at `/favicon.svg`, switching to the dark variant in dark mode. The only change to the content security policy is `img-src 'self'`, which allows same-origin images and nothing else: no `data:` URIs and no remote hosts. A test checks the route, its content type and the policy.

## 11. Live scanning and multi-page UI (follow-up, 2026-12-12)

Live scanning is now the primary mode. Offline analysis is unchanged.

- `firasa/scanner.py`: Windows Native Wi-Fi API through ctypes (`WlanScan`, then `WlanGetNetworkBssList` with raw information elements), with a Linux `nmcli` fallback (the `netsh` text fallback was removed in section 13). Raw elements are parsed into the existing observation format plus fingerprint traits. A scan is a normal OS scan request; there is no monitor mode, injection or connection.
- `firasa/core.py`: append-only `scans`, `fingerprints` (unique hash) and `sightings` tables. A scan touching a protected network also writes a `live-scan` assessment run through the existing policy.
- `firasa/twins.py`: per-name evil-twin signs (see the user guide table).
- API: `GET /api/scan/status`, `POST /api/scan` (token required; 409 while a scan runs; 503 when scanning is unavailable), `GET /api/scans`, `/api/scans/latest`, `/api/scans/{id}`, `/api/aps`, `/api/aps/{bssid}`. CLI: `scan`, `scan-status`.
- UI: Scan (home), Evil twins (dark comparison view), Fingerprints (library with version history), Inventory (with prefill from a scanned access point), and an Offline analysis group.

Executed checks:

- Host tests: 58 passed. New `tests/test_scanner.py` uses fictional addresses and synthetic element bytes only.
- Container test image: 57 passed, 1 skipped. In the runtime image `backend_status()` reports scanning unavailable with an explanatory reason.
- Real hardware (Windows 11, built-in Intel adapter plus a USB Realtek RTL8188FTV): CLI and browser scans completed (10 and 5 access points). The browser check covered every new page, the twin comparison rendered from a fictional in-browser result, the inventory prefill, and a 375 px layout with no horizontal overflow. No nearby network names or addresses are recorded in this report or the repository; scan databases were kept outside the project.
- Not executed: a real evil twin (no authorized test access point was set up), Linux `nmcli` on hardware, and macOS (no scanning backend).

## 12. Live evil-twin test with the PC hotspot (2026-12-12)

Owner-authorized test on the owner's own two networks: the Windows Mobile Hotspot broadcast a copy of each name with a random WPA2 password, and FiRasa scanned with a separate USB adapter. Both copies were flagged with strong evil-twin signs (unapproved address in a complete inventory, plus a hardware-fingerprint difference), and the live-scan assessment runs marked the hotspot suspicious. Baseline and after-test scans showed no signs. The test found two defects, both fixed with a regression test (`test_cipher_difference_flags_only_the_unapproved_copy`): the approved router was flagged together with the twin, and cipher-suite differences inside WPA2 were not reported. Host tests after the fix: 59 passed. Evidence with the owner's network names is kept in `live-twin-test/`, which is not committed. Not covered: open copies (Windows hotspots require WPA2), cloned addresses, 5 GHz.

## 13. Action plan from the stakeholder reviews (2026-12-12)

Commits adfeef4 (detection and hardening), efcb970 (guided UI, vocabulary, strict CSP), e36f7bf (retention, purge, forget, licence and policies) and a0d6f29 (supply chain, CI, background scanning, alerts, Kismet import, fuzzing). Everything below was executed in this session unless marked otherwise.

**Changes**
- Detection: per-sighting fingerprints; vendor elements compared by OUI; new signs NEW_ADDRESS, CLONED_ADDRESS, CLOCK_MISMATCH and MIXED_ALPHABETS; band-aware hardware comparison; lookalike skeletons for Cyrillic, Greek, digits and Arabic/Persian/Urdu letter forms; signs name the access point they point at; known-neighbour acknowledgements keyed to the fingerprint hash.
- Hardening: token required on every `/api/*` call; CSP without inline script or style; bounded Native Wi-Fi reads; 4 MiB JSON cap; one import at a time; `netsh` text fallback removed.
- Privacy: 90-day default retention (0 to 3650 days, configurable), daily purge with tombstones, per-address forget, live-scan runs keep only inventory names.
- Background scanning in the server with alerts for new or changed flags; Kismet `.kismet` log import (packets table only, in memory, query-only).
- Supply chain: base image pinned by digest; runtime, test and build dependencies hash-locked and installed with `--require-hashes`; `pip-audit` found no known vulnerabilities in the locks. CI workflow added (not executed here: there is no GitHub remote in this checkout).
- mypy was not added: the code has no type annotations, so it would check almost nothing without a typing pass. ruff (pyflakes, bugbear) covers the defects it would catch first.

**Results**
- Host (Windows 11, Python 3.12): 107 passed. `ruff check`, `ruff format --check` and `prettier --check` clean.
- Python 3.11.18 (python:3.11-slim container, direct pins): 107 passed on the final code. An earlier run during development had 2 failures from a test expectation that had not yet been updated; it is not counted.
- Container (`docker build --target test`, hash-locked, `--network none`): 106 passed, 1 skipped (the Compose check, which needs the host). The runtime image installs FiRasa 0.1.0 with `License-Expression: MIT`, runs as UID 10001, and leaves no build files in `/app`.
- Seeded fuzzing: 3,000 mutated PCAP/PCAPNG inputs, 1,500 damaged Kismet logs and 5,000 random element and nmcli inputs. It found two unhandled errors in damaged Kismet logs (SQLite "malformed" and invalid UTF-8); both are now reported as invalid input.
- Real adapter (USB, Windows Native Wi-Fi), scratch database, counts only: 3 scans before the OUI fix showed one false FINGERPRINT_CHANGED from vendor element rotation; 3 scans after it, 14 access points each, 0 signs. Final check: one CLI scan and one scan through the background scanner code, 9 access points each, 0 signs, 0 alerts. Beacon clock spread under one address stayed at or below 1.67 s.
- Browser (fictional seeded database): all 7 pages render with no console errors and no horizontal overflow at 375 px; acknowledgement and undo, lookalike comparison, security picker, retention form, forget and the alerts panel work.

**Not done here (needs the owner or other equipment)**
- User interviews or usability sessions with real users.
- A side-by-side benchmark against Kismet in monitor mode, and an independent lab run of `docs/LAB_TEST_PROTOCOL.md`.
- Hardware tests of CLONED_ADDRESS (needs a device that can clone a BSSID) and of an open copy on separate hardware; these signs are covered only by fictional tests.
- The root cause of the lost runs in D6 (the integrity check detects it; the cause was not reproduced).

## 14. Portable builds and release workflow (2026-12-13)

**Added**
- `firasa/launcher.py` (`firasa-app`, and the packaged `FiRasa` program):
  - With no command, it starts the server, opens the browser and stops when its window closes. If FiRasa is already running, it opens that instead; if the port is taken by something else, it picks a free one.
  - With a command, it runs the normal command line against the same database.
  - Data goes in `%LOCALAPPDATA%\FiRasa` or `~/.local/share/firasa`; with `--portable` or a `portable.txt` marker, in a `FiRasa-data` folder beside the app.
  - `--check` is a self-test that fetches the page, assets and API.
- PyInstaller folder build (`packaging/firasa.spec`) with an app icon and Windows version details. It is a console app, because the console window is the stop control.
- `packaging/make_release.py` builds the zip with fixed timestamps, the AppDir and the checksums, and fetches build tools only if they match their pinned SHA-256.
- `packaging/build_appimage.sh` builds in Debian 11 (glibc 2.31), using appimagetool 1.9.1 and type2-runtime 20251108, both pinned by SHA-256.
- Hash locks for the app build on Windows and Linux and for the release tools. `pip-audit` found no known vulnerabilities in any of them.
- `.github/workflows/release.yml` runs on a version tag:
  - full CI;
  - Windows zip and AppImage, each self-tested;
  - wheel and sdist;
  - checksums and build provenance attestation;
  - the GitHub Release itself.
  Actions are pinned to commit SHAs. CI also builds the Windows app on every push. Both workflows pass actionlint 1.7.7. Neither has run on GitHub: there is no remote.
- The scanner gives system tools the original `LD_LIBRARY_PATH` when running from a bundle.

**Results** (executed here)
- Windows zip (~16 MB), built from a fresh venv with only the hash lock:
  - extracted like a user would, it passes the self-test;
  - portable mode wrote data beside the app;
  - the exe shows its product and version details;
  - all 7 pages load from the packaged app with no console errors;
  - one real scan through the exe found 4 access points (counts only).
- AppImage (~15.6 MB) passes the self-test as a non-root user on Ubuntu 20.04, Ubuntu 24.04, Debian 12 and Fedora 43, each in Docker without FUSE, so run through extract-and-run.
  - With NetworkManager installed, `nmcli` ran from inside the bundle. The scan was refused cleanly because no NetworkManager service runs in a container.
- Wheel: `pipx install "...whl[web]"` gives working `firasa-app` and `firasa` commands; the wheel includes the UI files and the licence.
- Host suite: 115 passed.

**Not verified**
- AppImage scanning on a real Linux machine with Wi-Fi.
- Mounting the AppImage through FUSE on a desktop.
- SmartScreen behaviour for a downloaded, unsigned zip.
- A real run of the release workflow on GitHub.
