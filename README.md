# CORNSWEET

**Local, change-aware wireless AP identity assessment** · v0.1.0

CORNSWEET evaluates AP advertisements against independently approved wireless configuration records. It separates observed profile consistency, authorization context, sensor evidence quality, and review status. It does not authenticate physical transmitters, infer malicious intent, establish wired-network attachment, or claim that an unobserved AP is absent.

This is a runnable **offline-first research prototype**, not a validated production WIDS. Native monitor-mode operation and physical lab benchmarking remain pending. A local directory handoff supports incremental processing of finalized, authorized capture exports. No packet transmission, raw client traffic inspection, credentials, payload retention or client tracking is provided.

## Docker quick start (recommended for local deployment)

Requires current Docker Engine / Docker Desktop with Linux containers and Compose v2. From this directory:

```sh
docker compose up --build -d
docker compose ps
```

Open **http://127.0.0.1:8765/** once healthy. The operational database starts empty and persists in a named volume. See [Docker deployment](docs/DOCKER.md) for a separate synthetic demo workspace, test image, security boundaries and troubleshooting. The container does not implement wireless radio access. The image build, Compose lifecycle, persistence and browser workflow were independently verified on Docker Desktop 29.9.2 (Linux containers, x86_64); see [local verification report](local-verification/REPORT.md).

## Quick start (Windows, Linux, macOS)

Requires Python 3.11+. Extract the ZIP and open a terminal in the `CORNSWEET` directory. The CLI uses only the Python standard library.

```sh
python -m cornsweet --db workspace/demo.sqlite3 demo
python -m cornsweet --db workspace/demo.sqlite3 runs
python -m cornsweet --db workspace/demo.sqlite3 show 5
python -m cornsweet --db workspace/demo.sqlite3 replay 5
```

The demo uses synthetic metadata only; it does not represent real captured traffic, physical experiments, or measured attack-detection performance. It needs a fresh database; use a different filename to rerun.

### Local web workspace

Create a virtual environment, activate it using your operating system's normal activation method, then:

```sh
python -m pip install -e '.[web]'
python -m cornsweet --db workspace/demo.sqlite3 serve
```

Open **http://127.0.0.1:8765/** in your browser. Use the Captures, Approved inventory, Findings, and Change review tabs. The app is intended for one trusted local operator and must not be exposed on a public or shared network. It has no multi-user authentication. Browser controls use a per-process request token, host/origin checks, text-only rendering of untrusted records, and security headers. The service runs without administrative privileges.

### Analyze your own authorized recordings

Use a separate workspace; do not use the synthetic demo inventory for real recordings. Register the protected network and independently approved AP records first. Examples are in `examples/`, and all sample identities are fictional. Set the SSID, claimed BSSID, expected security policy, and effective date using independent configuration records; set `complete` only if the inventory is independently known to be complete. See `docs/USER_GUIDE.md` for details.

```sh
python -m cornsweet --db workspace/lab.sqlite3 init
python -m cornsweet --db workspace/lab.sqlite3 group-add examples/network.json
python -m cornsweet --db workspace/lab.sqlite3 profile-add examples/profile.json
python -m cornsweet --db workspace/lab.sqlite3 analyze YOUR_AUTHORIZED_CAPTURE.pcapng
python -m cornsweet --db workspace/lab.sqlite3 runs
```

The examples are for format demonstration; replace their values before real use. Input is limited to 32 MiB, 100,000 packets and 20,000 AP observations per import. Raw input is not retained by the application. Keep originals separately if independent packet-level verification is required. Supports ordinary raw 802.11 and Radiotap PCAP, and the timestamped Enhanced Packet Block subset of PCAPNG. See the compatibility limits in `docs/ARCHITECTURE.md`.

### Incremental authorized-export handoff

A local producer may place completed authorized recording files or normalized AP metadata files in a dedicated directory. Place finalized files there atomically (rename from an external temporary directory); do not use a file that is still being written. The `watch` command processes new finalized files and deduplicates exact file hashes. It does not configure radio hardware or acquire traffic. This is batch handoff, not frame-level live monitoring.

```sh
python -m cornsweet --db workspace/lab.sqlite3 watch authorized_exports --once
```

Remove `--once` to monitor the handoff directory continuously; stop with Ctrl+C. The directory must exist and be writable only by trusted operators. The web Captures view refreshes periodically and supports manual refresh.

### Verification and evaluation

```sh
python -m pip install -e '.[test]'
python -m pytest -q
python -m cornsweet --db workspace/demo.sqlite3 evaluate fixtures/manifest.json
```

The evaluation command compares a basic allowlist, a frozen first-profile variant, and the full version-aware detector using complete test sessions and reports abstentions as misses for positive recall. It refuses duplicate capture hashes across partitions and mixed synthetic/recorded test data. These are session-level feasibility metrics, not the proposal's complete event-level statistical evaluation. Kismet has not been executed or benchmarked. Do not use demo metrics in an academic report as empirical results.

### Project documents

- `docs/ARCHITECTURE.md`: decisions, contracts, detection policy, security boundaries and limitations.
- `docs/USER_GUIDE.md`: workflow and exact record formats.
- `docs/RESEARCH_AND_VALIDATION.md`: research hypothesis, experimental protocol, requirement traceability, limitations and release gates.
- `docs/VERIFICATION.md`: actual tests and environment results.
- `docs/AGENTS.md`: independent review instructions for subsequent engineering.
- `examples/synthetic-evaluation.json`: generated software smoke evaluation; not real-world performance.

## Project status

The offline software, CLI, versioned trust store, local HTTP API/UI and synthetic evaluation harness are implemented. Physical radio control, direct Kismet/TShark integration, independent decoder validation, real lab data and statistically supported comparative claims are **not complete**. This release is not a substitute for a correctly configured WLAN authentication or managed WIDS solution. The original CY331L proposal remains the academic source of truth; obtain instructor approval for any scope or methodology changes.
