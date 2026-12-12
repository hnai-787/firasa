# Security policy

## Reporting a vulnerability

Please report security problems privately to the project maintainer rather than in a public issue. Include the version (`firasa --version`), operating system, steps to reproduce and the impact you expect. FiRasa is a student project maintained on a best-effort basis; please allow time for a fix before disclosing.

## Security model

- The web interface binds to `127.0.0.1` only and rejects requests whose `Host` header is not a loopback name.
- Every `/api` call needs a random token created at each launch and embedded in the page; state-changing calls also need a same-origin `Origin`. The page, icon and `/healthz` are the only open paths.
- The Content Security Policy allows only same-origin scripts and styles (no inline code), no remote resources, and no framing.
- Scanning uses only the operating system's Wi-Fi scan. FiRasa never transmits frames itself.
- Capture parsing is bounded: 32 MiB per capture, 4 MiB per JSON file, 100,000 packets, 20,000 observations, one import at a time.
- Database records are append-only through SQLite triggers. Live-scan data can be deleted only by the retention purge or `forget`, which take a lock and write a tombstone. The triggers guard against application bugs, not against someone who can edit the database file directly.

## Out of scope

- Anyone with access to your user account or the database file can read and change the data.
- The container image is meant for analysis only; it cannot scan.
- Detection signs can be evaded by a careful copy that advertises identical settings. FiRasa says so in the interface.
