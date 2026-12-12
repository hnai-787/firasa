# FiRasa

**Spot the copy.** FiRasa watches the Wi-Fi networks around you and points out access points that pretend to be one of yours: an open copy of a protected network, a weaker security setting, a cloned address, a name that only looks the same.

It is a defensive, listen-only tool. It asks your computer's own Wi-Fi service for the same scan the network menu runs. It sends nothing else, never connects to anything, and keeps no client data.

> A semester project for Wireless Security. It is a research prototype, not a certified intrusion detection system. A sign is evidence to check, not proof of an attack, and no sign is not proof of safety.

## What it does

- **Live scan.** Every nearby access point, grouped by network name, with signal, channel, security and Wi-Fi generation. Three passes take about 15 seconds.
- **Evil-twin signs.** Each one names the access point it points at and says what to do next:
  - an open or weaker copy of a protected network;
  - the same address heard on two channels at once;
  - a beacon clock that does not match the rest of the network;
  - hardware that differs from its siblings on the same band;
  - a new address under a known name;
  - a lookalike name, including mixed alphabets (Latin, Cyrillic, Greek, Arabic, Persian and Urdu).
- **Fingerprints.** Every access point's capabilities are stored, with each version it has shown over time.
- **Inventory.** Approve your own networks and access points so that anything else under those names stands out.
- **Background scanning and alerts.** Scans run every 1 to 60 minutes while FiRasa is running, even with the page closed. New or changed signs appear as alerts.
- **Offline analysis.** Import authorized captures (`.pcap`, `.pcapng`, Kismet `.kismet` logs, normalized JSON) for an evidence trail with change review.
- **Privacy by default.** Names and addresses of nearby networks are personal data. FiRasa keeps them only on your computer, deletes them after 90 days (you can change this), and can forget one access point on request. See [PRIVACY.md](PRIVACY.md).

## Download

Ready-made builds are on the project's GitHub Releases page. No Python needed:

| File | For | How to start |
|---|---|---|
| `FiRasa-VERSION-windows-x64.zip` | Windows 10/11, 64-bit | Unzip, open the `FiRasa` folder, double-click `FiRasa.exe` |
| `FiRasa-VERSION-x86_64.AppImage` | Linux x86-64 (Ubuntu 20.04+, Debian 11+, Fedora; glibc 2.31 or newer) | `chmod +x FiRasa-*.AppImage`, then run it |
| `firasa-VERSION-py3-none-any.whl` | Python 3.11+ anywhere | `pipx install "./firasa-VERSION-py3-none-any.whl[web]"`, then `firasa-app` |

Both apps are portable: nothing is installed. FiRasa opens in your browser, and a small window stays open while it runs; close it to stop. Data is kept in `%LOCALAPPDATA%\FiRasa` (Windows) or `~/.local/share/firasa` (Linux). Put an empty `portable.txt` beside the app, or start it with `--portable`, to keep data in a `FiRasa-data` folder beside it instead. The same program is also the command line (`FiRasa.exe scan --sweeps 3`). Check downloads against `SHA256SUMS.txt`. The Windows build is not code-signed, so SmartScreen may ask you to confirm the first launch.

## Quick start from source

Requires Python 3.11 or newer, on Windows (Native Wi-Fi) or on Linux with NetworkManager. Run it on the computer whose Wi-Fi adapter should scan.

```sh
python -m pip install -e ".[web]"
python -m firasa --db workspace/live.sqlite3 serve
```

Open **http://127.0.0.1:8765/**, choose an adapter and press **Scan now**. An idle USB adapter is a good choice, because it leaves your connection alone. On Windows 11, allow Location services for desktop apps; FiRasa tells you if Windows refuses.

The same features are available from the command line:

```sh
python -m firasa --db workspace/live.sqlite3 scan --sweeps 3   # scan and print the result as JSON
python -m firasa --db workspace/live.sqlite3 ack 02:00:00:00:00:01 --note "Neighbour's router"
python -m firasa --db workspace/live.sqlite3 retention --days 30
python -m firasa --db workspace/live.sqlite3 forget 02:00:00:00:00:01
```

Offline analysis also runs in Docker (no radio access there). See [docs/DOCKER.md](docs/DOCKER.md).

## How it decides

FiRasa compares access points that share a name, or that imitate one. Its reference is the access points in your inventory. Without an inventory, it uses the one seen longest. A sign is **strong** (Suspicious) when it rarely has an innocent cause, such as a protected network's name on an open access point. It is **some** (Inconclusive) when a real network could also show it, such as a new address after a router upgrade. Marking an access point as a known neighbour silences it until its fingerprint changes. The [user guide](docs/USER_GUIDE.md) lists every sign and what to do about it.

## Limits

- It sees only what the operating system's scan reports. Monitor-mode capture, deauthentication detection and client tracking are out of scope.
- A careful attacker who copies every advertised field and the beacon timing will not be told apart from the real access point.
- The detection rules were checked against fictional fixtures and live scans of the author's own networks. They have not been benchmarked against an independent lab or against Kismet; see [docs/LAB_TEST_PROTOCOL.md](docs/LAB_TEST_PROTOCOL.md) for how to do that.

## Development

```sh
python -m pip install -e ".[web,test]"
python -m pytest -q
ruff check . && ruff format --check .
npx prettier@3 --check firasa/static/
```

To publish a release, set the version in `firasa/__init__.py`, commit, then push a matching tag (`git tag v0.1.0 && git push origin v0.1.0`). The release workflow (`.github/workflows/release.yml`) runs the full CI, builds the Windows zip on Windows and the AppImage in a Debian 11 container (PyInstaller cannot cross-compile), self-tests both (the AppImage on Ubuntu, Debian and Fedora), builds the wheel and sdist, and publishes them with `SHA256SUMS.txt` and signed build provenance. Every build tool is installed from hash-locked files in `packaging/`, and the AppImage tools are pinned by checksum. To build locally, see the comments in `packaging/firasa.spec` and `packaging/build_appimage.sh`.

CI (`.github/workflows/ci.yml`) runs lint, the tests on Ubuntu and Windows with Python 3.11 and 3.13, `pip-audit` on the hash-locked dependencies, and the container tests.

The web app listens on loopback only, checks Host and Origin, requires a per-process token on every API call, and sends a strict Content Security Policy without inline scripts or styles. It is for one trusted local operator; do not expose it to a network.

## Documents

- [User guide](docs/USER_GUIDE.md): workflow, signs, record formats.
- [Architecture](docs/ARCHITECTURE.md): decisions, detection policy, security boundaries.
- [Research and validation](docs/RESEARCH_AND_VALIDATION.md) and [lab test protocol](docs/LAB_TEST_PROTOCOL.md).
- [Verification](docs/VERIFICATION.md) and the [local verification report](local-verification/REPORT.md).
- [Privacy](PRIVACY.md), [acceptable use](ACCEPTABLE_USE.md), [security policy](SECURITY.md).

## Licence

MIT. See [LICENSE](LICENSE). Use FiRasa only on networks and equipment you own or are allowed to test; see [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md).

The original CY331L proposal remains the academic source of truth; get instructor approval for any scope or method changes.
