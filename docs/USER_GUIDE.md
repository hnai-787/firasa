# Operator guide

## 1. Establish independent trust

A protected group is an SSID with a documented inventory status. Example (fictional):

```json
{"ssid":"LAB","complete":true,"operator":"Lab administrator","source":"Approved inventory record LAB-01","effective_at":1760000000}
```

Use Unix UTC seconds in CLI files. The UI uses your browser's local date/time and converts to Unix seconds. `complete` should remain false unless an independent inventory confirms all relevant identities. The approved profile is a full record, not a partial update:

```json
{"ssid":"LAB","bssid":"02:00:00:00:00:01","operator":"Lab administrator","source":"Approved configuration LAB-01","effective_at":1760000000,"security":"open","pmf":"disabled","channel":6,"protocol":null,"beacon_interval":100}
```

`open` is an illustrative policy value, not a recommendation for real WLAN security. RSN policy is canonicalized as `RSN:<group-suite-hex>:<sorted pairwise suite hex values comma-separated>:<sorted AKM suite hex values comma-separated>`. A null optional field is not checked. `legacy-or-unknown` is not accepted as an approved security policy. `pmf` may be `disabled`, `capable`, `required`, or null. Verify policy independently rather than copying it from an unknown observation. Record new group/profile versions for approved changes; no trust record is silently overwritten.

## Live scan

The Scan page asks the operating system's Wi-Fi service for an ordinary scan through each selected adapter and repeats it for the chosen scan length (Quick about 5 s, Standard about 14 s, Thorough about 23 s). Each access point's fingerprint (name, security suite, management-frame protection, Wi-Fi capabilities, beacon interval, supported rates, vendor organisations, country) is hashed and stored once; every pass stores a sighting with signal, channel and beacon-clock offset. Signal, channel and clock are not part of the fingerprint, because they change with distance, channel planning and restarts. Vendor tags are compared by organisation (OUI), because a real access point was measured switching vendor element types between beacons and probe responses. All scan tables are append-only.

Each network name gets one of three labels: **Suspicious** (at least one strong sign), **Inconclusive** (only weaker signs) or **No signs found**. No signs is not proof of safety: FiRasa judges only what access points advertise, and a careful copy can look identical.

| Sign | Level | Notes |
|---|---|---|
| Access points with the same name use a different class of security (for example, one is open) | strong | A 6 GHz WPA3-only radio beside a WPA2/WPA3 transition network is normal and not compared |
| Same class of security, but different ciphers or key management | some | |
| Address not in an inventory marked complete | strong (some if the inventory is partial) | |
| Approved address advertising settings that differ from its approved record | strong for security or PMF, otherwise some | |
| A known address's fingerprint changed to weaker security | strong (some for other changes) | |
| The same address seen on two channels in one pass | strong | Two radios are sharing the address |
| Beacon clocks under one address disagree by more than 10 s | strong | Measured drift for real access points stayed under 2 s |
| A new address appears under a name earlier scans saw only from other addresses | some | Not raised when the inventory is complete (UNAPPROVED covers it) |
| Management-frame protection differs between access points | some | |
| Different hardware signature on the same band | some | 2.4 GHz and 5 GHz radios of one router are not compared with each other |
| Name looks identical to another name (Cyrillic or Greek letters, 0 for O, 1 for l, Persian or Urdu letter forms) | some | Case, `-` vs `_`, and accents count as visibly different; names under 4 characters are skipped |
| Name mixes alphabets (for example Latin and Cyrillic) | some | |

Who a sign points at: when the network has approved access points, network-wide signs name the others. Without an inventory, the access point seen in the most earlier scans is the reference and the newcomers are named. When equally established access points disagree (a mixed mesh seen for the first time), no one is named, except for a pair, where both are. For lookalike names, the newer or unapproved name is flagged, never the original.

Every flagged access point has a **What should I do?** panel with advice for its signs and three actions:

- **It is mine: add to inventory** opens the inventory form prefilled from the scan. FiRasa asks for confirmation first, because approving a copy would hide it. Check the address on your router or controller before saving.
- **Mark as known neighbour** hides its signs while its fingerprint stays the same, with an optional note. If the fingerprint changes, the signs come back. **Undo** removes the mark. CLI and API: `POST /api/aps/{bssid}/ack` with `{"kind":"neighbour","note":"..."}` or `{"kind":"revoked"}`.
- **See fingerprint history** shows every version the address has advertised.

On the Evil twins page, a lookalike name is compared column by column with the network it imitates.

When a scan sees a protected network from the inventory, it also creates an assessment run with provenance `live-scan`, judged by the same policy as imported evidence, so changes on approved access points reach Change review. A scan stays inside one 30-second assessment window: FiRasa waits for a fresh window when the planned scan would not fit, and skips remaining passes if the adapter is slow. Scans sample only the channels the adapter visited, so an access point missing from a scan is never treated as gone.

### Background scanning and alerts

Turn on **Scan in the background every** on the Scan page and choose 1, 5, 15, 30 or 60 minutes (the API accepts 1 to 1440). The FiRasa server runs these scans itself, so they continue with the browser closed, for as long as `firasa serve` runs. They use the adapters and scan length selected when the switch was turned on. The setting is saved and resumes after a restart. A background scan never overlaps a manual one: if a scan is already running, that slot is skipped.

After every scan (manual, background or `firasa scan`), an alert is raised for each access point that is flagged and was not flagged the same way in the previous scan. Repeating the same sign does not raise a new alert. Unread alerts appear at the top of the Evil twins page and as a notice in any open page. **Mark all as read** clears them. Alerts follow the retention period, and forgetting an access point deletes its alerts. API: `GET/POST /api/autoscan` (`enabled`, `interval_minutes`, `sweeps`, `adapters`), `GET /api/alerts`, `POST /api/alerts/read` with an optional `upto` alert id.

## 2. Analyze authorized evidence

The UI accepts `.pcap`, `.pcapng`, Kismet `.kismet` logs (up to 32 MiB), and `.json` (up to 4 MiB, because parsed JSON needs many times its size in memory). One import runs at a time. Select the true provenance. JSON fixtures use this schema:

```json
{"provenance":"synthetic","observations":[{"timestamp":1760000001,"packet":1,"sensor":"test","ssid":"LAB","bssid":"02:00:00:00:00:01","security":"open","pmf":"disabled","channel":6,"protocol":null,"beacon_interval":100,"quality":"adequate"}]}
```

A Kismet log is an SQLite database. FiRasa reads only its `packets` table (a real table, never a view), takes the 802.11 frames and decodes them with the same parser as PCAP input; the database is opened in memory, read-only, and nothing else in it is used. Kismet must have packet logging enabled, which is its default for `.kismet` logs. Each frame's Kismet data source becomes its sensor.

Only defined observation fields are retained. `sensor`, `packet`, `timestamp`, `bssid`, and available fields identify evidence. Missing values must remain null, not guessed. `quality` is `adequate` or `partial`; it describes the observation, not the entire environment. Optional `coverage_intervals` list entries contain `sensor`, `channel`, `start`, `end`, `status` (`observed` or `gap`), and `source`. These are explicitly operator-declared and unverified. Example formats in `fixtures/` are synthetic. Never relabel synthetic metadata as a real capture. PCAP raw files can contain other sensitive traffic; restrict access before import and preserve raw files separately only where authorized.

## 3. Investigate findings

- Consistent: observed checked fields match and minimum observation requirements are met. Not authentication.
- Suspicious: observed protected-network policy conflict; investigate rather than declaring an attack.
- Inconclusive: insufficient evidence, a limited discrepancy, incomplete inventory, or missing expected data.

A finding's details contain the applicable profile, observed vs expected values, supporting packet references and capture hash. Observed AP inventory also shows networks outside scope; these are not automatically suspicious. Review status and verdict remain separate. Missing coverage does not establish AP absence.

## 4. Review changes

For rejection, submit a JSON review through the UI or CLI:

```json
{"decision":"rejected","operator":"Lab administrator","source":"Change record not authorized"}
```

For approval, use `decision: approved`, independent `operator` and `source`, and a full `profile` object with the same identity and independently established expected configuration and effective date. Do not copy a candidate blindly. CLI: `python -m firasa --db workspace/lab.sqlite3 review CANDIDATE_ID review.json`. If another applicable version supersedes the candidate, reassess before approving. Synthetic input deliberately cannot create operational candidates; test that workflow with approved actual records only. In the UI, the Change review page shows each candidate's observed and approved values with a form for the full replacement profile; the CLI takes the same review as a JSON file.

## 5. Export and replay

```sh
python -m firasa --db workspace/lab.sqlite3 export 1 --format json --out run-1.json
python -m firasa --db workspace/lab.sqlite3 export 1 --format csv --out run-1.csv
python -m firasa --db workspace/lab.sqlite3 replay 1
```

IDs are local to your database. JSON includes profile snapshot and output hash. CSV is event summary, not raw evidence. Raw input SHA-256 can be checked against an independently retained capture. A replay mismatch or unsupported historical engine version means reproduction has not been established.

## 6. Troubleshooting

No results: verify protected group registration, effective dates, supported capture format, and capture statistics; no results do not mean no threat. Unsupported or malformed captures: use a mature independent decoder for verification and export appropriate authorized metadata. Local UI not loading: verify Python web extras, terminal server output, and loopback access. Stop server with Ctrl+C. Back up SQLite with a consistent database backup while stopped (including WAL sidecars if present); do not assume a copy of only the main file during writes is complete. Keep operational workspaces separate from demo workspaces.
