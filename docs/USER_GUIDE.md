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

The Scan page asks the operating system's Wi-Fi service for an ordinary scan through each selected adapter and repeats it for the chosen number of passes. Each access point's fingerprint (name, security suite, management-frame protection, Wi-Fi capabilities, beacon interval, supported rates, vendor tags, country) is hashed and stored once; every pass stores a sighting with signal and channel. Signal and channel are not part of the fingerprint, because they change with distance and channel planning. All scan tables are append-only.

Evil-twin signs per network name:

| Sign | Level |
|---|---|
| Access points with the same name use different security (for example, one is open) | strong |
| Address not in an inventory marked complete | strong (some if the inventory is partial) |
| Approved address advertising settings that differ from its approved record | strong |
| A known address's fingerprint changed to weaker security | strong (some for other changes) |
| Management-frame protection differs between access points | some |
| Different hardware signatures (vendor tags, rates) under one name | some |
| Name differs from another nearby name only by lookalike characters | some |

When a scan sees a protected network from the inventory, it also creates an assessment run with provenance `live-scan`, judged by the same policy as imported evidence, so changes on approved access points reach Change review. A scan spans at most one 30-second assessment window; FiRasa waits for the next window if needed. Scans sample only the channels the adapter visited, so an access point missing from a scan is never treated as gone.

## 2. Analyze authorized evidence

The UI accepts `.pcap`, `.pcapng`, and `.json`. Select the true provenance. JSON fixtures use this schema:

```json
{"provenance":"synthetic","observations":[{"timestamp":1760000001,"packet":1,"sensor":"test","ssid":"LAB","bssid":"02:00:00:00:00:01","security":"open","pmf":"disabled","channel":6,"protocol":null,"beacon_interval":100,"quality":"adequate"}]}
```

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

For approval, use `decision: approved`, independent `operator` and `source`, and a full `profile` object with the same identity and independently established expected configuration and effective date. Do not copy a candidate blindly. CLI: `python -m firasa --db workspace/lab.sqlite3 review CANDIDATE_ID review.json`. If another applicable version supersedes the candidate, reassess before approving. Synthetic input deliberately cannot create operational candidates; test that workflow with approved actual records only. Review form currently uses JSON to make complete profile input explicit.

## 5. Export and replay

```sh
python -m firasa --db workspace/lab.sqlite3 export 1 --format json --out run-1.json
python -m firasa --db workspace/lab.sqlite3 export 1 --format csv --out run-1.csv
python -m firasa --db workspace/lab.sqlite3 replay 1
```

IDs are local to your database. JSON includes profile snapshot and output hash. CSV is event summary, not raw evidence. Raw input SHA-256 can be checked against an independently retained capture. A replay mismatch or unsupported historical engine version means reproduction has not been established.

## 6. Troubleshooting

No results: verify protected group registration, effective dates, supported capture format, and capture statistics; no results do not mean no threat. Unsupported or malformed captures: use a mature independent decoder for verification and export appropriate authorized metadata. Local UI not loading: verify Python web extras, terminal server output, and loopback access. Stop server with Ctrl+C. Back up SQLite with a consistent database backup while stopped (including WAL sidecars if present); do not assume a copy of only the main file during writes is complete. Keep operational workspaces separate from demo workspaces.
