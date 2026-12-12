# Architecture and decisions

## Goal and threat boundary

Assess whether observed AP advertisements are consistent with independently authorized configuration, while preserving uncertainty and historical knowledge. A claimed BSSID is not a physical identity. Evidence is not proof of an attack. No active wireless interaction, credential collection, client identification, or raw traffic analysis is in scope. The local operator and administrative source records are trusted; capture files and their metadata are untrusted.

## Data flow

```text
Finalized authorized capture or normalized metadata
    -> bounded offline reader -> canonical AP observation records
    -> immutable trust snapshot + policy version -> window assessment
    -> evidence-linked findings / review candidates -> SQLite
    -> CLI / local HTTP interface / exports / evaluator
```

A file handoff adapter can feed exactly the same import function. There is no second detector. A managed hardware backend is a future integration subject to documented sensor capability and privacy verification.

## Why this design

- **Python + SQLite modular monolith:** one process, low concurrency, no remote database or cloud. CLI uses standard library only. FastAPI/Uvicorn is optional for the local UI. Plain HTML/CSS/JS avoids frontend build infrastructure.
- **Decoder choice:** previous research preferred TShark, but this execution environment does not contain it. A narrow bounded offline reader was implemented to make the release executable now. This is a deliberate deviation, not a claim that a new parser is superior. Prefer a mature dissector for expanded format support after a cross-check against real lab captures.
- **No ML:** no representative labeled dataset or evidence that a trained model solves the authorization problem. Deterministic policy is testable and auditable.
- **No graph database:** SSID groups and logical AP identities are simple relational records. BSSID is a claimed logical identity; physical radios and Multiple BSSID/MLD relationships are not modelled.
- **No custom capture driver:** native adapter control was not implemented. Kismet can be the external capture provider: its `.kismet` logs are imported offline (packets table only, decoded by the same 802.11 parser). FiRasa does not control or talk to a running Kismet server.

## Inputs and limits

PCAP classic v2.4 (micro/nanosecond, both byte orders), link types 105 and 127. PCAPNG sections, Interface Description Blocks and Enhanced Packet Blocks, interface timestamp resolution and offset, basic interface FCS restriction. Radiotap version 0 with basic field alignment, optional flags/channel/signal. Unsupported link types and packet blocks are counted when encountered in PCAPNG. Obsolete/timestamp-free packet blocks are not decoded. Raw link-level FCS variants, malformed headers, Multiple BSSID advertisements, some non-UTF-8/hidden SSIDs, modern extension elements, and specialized link types are unsupported or yield partial/no observations. This is not a complete 802.11 protocol dissector. No actual FCS calculation; a driver-reported bad FCS flag is rejected. Frame-level errors do not silently become matches. Structural capture errors reject the import.

Only beacon/probe-response advertisement metadata is retained. The destination/client address is not stored; non-management and other management subtypes are ignored. Protocol summary is selected capability presence, not a full fingerprint. Radio values are descriptive context. No packet bytes are persisted. AP SSIDs/BSSIDs may still be sensitive; keep the database and exports private. Local filesystem access controls protect the workspace; there is no encryption at rest or tamper-resistant external log.

Limits: 32 MiB input, 100k records, 20k normalized observations, 2k operator-declared coverage intervals. Processing is bounded but in memory, not streaming, and has not been benchmarked against high-volume deployment. Databases accumulate records until operator archives/removes them. There is no automatic retention schedule or production resource guarantee.

## Trust and policy

`groups` and `profiles` append records with effective time (when the configuration applies) and recorded time (when the operator registered it). A run snapshots records known at its selected as-of time. Per observation, choose the most recent effective record, breaking ties by recorded time and row ID. A retroactive approval cannot mutate an already stored run. This is bitemporal bookkeeping, not independently authenticated administrative evidence.

Assessment windows: 30 seconds, grouped by SSID, claimed BSSID, applicable group version and applicable profile version. A provisional minimum of two valid observations supports positive policy discrepancies. This is a fixed uncalibrated rule, not a confidence probability or scientific optimum. Repeated advertisements are not independent physical evidence. A suspicious verdict means a protected-network policy conflict, not confirmed impersonation. A single strong discrepancy is shown as inconclusive; channel/protocol/interval-only differences are review candidates, not attack proof. A complete approved inventory plus repeated valid observations of an unregistered identity claiming its protected SSID is suspicious; an incomplete inventory produces inconclusive. Missing expected fields prevent a consistent verdict. Unknown group observations are inventoried but not assessed. Hidden SSID with a uniquely known claimed BSSID may be considered with partial evidence. A completely indistinguishable clone will yield the same result as a matching legitimate advertisement; that is unavoidable in this model.

Coverage is unknown for ordinary packet-only input. Optional coverage intervals in normalized metadata are operator declarations, not inferred radio measurements; known gaps annotate a finding but never hide observed policy conflicts. No absence inference. Coverage does not guarantee reception. The implementation does not calculate channel dwell from radio hardware.

Review candidates are separate from verdicts. Approval requires explicit operator, independent source, full approved profile and compatible current prior version; stale review is refused. Rejection leaves trust unchanged. Synthetic runs never feed the operational candidate queue. Historical runs, groups, profiles and reviews have SQLite update/delete guards, but a privileged local user can alter the database. Multiple window-level candidates can describe the same underlying change; consolidation and long-run workload evaluation remain open.

## Storage and reproducibility

SQLite WAL, foreign keys, transactional approvals. Tables: groups, profiles, runs, candidates, reviews, imports. Each run stores normalized input, policy/trust snapshot, output and output digest. Reasons refer to packet number, sensor ID, timestamp and capture SHA-256, with up to 20 references per reason plus count. Replays reject unsupported engine/policy versions; this release guarantees reproducibility within the same engine version, not backward compatibility with future versions. Exports contain snapshot and output or event CSV with spreadsheet formula escaping. The SHA-256 identifies input, but is not a signature.

## Security and release boundary

Single trusted local operator only. Loopback binding; host/origin/request token checks; bounded request bodies; no CORS; no shell invocation; safe text rendering; file export names controlled by service. Do not expose service on LAN/Internet. No complete external penetration test, dependency audit, parser fuzzing campaign, or concurrent stress benchmark has been completed. Raw files should be independently verified with a mature dissector before research use.
