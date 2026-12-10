# Research and validation plan

## Problem, literature and falsifiable hypothesis

A static wireless identity monitor may confuse legitimate configuration changes with suspicious deviations. Passive public advertisements cannot authenticate a physical transmitter, and sensor coverage limits what can be inferred. The proposed contribution is versioned independent authorization plus evidence-quality-aware assessment. Whether it improves on current tools remains an open hypothesis, not an established novelty claim.

Primary starting sources (official documentation and proposal references):
- NIST SP 800-153, WLAN security lifecycle: https://csrc.nist.gov/pubs/sp/800/153/final
- MITRE ATT&CK DET0379, established Evil Twin indicators: https://attack.mitre.org/detectionstrategies/DET0379/
- Kismet Linux Wi-Fi sources, capture lifecycle: https://www.kismetwireless.net/docs/readme/datasources/wifi-linux/
- Kismet device rules: https://www.kismetwireless.net/docs/readme/configuring/device_rules/
- Radiotap field specification: https://radiotap.org/fields/defined
- Wireshark capture formats: https://www.wireshark.org/docs/wsug_html/
- ETGuard, prior fingerprinting research: https://arxiv.org/abs/1903.05843
- WiMapper (proposal reference): https://doi.org/10.1109/ACCESS.2026.3682631
- Banakh (proposal reference): https://doi.org/10.3390/fi18100539

These sources motivate the work; no exhaustive systematic review or executable comparison has yet established novelty. Kismet already provides mature device rules, capture and baseline features, so an appropriate comparator must be configured fairly. Verify publication metadata and full text before submission.

**Hypothesis:** Independently documented configuration versions reduce operational false alerts and/or review burden under benign changes without materially reducing suspicious-event recall. Observation-quality metadata should prevent unsupported conclusions without erasing positive conflict evidence. The original five-percentage-point recall margin is provisional and requires instructor agreement and adequate session-level uncertainty analysis.

## Experimental protocol

Follow the proposal's controlled, authorized environment only. No client associations or payload/credential collection. Use three lab-owned APs, one additional lab-owned test device, and a compatible passive sensor if permitted. This package does not provide attack simulation or radio operation tooling. Obtain authorized recorded condition data or approved lab measurements separately. Maintain independent ground truth; never label a condition from detector output. Document AP models, sensor, driver/firmware, location class, session times, configurations and verified changes, coverage interruptions, condition and operator. Store raw data separately with controlled access; pseudonymize shared artifacts consistently.

Proposed seven conditions: C0 authorized multi-AP baseline; C1 documented benign change; C2 unexpected protected identity; C3 conflicting claimed identity evidence; C4 security/PMF policy difference; C5 close matching evidence; C6 incomplete evidence. Use independent authorized captures for empirical assessment. Synthetic metadata examples only test behavior, not wireless physics. Proposal floor: 12 independent 5-minute sessions per condition (84 sessions, 7 hours recording time), preferably across at least three days. Pilot and adjust with instructor. Keep sessions intact, randomize condition order where appropriate, separate development/validation/test by session/day, lock policy and independent trust records before test. A small sample warrants feasibility claims only.

## Required comparisons and metrics

Current evaluator runs an identity-only allowlist, frozen first-profile policy and version-aware policy. It reports session-level precision, recall (abstentions count as misses), F1, classification coverage, review-session rate and bootstrap intervals (resampled sessions). It checks duplicate session IDs/hashes and prohibits mixed provenance. It does not enforce independence of physically related recordings or day-level grouping. Ground-truth labels, authorized AP-hours and partition quality are operator responsibilities. It is a starting evaluation harness, not the full statistical protocol. The fixed comparator shares the same assessment rules with frozen profiles; Kismet is not included. The full evaluator still needs event-level matching, false alert events per AP-hour, day-clustered intervals, detection latency, CPU/memory measurements, and paired non-inferiority analysis. Do not confuse false alert sessions per AP-hour with event-level false alerts per AP-hour.

The synthetic C5 fixture intentionally demonstrates the limit: a matching observation may be classified consistent even when the fixture ground truth is suspicious. The detector cannot know that a completely indistinguishable observation is a clone. Do not interpret the demo results as attack-detection accuracy or a successful hypothesis test. Seven synthetic examples are not statistically independent empirical sessions. Bootstrap values on these fixtures are meaningless for publication.

## Feasibility gates remaining

1. Confirm course AI policy, updated live-monitoring scope, research targets, and lab equipment with instructor.
2. Verify hardware and external sensor export compatibility on authorized lab equipment; compare Kismet and TShark/dumpcap with a narrow decoder on the same recorded inputs.
3. Cross-check all parser-supported metadata with TShark/Wireshark and independent configuration logs. Record unsupported cases; choose mature decoder if it offers better reliability.
4. Demonstrate capability gap against current configured Kismet, not a deliberately weak configuration. If equivalent, revise contribution.
5. Establish independent pre-recorded maintenance context and locked session-separated data. Run comparative evaluation and report all outcomes including negative results.
6. Only then finalize operational live integration, performance claims, research paper and academic report with genuine evidence.

## Original proposal requirements traceability

| Requirement | Release status |
|---|---|
| FR-01 capture import and AP management metadata | Implemented for bounded supported PCAP/PCAPNG subset; independent decoder cross-check pending. |
| FR-02 versioned approved AP profiles | Implemented for SSID/BSSID, security, PMF, selected capability summary and optional channel/interval; no full IE fingerprints or physical identity graph. |
| FR-03 multi-AP groups | Implemented logical SSID groups, separate claimed BSSIDs. Multiple BSSID/MLD relationships not supported. |
| FR-04 approval-gated candidate changes | Implemented transactional review, version preservation and stale review guard. |
| FR-05 observation correlation | Implemented 30-second windows, version/group and sensor evidence references. Full multi-sensor fusion not implemented. |
| FR-06 explainable verdicts and evidence | Implemented policy-conflict semantics, reasons, packet/timestamp/hash references. Thresholds provisional. |
| FR-07 missingness and coverage | Partial: missing data, declared coverage intervals, unknown coverage. No hardware-derived coverage. |
| FR-08 JSON and CSV exports | Implemented. PDF optional and not provided. Full event-level experiment export pending. |
| FR-09 data minimization | AP-only retention, no client payloads/credentials; AP identifiers still sensitive; automatic retention/pseudonymization pending. |
| FR-10 reproducible offline evaluation | Implemented same-version snapshot replay and session evaluation skeleton. Real-data validation pending. |

The proposal's live interface was initially optional; the later product discussion elevated it. Native monitor-mode and frame-level live capture remain unimplemented in this package. The local file handoff is not a substitute for that requirement. A final course submission cannot claim all research or live requirements complete.
