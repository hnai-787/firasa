# Lab test protocol: evil-twin detection

How to test FiRasa against a real copy of a network without harming anyone. This is the protocol followed for the hotspot tests in `local-verification/REPORT.md`.

## Before the test

1. **Own or be authorised.** Copy only the name of a network you own, or one whose owner has agreed in writing. Never copy a public, workplace or neighbour's network.
2. **Keep it short and quiet.** Plan for a few minutes of broadcasting. Use a strong passphrase on the copy so nobody can join it by accident, and turn it off as soon as the scan is done.
3. **Use a separate database.** Run `firasa --db workspace/lab-test.sqlite3 ...` so the test does not mix with your real history.
4. **Write down the plan:** which network, which device makes the copy, the expected sign, and the time window.

## Procedure

1. Baseline: scan twice with only the real network on (`firasa --db workspace/lab-test.sqlite3 scan --sweeps 3`). The real network should show **No signs found**.
2. Optional: register the real network and its access point in the inventory, from your router's admin page rather than from the scan.
3. Turn on the copy (for example a phone or Windows Mobile Hotspot with the same name).
4. Scan again. Record the label, the signs and which access points they name.
5. Turn the copy off. Scan once more to confirm the signs clear.
6. Restore any settings you changed on the device that made the copy.

## What to record

- Counts and sign codes only. Do not record neighbours' names or addresses in reports or version control; keep raw evidence in a gitignored folder.
- The device and operating system that made the copy, and the adapter that scanned.
- Whether each expected sign appeared, and anything flagged that should not have been.

## Limits of a hotspot test

A phone or Windows hotspot cannot reproduce every attack. In particular it cannot clone the real router's hardware address, broadcast an open copy alongside a protected one on every platform, or run two radios under one address. The cloned-address, clock-mismatch and open-copy signs are covered by synthetic tests (`tests/test_twins.py`) and need dedicated hardware, used under the same rules, for a live test.
