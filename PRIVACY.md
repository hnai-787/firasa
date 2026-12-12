# Privacy

FiRasa runs on your computer and sends nothing anywhere. There is no account, telemetry, update check or cloud service.

## What a live scan stores

Your operating system's Wi-Fi scan reports every access point in range, including your neighbours'. For each one FiRasa stores, in the local SQLite database you choose with `--db`:

- the network name (SSID) and the access point's hardware address (BSSID)
- what the access point advertises: security settings, Wi-Fi generation, supported rates, vendor organisation IDs, country code, beacon interval
- for every pass of a scan: time, signal strength, channel, band, and the beacon-clock offset

FiRasa never stores client devices, phones, laptops, traffic, passwords or anything sent over a network. It cannot: it only reads the list of access points your computer already receives.

Assessment runs created from a live scan keep only observations of networks in your approved inventory. Neighbouring networks appear in scan history, not in assessment records.

## How long it is kept

Live-scan data (sightings, fingerprints, scans, and assessment runs created from scans) is kept for **90 days** by default and then deleted automatically, at startup and once a day while `firasa serve` runs.

- Change the period on the Fingerprints page, with `firasa serve --retention-days N`, or with `firasa retention --days N`. `0` keeps everything until you delete it.
- Run `firasa purge` to apply the period immediately.
- Run `firasa forget 02:00:00:00:00:01` (or **Forget this access point** on the Fingerprints page) to delete everything stored about one access point at once.

Every deletion writes a tombstone recording when it ran and how many records it removed, never which addresses. Assessment runs that a change-review candidate refers to are kept, because the review decision depends on them. Your approved inventory, reviews and imported captures are your own records and are never deleted automatically.

## Why addresses are not pseudonymised

Detection needs the real hardware address: an evil twin is recognised by comparing addresses, and the inventory is matched against the address shown on your router or controller. Replacing addresses with keyed hashes would make the UI unusable for that comparison and adds little protection on a single-user local database. Retention, `forget`, and keeping neighbours out of assessment records are the controls instead.

## Sharing results

Exports, screenshots and reports can contain neighbours' network names and addresses. Before sharing them outside your team, crop or redact names and addresses that are not yours. The project's own lab evidence of live tests is kept out of version control for this reason.

## Database security

The database is an ordinary file. Store it where only you can read it, and delete the file when you no longer need the data. The web interface listens on loopback only and needs a per-launch token for every API call.
