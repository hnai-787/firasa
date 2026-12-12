"""Versioned trust and reproducible assessments, independent of the interface."""

import csv
import hashlib
import io
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from .capture import InputError, mac, ssid, number
from . import __version__

POLICY = {"version": "1", "window_seconds": 30, "minimum_observations": 2}
DEFAULT_RETENTION_DAYS = 90
# Live-scan data that a retention purge may remove. Everything else (inventory, reviews, imported runs) is kept.
PURGEABLE = ("scans", "fingerprints", "sightings", "runs")
FIELDS = ("security", "pmf", "protocol", "channel", "beacon_interval")


class NotFound(InputError):
    pass


def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(v):
    return hashlib.sha256(canonical(v).encode()).hexdigest()


def now():
    return time.time()


def text(v, label, maxlen=256):
    if not isinstance(v, str) or not v.strip() or len(v) > maxlen or any(ord(c) < 32 for c in v):
        raise InputError("Invalid " + label)
    return v.strip()


def validate_profile(p):
    if not isinstance(p, dict):
        raise InputError("Expected profile object")
    out = {
        "ssid": ssid(p.get("ssid")),
        "bssid": mac(p.get("bssid")),
        "operator": text(p.get("operator"), "operator"),
        "source": text(p.get("source"), "independent source", 512),
        "effective_at": float(number(p.get("effective_at"), 0, 4102444800, "effective_at")),
    }
    for k in FIELDS:
        v = p.get(k)
        if k in ("channel", "beacon_interval") and v is not None:
            number(v, 1, 233 if k == "channel" else 65535, k)
            if int(v) != v:
                raise InputError("Invalid " + k)
            v = int(v)
        elif v is not None:
            v = text(v, k, 512)
        out[k] = v
    if not out["security"] or out["security"] == "legacy-or-unknown":
        raise InputError("A known approved security policy is required")
    if out["pmf"] not in (None, "disabled", "capable", "required"):
        raise InputError("Invalid approved PMF")
    return out


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.db() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS groups(id INTEGER PRIMARY KEY, ssid TEXT NOT NULL, complete INTEGER NOT NULL CHECK(complete IN (0,1)), operator TEXT NOT NULL, source TEXT NOT NULL, recorded REAL NOT NULL, effective REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS profiles(id INTEGER PRIMARY KEY, ssid TEXT NOT NULL, bssid TEXT NOT NULL, recorded REAL NOT NULL, effective REAL NOT NULL, data TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS profile_lookup ON profiles(ssid,bssid,effective,recorded);
            CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, sha TEXT NOT NULL, name TEXT NOT NULL, provenance TEXT NOT NULL, created REAL NOT NULL, input TEXT NOT NULL, snapshot TEXT NOT NULL, output TEXT NOT NULL, output_hash TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS candidates(id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES runs(id), event_key TEXT NOT NULL, profile_id INTEGER NOT NULL REFERENCES profiles(id), data TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')), UNIQUE(run_id,event_key));
            CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY, candidate_id INTEGER UNIQUE NOT NULL REFERENCES candidates(id), decision TEXT NOT NULL, operator TEXT NOT NULL, source TEXT NOT NULL, recorded REAL NOT NULL, profile_id INTEGER REFERENCES profiles(id));
            CREATE TABLE IF NOT EXISTS imports(id INTEGER PRIMARY KEY, sha TEXT NOT NULL UNIQUE, run_id INTEGER NOT NULL REFERENCES runs(id));
            CREATE TRIGGER IF NOT EXISTS profiles_no_update BEFORE UPDATE ON profiles BEGIN SELECT RAISE(ABORT,'version records are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS profiles_no_delete BEFORE DELETE ON profiles BEGIN SELECT RAISE(ABORT,'version records are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS groups_no_update BEFORE UPDATE ON groups BEGIN SELECT RAISE(ABORT,'group records are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS groups_no_delete BEFORE DELETE ON groups BEGIN SELECT RAISE(ABORT,'group records are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS runs_no_update BEFORE UPDATE ON runs BEGIN SELECT RAISE(ABORT,'run records are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS reviews_no_update BEFORE UPDATE ON reviews BEGIN SELECT RAISE(ABORT,'review records are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS reviews_no_delete BEFORE DELETE ON reviews BEGIN SELECT RAISE(ABORT,'review records are append-only'); END;
            CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, started REAL NOT NULL, finished REAL NOT NULL, backend TEXT NOT NULL, sweeps INTEGER NOT NULL, adapters TEXT NOT NULL, ap_count INTEGER NOT NULL, run_id INTEGER REFERENCES runs(id));
            CREATE TABLE IF NOT EXISTS fingerprints(id INTEGER PRIMARY KEY, hash TEXT NOT NULL UNIQUE, bssid TEXT NOT NULL, ssid TEXT, data TEXT NOT NULL, first_seen REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS fingerprint_bssid ON fingerprints(bssid,first_seen);
            CREATE TABLE IF NOT EXISTS sightings(id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id), fingerprint_id INTEGER NOT NULL REFERENCES fingerprints(id), seen REAL NOT NULL, sensor TEXT NOT NULL, rssi INTEGER, channel INTEGER, band TEXT);
            CREATE INDEX IF NOT EXISTS sighting_scan ON sightings(scan_id);
            CREATE INDEX IF NOT EXISTS sighting_fp ON sightings(fingerprint_id);
            CREATE TRIGGER IF NOT EXISTS scans_no_update BEFORE UPDATE ON scans BEGIN SELECT RAISE(ABORT,'scan records are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS fingerprints_no_update BEFORE UPDATE ON fingerprints BEGIN SELECT RAISE(ABORT,'fingerprint records are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS sightings_no_update BEFORE UPDATE ON sightings BEGIN SELECT RAISE(ABORT,'sighting records are append-only'); END;
            CREATE TABLE IF NOT EXISTS acks(id INTEGER PRIMARY KEY, bssid TEXT NOT NULL, ssid TEXT, hash TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('neighbour','revoked')), note TEXT, recorded REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS ack_bssid ON acks(bssid,id);
            CREATE TRIGGER IF NOT EXISTS acks_no_update BEFORE UPDATE ON acks BEGIN SELECT RAISE(ABORT,'acknowledgement records are append-only'); END;
            CREATE TABLE IF NOT EXISTS purge_lock(id INTEGER PRIMARY KEY CHECK(id=1), reason TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS purges(id INTEGER PRIMARY KEY, recorded REAL NOT NULL, kind TEXT NOT NULL, cutoff REAL, counts TEXT NOT NULL);
            CREATE TRIGGER IF NOT EXISTS purges_no_update BEFORE UPDATE ON purges BEGIN SELECT RAISE(ABORT,'purge records are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS purges_no_delete BEFORE DELETE ON purges BEGIN SELECT RAISE(ABORT,'purge records are append-only'); END;
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, created REAL NOT NULL, scan_id INTEGER NOT NULL, ssid TEXT, bssid TEXT NOT NULL, level TEXT NOT NULL, codes TEXT NOT NULL, text TEXT NOT NULL, read INTEGER NOT NULL DEFAULT 0 CHECK(read IN (0,1)));
            CREATE INDEX IF NOT EXISTS alert_unread ON alerts(read,id);
            """)
            labels = {"runs": "run", "scans": "scan", "fingerprints": "fingerprint", "sightings": "sighting"}
            for t in PURGEABLE:
                # Records stay append-only; deletion is possible only inside Store.purge/forget, which take the lock and log a tombstone.
                sql = f"CREATE TRIGGER {t}_no_delete BEFORE DELETE ON {t} WHEN NOT EXISTS (SELECT 1 FROM purge_lock) BEGIN SELECT RAISE(ABORT,'{labels[t]} records are append-only'); END"
                old = c.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (t + "_no_delete",)).fetchone()
                if old is None or old[0] != sql:
                    c.execute(f"DROP TRIGGER IF EXISTS {t}_no_delete")
                    c.execute(sql)
            c.execute("DELETE FROM purge_lock")  # a crash mid-purge must not leave deletes enabled
            cols = {r[1] for r in c.execute("PRAGMA table_info(sightings)")}
            if "tsf_offset_ms" not in cols:
                c.execute("ALTER TABLE sightings ADD COLUMN tsf_offset_ms REAL")

    @contextmanager
    def db(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        try:
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=10000")
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    def integrity(self, limit=20):
        """Structural SQLite check. Returns problem descriptions; an empty list means 'ok'."""
        with self.db() as c:
            rows = [r[0] for r in c.execute(f"PRAGMA integrity_check({int(limit)})")]
        return [] if rows == ["ok"] else rows

    def add_group(self, p):
        name = ssid(p.get("ssid"))
        complete = p.get("complete", False)
        if type(complete) is not bool:
            raise InputError("complete must be boolean")
        op = text(p.get("operator"), "operator")
        source = text(p.get("source"), "source", 512)
        effective = number(p.get("effective_at"), 0, 4102444800, "effective_at")
        with self.db() as c:
            return c.execute(
                "INSERT INTO groups(ssid,complete,operator,source,recorded,effective) VALUES(?,?,?,?,?,?)",
                (name, int(complete), op, source, now(), effective),
            ).lastrowid

    @staticmethod
    def _insert_profile(c, p, recorded):
        if not c.execute("SELECT 1 FROM groups WHERE ssid=? AND effective<=?", (p["ssid"], p["effective_at"])).fetchone():
            raise InputError("Register network group first")
        return c.execute(
            "INSERT INTO profiles(ssid,bssid,recorded,effective,data) VALUES(?,?,?,?,?)",
            (p["ssid"], p["bssid"], recorded, p["effective_at"], canonical(p)),
        ).lastrowid

    def add_profile(self, p):
        p = validate_profile(p)
        with self.db() as c:
            return self._insert_profile(c, p, now())

    @staticmethod
    def snapshot(c, asof):
        groups = [dict(r) for r in c.execute("SELECT * FROM groups WHERE recorded<=? ORDER BY id", (asof,))]
        profiles = [
            dict(id=r["id"], recorded=r["recorded"], **json.loads(r["data"]))
            for r in c.execute("SELECT * FROM profiles WHERE recorded<=? ORDER BY id", (asof,))
        ]
        return {"as_of": asof, "groups": groups, "profiles": profiles, "policy": dict(POLICY), "engine_version": __version__}

    def inventory(self):
        with self.db() as c:
            return self.snapshot(c, now())

    def analyze(self, cap, asof=None, dedupe=False):
        t = now()
        asof = t if asof is None else number(asof, 0, t, "as_of")
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            if dedupe:
                prev = c.execute("SELECT run_id FROM imports WHERE sha=?", (cap["sha256"],)).fetchone()
                if prev:
                    return prev[0]
            snap = self.snapshot(c, asof)
            output = assess(cap, snap)
            run = c.execute(
                "INSERT INTO runs(sha,name,provenance,created,input,snapshot,output,output_hash) VALUES(?,?,?,?,?,?,?,?)",
                (cap["sha256"], cap["name"], cap["provenance"], t, canonical(cap), canonical(snap), canonical(output), digest(output)),
            ).lastrowid
            # Synthetic data is never allowed to feed operational approval workflow.
            if cap["provenance"] != "synthetic":
                for event in output["events"]:
                    if event["candidate"] and event["profile_id"]:
                        c.execute(
                            "INSERT INTO candidates(run_id,event_key,profile_id,data) VALUES(?,?,?,?)",
                            (run, event["key"], event["profile_id"], canonical(event)),
                        )
            if dedupe:
                c.execute("INSERT INTO imports(sha,run_id) VALUES(?,?)", (cap["sha256"], run))
            return run

    # ------------------------------------------------------------ live scans
    def record_scan(self, started, finished, backend, sweeps, adapters, obs, traits):
        """Store one scan session: every sighting, and each new AP fingerprint once. Inventory networks are also assessed as a run."""
        from .scanner import fingerprint, fingerprint_hash
        from .capture import normalize

        clean = [normalize(o) for o in obs]
        with self.db() as c:
            names = {r[0] for r in c.execute("SELECT DISTINCT ssid FROM groups")}
        run_id = None
        # The assessment run keeps only protected-network observations: nearby networks outside the inventory are not part of the record.
        clean = [o for o in clean if o["ssid"] in names]
        if clean:
            stamps = [o["timestamp"] for o in clean]
            cap = {
                "sha256": digest(clean),
                "name": "Live scan " + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started)),
                "provenance": "live-scan",
                "stats": {
                    "packets": len(clean),
                    "ignored": 0,
                    "errors": 0,
                    "unsupported": 0,
                    "coverage": "unknown",
                    "warnings": [],
                    "observations": len(clean),
                    "start": min(stamps),
                    "end": max(stamps),
                },
                "observations": sorted(clean, key=lambda x: (x["timestamp"], x["sensor"], x["packet"])),
            }
            run_id = self.analyze(cap)
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            sid = c.execute(
                "INSERT INTO scans(started,finished,backend,sweeps,adapters,ap_count,run_id) VALUES(?,?,?,?,?,?,?)",
                (started, finished, backend, sweeps, canonical(adapters), len({o["bssid"] for o in obs}), run_id),
            ).lastrowid
            for o in obs:
                sensor = o["sensor"].split(":", 1)[1]
                tr = traits.get(o["packet"], traits.get((sensor, o["bssid"]), {}))
                fp = fingerprint(o, tr)
                h = fingerprint_hash(fp)
                c.execute(
                    "INSERT OR IGNORE INTO fingerprints(hash,bssid,ssid,data,first_seen) VALUES(?,?,?,?,?)",
                    (h, o["bssid"], o["ssid"], canonical(fp), o["timestamp"]),
                )
                fid = c.execute("SELECT id FROM fingerprints WHERE hash=?", (h,)).fetchone()[0]
                c.execute(
                    "INSERT INTO sightings(scan_id,fingerprint_id,seen,sensor,rssi,channel,band,tsf_offset_ms) VALUES(?,?,?,?,?,?,?,?)",
                    (sid, fid, o["timestamp"], sensor, o["rssi"], o["channel"], tr.get("band"), tr.get("tsf_offset_ms")),
                )
            return sid

    def scans(self, limit=50):
        with self.db() as c:
            return [
                {**dict(r), "adapters": json.loads(r["adapters"])}
                for r in c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))
            ]

    def scan_result(self, scan_id=None):
        from .twins import analyse

        with self.db() as c:
            s = (
                c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
                if scan_id
                else c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            )
            if s is None:
                if scan_id:
                    raise NotFound("Scan not found")
                return {"scan": None, "networks": [], "hidden": [], "counts": {"aps": 0, "networks": 0, "strong": 0, "some": 0, "new": 0}}
            rows = c.execute(
                "SELECT g.*,f.hash,f.bssid,f.ssid,f.data,f.first_seen FROM sightings g JOIN fingerprints f ON f.id=g.fingerprint_id WHERE g.scan_id=? ORDER BY g.id",
                (s["id"],),
            ).fetchall()
            aps = {}
            for r in rows:
                a = aps.setdefault(
                    r["bssid"],
                    {
                        "bssid": r["bssid"],
                        "ssid": r["ssid"],
                        "hash": r["hash"],
                        "fp": json.loads(r["data"]),
                        "rssi": None,
                        "channels": set(),
                        "bands": set(),
                        "sensors": set(),
                        "sightings": 0,
                    },
                )
                a["sightings"] += 1
                a["sensors"].add(r["sensor"])
                a.setdefault("sweeps", []).append(
                    {"seen": r["seen"], "sensor": r["sensor"], "channel": r["channel"], "tsf_offset_ms": r["tsf_offset_ms"]}
                )
                if r["hash"] != a["hash"] and r["id"] > a.get("_last", 0):
                    a.update(hash=r["hash"], fp=json.loads(r["data"]))
                a["_last"] = r["id"]
                if r["rssi"] is not None:
                    a["rssi"] = max(a["rssi"] if a["rssi"] is not None else -999, r["rssi"])
                if r["channel"]:
                    a["channels"].add(r["channel"])
                if r["band"]:
                    a["bands"].add(r["band"])
            for a in aps.values():
                a.pop("_last", None)
                # Versions recorded in earlier scans, plus the one current in this scan.
                hist = c.execute(
                    "SELECT DISTINCT f.hash,f.data,f.first_seen FROM fingerprints f JOIN sightings g ON g.fingerprint_id=f.id WHERE f.bssid=? AND g.scan_id<=? ORDER BY f.first_seen,f.id",
                    (a["bssid"], s["id"]),
                ).fetchall()
                a["history"] = [{"hash": h["hash"], "data": json.loads(h["data"]), "first_seen": h["first_seen"]} for h in hist]
                a["version"] = next((i + 1 for i, h in enumerate(hist) if h["hash"] == a["hash"]), len(hist))
                first, prior = c.execute(
                    "SELECT MIN(g.seen),COUNT(DISTINCT CASE WHEN g.scan_id<? THEN g.scan_id END) FROM sightings g JOIN fingerprints f ON f.id=g.fingerprint_id WHERE f.bssid=?",
                    (s["id"], a["bssid"]),
                ).fetchone()
                a.update(
                    first_seen=first,
                    new=prior == 0,
                    scans_seen=prior + 1,
                    channels=sorted(a["channels"]),
                    bands=sorted(a["bands"]),
                    sensors=sorted(a["sensors"]),
                )
            known = {}
            for r in c.execute(
                "SELECT DISTINCT f.ssid,f.bssid FROM sightings g JOIN fingerprints f ON f.id=g.fingerprint_id WHERE g.scan_id<? AND f.ssid IS NOT NULL",
                (s["id"],),
            ):
                known.setdefault(r["ssid"], set()).add(r["bssid"])
            acks = self._acks(c)
            snap = self.snapshot(c, s["finished"])
        named = [a for a in aps.values() if a["ssid"]]
        hidden = sorted((a for a in aps.values() if not a["ssid"]), key=lambda a: -(a["rssi"] or -999))
        for a in hidden:
            a.update(flag="none", inventory="hidden name")
        nets = analyse(named, snap, known, acks)
        for a in aps.values():
            a["history"] = [{"hash": h["hash"], "first_seen": h["first_seen"]} for h in a["history"]]
            a["tsf_spread_ms"] = None
            offs = [x["tsf_offset_ms"] for x in a.pop("sweeps", []) if x["tsf_offset_ms"] is not None]
            if len(offs) > 1:
                a["tsf_spread_ms"] = round(max(offs) - min(offs), 1)
        counts = {
            "aps": len(aps),
            "networks": len(nets),
            "strong": sum(n["level"] == "strong" for n in nets),
            "some": sum(n["level"] == "some" for n in nets),
            "new": sum(a["new"] for a in aps.values()),
        }
        return {"scan": {**dict(s), "adapters": json.loads(s["adapters"])}, "networks": nets, "hidden": hidden, "counts": counts}

    def access_points(self, limit=2000):
        with self.db() as c:
            rows = c.execute(
                """WITH agg AS (SELECT f.bssid, MIN(g.seen) first_seen, MAX(g.seen) last_seen, COUNT(DISTINCT g.scan_id) scans, COUNT(DISTINCT f.id) versions, MAX(g.id) last_id
                                              FROM fingerprints f JOIN sightings g ON g.fingerprint_id=f.id GROUP BY f.bssid)
                              SELECT agg.*, f.ssid, f.data, f.hash, g.rssi, g.channel, g.band FROM agg JOIN sightings g ON g.id=agg.last_id JOIN fingerprints f ON f.id=g.fingerprint_id
                              ORDER BY agg.last_seen DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            acks = self._acks(c)
        out = []
        for r in rows:
            d = dict(r)
            d.pop("last_id")
            d["fp"] = json.loads(d.pop("data"))
            ack = acks.get(d["bssid"])
            d["acknowledged"] = ack if ack and ack["hash"] == d["hash"] else None
            out.append(d)
        return out

    # ------------------------------------------------------------ acknowledgements
    @staticmethod
    def _acks(c):
        out = {}
        for r in c.execute("SELECT * FROM acks ORDER BY id"):
            if r["kind"] == "revoked":
                out.pop(r["bssid"], None)
            else:
                out[r["bssid"]] = {"kind": r["kind"], "hash": r["hash"], "note": r["note"], "recorded": r["recorded"]}
        return out

    def acknowledge(self, bssid, kind="neighbour", note=None):
        """Mark an access point as a known neighbour (or revoke that). Bound to its current fingerprint: any change brings its flags back."""
        b = mac(bssid)
        if kind not in ("neighbour", "revoked"):
            raise InputError("Invalid acknowledgement")
        if note is not None:
            note = text(note, "note", 200)
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            r = c.execute(
                "SELECT f.hash,f.ssid FROM sightings g JOIN fingerprints f ON f.id=g.fingerprint_id WHERE f.bssid=? ORDER BY g.id DESC LIMIT 1",
                (b,),
            ).fetchone()
            if not r:
                raise NotFound("Access point not seen")
            c.execute(
                "INSERT INTO acks(bssid,ssid,hash,kind,note,recorded) VALUES(?,?,?,?,?,?)", (b, r["ssid"], r["hash"], kind, note, now())
            )
        return {"bssid": b, "kind": kind, "hash": r["hash"]}

    def access_point(self, bssid):
        b = mac(bssid)
        with self.db() as c:
            fps = [
                {**dict(r), "data": json.loads(r["data"])}
                for r in c.execute(
                    "SELECT f.*, (SELECT MAX(seen) FROM sightings WHERE fingerprint_id=f.id) last_seen, (SELECT COUNT(*) FROM sightings WHERE fingerprint_id=f.id) sightings FROM fingerprints f WHERE bssid=? ORDER BY first_seen,id",
                    (b,),
                )
            ]
            if not fps:
                raise NotFound("Access point not seen")
            recent = [
                dict(r)
                for r in c.execute(
                    "SELECT g.scan_id,g.seen,g.sensor,g.rssi,g.channel,g.band,f.hash FROM sightings g JOIN fingerprints f ON f.id=g.fingerprint_id WHERE f.bssid=? ORDER BY g.seen DESC LIMIT 60",
                    (b,),
                )
            ]
        return {"bssid": b, "fingerprints": fps, "recent": recent}

    # ------------------------------------------------------------ settings and alerts
    def setting(self, key, default=None):
        with self.db() as c:
            r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return json.loads(r[0]) if r else default

    def set_setting(self, key, value):
        with self.db() as c:
            c.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, canonical(value))
            )
        return value

    def record_alerts(self, scan_id):
        """Raise an alert for each access point that is flagged in this scan and was not flagged the same way in the previous one."""
        cur = self.scan_result(scan_id)
        with self.db() as c:
            prev_id = c.execute("SELECT MAX(id) FROM scans WHERE id<?", (scan_id,)).fetchone()[0]
        before = {}
        if prev_id:
            for n in self.scan_result(prev_id)["networks"]:
                for a in n["aps"]:
                    before[a["bssid"]] = (a["flag"], frozenset(s["code"] for s in n["signs"] if a["bssid"] in s["bssids"]))
        new = []
        for n in cur["networks"]:
            for a in n["aps"]:
                codes = frozenset(s["code"] for s in n["signs"] if a["bssid"] in s["bssids"])
                if a["flag"] == "none" or before.get(a["bssid"]) == (a["flag"], codes):
                    continue
                text = " ".join(s["text"] for s in n["signs"] if a["bssid"] in s["bssids"])
                new.append((now(), scan_id, n["ssid"], a["bssid"], a["flag"], canonical(sorted(codes)), text[:1000]))
        if new:
            with self.db() as c:
                c.executemany("INSERT INTO alerts(created,scan_id,ssid,bssid,level,codes,text) VALUES(?,?,?,?,?,?,?)", new)
        return len(new)

    def alerts(self, limit=100):
        with self.db() as c:
            rows = [
                {**dict(r), "codes": json.loads(r["codes"])} for r in c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
            ]
            unread = c.execute("SELECT COUNT(*) FROM alerts WHERE read=0").fetchone()[0]
        return {"alerts": rows, "unread": unread}

    def mark_alerts_read(self, upto=None):
        """Mark alerts read up to an id (all when None), so alerts that arrive meanwhile stay unread."""
        if upto is not None and (type(upto) is not int or upto < 0):
            raise InputError("Invalid alert id")
        with self.db() as c:
            return c.execute("UPDATE alerts SET read=1 WHERE read=0 AND id<=?", (upto if upto is not None else 2**62,)).rowcount

    # ------------------------------------------------------------ retention
    def retention_days(self):
        with self.db() as c:
            r = c.execute("SELECT value FROM settings WHERE key='retention_days'").fetchone()
        return int(r[0]) if r else DEFAULT_RETENTION_DAYS

    def set_retention_days(self, days):
        if type(days) is not int or not 0 <= days <= 3650:
            raise InputError("Retention must be a whole number of days from 0 (keep forever) to 3650")
        with self.db() as c:
            c.execute(
                "INSERT INTO settings(key,value) VALUES('retention_days',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(days),),
            )
        return days

    def _purging(self, c, kind, cutoff, delete):
        c.execute("BEGIN IMMEDIATE")
        c.execute("INSERT INTO purge_lock(id,reason) VALUES(1,?)", (kind,))
        try:
            counts = delete()
        finally:
            c.execute("DELETE FROM purge_lock")
        c.execute("INSERT INTO purges(recorded,kind,cutoff,counts) VALUES(?,?,?,?)", (now(), kind, cutoff, canonical(counts)))
        return counts

    def purge(self, days=None, at=None):
        """Delete live-scan data older than the retention period. Inventory, reviews and imported analyses are kept.

        Live-scan runs are removed only when no change-review candidate refers to them."""
        days = self.retention_days() if days is None else days
        if type(days) is not int or days < 0:
            raise InputError("Invalid retention")
        if days == 0:
            return {"retention_days": 0, "deleted": {}}
        cutoff = (now() if at is None else at) - days * 86400
        with self.db() as c:

            def delete():
                n = {}
                n["sightings"] = c.execute("DELETE FROM sightings WHERE seen<?", (cutoff,)).rowcount
                n["scans"] = c.execute(
                    "DELETE FROM scans WHERE finished<? AND NOT EXISTS (SELECT 1 FROM sightings g WHERE g.scan_id=scans.id)", (cutoff,)
                ).rowcount
                n["fingerprints"] = c.execute(
                    "DELETE FROM fingerprints WHERE NOT EXISTS (SELECT 1 FROM sightings g WHERE g.fingerprint_id=fingerprints.id)"
                ).rowcount
                n["acknowledgements"] = c.execute(
                    "DELETE FROM acks WHERE NOT EXISTS (SELECT 1 FROM fingerprints f WHERE f.bssid=acks.bssid)"
                ).rowcount
                n["alerts"] = c.execute("DELETE FROM alerts WHERE created<?", (cutoff,)).rowcount
                n["runs"] = c.execute(
                    """DELETE FROM runs WHERE provenance='live-scan' AND created<?
                                       AND NOT EXISTS (SELECT 1 FROM candidates k WHERE k.run_id=runs.id) AND NOT EXISTS (SELECT 1 FROM scans s WHERE s.run_id=runs.id)""",
                    (cutoff,),
                ).rowcount
                return n

            counts = self._purging(c, "retention", cutoff, delete)
        return {"retention_days": days, "cutoff": cutoff, "deleted": counts}

    def forget(self, bssid):
        """Remove every sighting, fingerprint and acknowledgement of one access point. The tombstone records counts, not the address."""
        b = mac(bssid)
        with self.db() as c:

            def delete():
                ids = [r[0] for r in c.execute("SELECT id FROM fingerprints WHERE bssid=?", (b,))]
                if not ids:
                    raise NotFound("Access point not seen")
                q = ",".join("?" * len(ids))
                n = {
                    "sightings": c.execute(f"DELETE FROM sightings WHERE fingerprint_id IN ({q})", ids).rowcount,
                    "fingerprints": c.execute(f"DELETE FROM fingerprints WHERE id IN ({q})", ids).rowcount,
                    "acknowledgements": c.execute("DELETE FROM acks WHERE bssid=?", (b,)).rowcount,
                    "alerts": c.execute("DELETE FROM alerts WHERE bssid=?", (b,)).rowcount,
                }
                return n

            return {"deleted": self._purging(c, "forget", None, delete)}

    def purges(self):
        with self.db() as c:
            return [{**dict(r), "counts": json.loads(r["counts"])} for r in c.execute("SELECT * FROM purges ORDER BY id DESC LIMIT 50")]

    def runs(self):
        with self.db() as c:
            return [dict(r) for r in c.execute("SELECT id,sha,name,provenance,created,output_hash FROM runs ORDER BY id DESC LIMIT 200")]

    def run(self, rid):
        with self.db() as c:
            r = c.execute("SELECT * FROM runs WHERE id=?", (rid,)).fetchone()
        if r is None:
            raise NotFound("Run not found")
        out = dict(r)
        for k in ("input", "snapshot", "output"):
            out[k] = json.loads(out[k])
        return out

    def replay(self, rid):
        r = self.run(rid)
        out = assess(r["input"], r["snapshot"])
        actual = digest(out)
        return {
            "run_id": rid,
            "match": actual == r["output_hash"] and actual == digest(r["output"]),
            "expected": r["output_hash"],
            "actual": actual,
        }

    def candidates(self):
        with self.db() as c:
            rows = [
                dict(r)
                for r in c.execute(
                    "SELECT c.*,r.operator AS reviewer,r.source AS review_source,r.profile_id AS approved_profile_id FROM candidates c LEFT JOIN reviews r ON r.candidate_id=c.id ORDER BY c.id DESC LIMIT 200"
                )
            ]
        for r in rows:
            r["data"] = json.loads(r["data"])
        return rows

    def review(self, cid, request):
        op = text(request.get("operator"), "operator")
        source = text(request.get("source"), "independent review record", 512)
        decision = request.get("decision")
        if decision not in ("approved", "rejected"):
            raise InputError("Invalid review decision")
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            r = c.execute("SELECT * FROM candidates WHERE id=?", (cid,)).fetchone()
            if not r or r["status"] != "pending":
                raise InputError("Candidate not pending")
            pid = None
            t = now()
            if decision == "approved":
                raw = request.get("profile", {})
                if not isinstance(raw, dict):
                    raise InputError("Expected full approved profile object")
                p = validate_profile({**raw, "operator": op, "source": source})
                old = c.execute("SELECT * FROM profiles WHERE id=?", (r["profile_id"],)).fetchone()
                if p["ssid"] != old["ssid"] or p["bssid"] != old["bssid"]:
                    raise InputError("Approval must refer to the same identity")
                latest = c.execute(
                    "SELECT id FROM profiles WHERE ssid=? AND bssid=? AND effective<=? ORDER BY effective DESC, recorded DESC,id DESC LIMIT 1",
                    (p["ssid"], p["bssid"], p["effective_at"]),
                ).fetchone()
                if not latest or latest[0] != old["id"]:
                    raise InputError("Stale candidate; reassess using the latest applicable profile")
                if p["effective_at"] < old["effective"]:
                    raise InputError("Effective date precedes prior version")
                if not any(p[k] != json.loads(old["data"])[k] for k in FIELDS):
                    raise InputError("No approved configuration change")
                # An independent operator supplies the full profile; no automatic promotion.
                pid = self._insert_profile(c, p, t)
            c.execute("UPDATE candidates SET status=? WHERE id=?", (decision, cid))
            c.execute(
                "INSERT INTO reviews(candidate_id,decision,operator,source,recorded,profile_id) VALUES(?,?,?,?,?,?)",
                (cid, decision, op, source, t, pid),
            )
            return pid


def applicable(rows, t, keys):
    return max(
        (r for r in rows if all(r.get(k) == v for k, v in keys.items()) and r.get("effective_at", r.get("effective", 0)) <= t),
        key=lambda r: (r.get("effective_at", r.get("effective", 0)), r["recorded"], r["id"]),
        default=None,
    )


def assess(cap, snapshot):
    policy = snapshot["policy"]
    if policy != POLICY or snapshot["engine_version"] != __version__:
        raise InputError("Unsupported historical engine/policy version")
    buckets = {}
    ignored = 0
    for o in cap["observations"]:
        # Hidden or invalid SSID may be linked to one known claimed BSSID, but not treated as a match.
        name = o["ssid"]
        t = o["timestamp"]
        if not name:
            names = {p["ssid"] for p in snapshot["profiles"] if p["bssid"] == o["bssid"] and p["effective_at"] <= t}
            if len(names) == 1:
                name = next(iter(names))
        group = applicable(snapshot["groups"], t, {"ssid": name})
        if not group:
            ignored += 1
            continue
        profile = applicable(snapshot["profiles"], t, {"ssid": name, "bssid": o["bssid"]})
        key = (name, o["bssid"], int(t // policy["window_seconds"]), group["id"], profile["id"] if profile else 0)
        if key not in buckets:
            buckets[key] = (group, profile, [])
        buckets[key][2].append(o)
    events = []
    for key, (group, p, obs) in sorted(buckets.items()):
        name, bssid, window, gid, pid = key
        reasons = []
        conflicts = {}
        matches = {}
        missing = set()
        variations = {}
        candidate = False

        def reason(code, field, expected, values, rows, reasons=reasons):
            reasons.append(
                {
                    "code": code,
                    "field": field,
                    "expected": expected,
                    "observed": values,
                    "evidence": [{"packet": o["packet"], "sensor": o["sensor"], "timestamp": o["timestamp"]} for o in rows[:20]],
                    "evidence_count": len(rows),
                }
            )

        adequate = [o for o in obs if o["quality"] == "adequate" and o["ssid"] == name]
        if not p:
            reason("UNREGISTERED_IDENTITY", "bssid", None, [bssid], obs)
            # A complete inventory plus repeated valid positive observations is a policy conflict, not physical proof.
            verdict = "suspicious" if group["complete"] and len(adequate) >= policy["minimum_observations"] else "inconclusive"
            auth = "unregistered"
            consistency = "undetermined"
        else:
            auth = "approved-claim"
            for f in FIELDS:
                exp = p[f]
                if exp is None:
                    continue
                good = [o for o in adequate if o[f] is not None and (f != "security" or o[f] != "legacy-or-unknown")]
                bad = [o for o in good if o[f] != exp]
                ok = [o for o in good if o[f] == exp]
                if len(good) < len(obs):
                    missing.add(f)
                if ok:
                    matches[f] = len(ok)
                if bad:
                    vals = sorted({o[f] for o in bad})
                    conflicts[f] = len(bad)
                    reason("PROFILE_DIFFERENCE", f, exp, vals, bad)
                    if ok or len(vals) > 1:
                        variations[f] = True
                        reason("CONFLICTING_OBSERVATIONS", f, exp, sorted({o[f] for o in good}), good)
            strong = any(conflicts.get(f, 0) >= policy["minimum_observations"] for f in ("security", "pmf"))
            # Repeated policy conflicts are meaningful even when overall channel coverage is unknown.
            candidate = bool(conflicts)
            consistency = (
                "conflicting" if conflicts else "undetermined" if missing or len(adequate) < policy["minimum_observations"] else "matching"
            )
            verdict = "suspicious" if strong else "inconclusive" if consistency != "matching" else "consistent"
            if not conflicts and verdict == "consistent":
                reason("PROFILE_MATCH", "profile", p["id"], ["observed fields match"], adequate)
            if missing:
                reason("MISSING_FIELDS", "quality", None, sorted(missing), obs)
        if len(adequate) < policy["minimum_observations"]:
            reason("LIMITED_OBSERVATIONS", "quality", policy["minimum_observations"], [len(adequate)], obs)
        if not reasons:
            reason("REVIEW_REQUIRED", "quality", None, [], obs)
        start = window * policy["window_seconds"]
        end = (window + 1) * policy["window_seconds"]
        sensor_channels = {(o["sensor"], o["channel"]) for o in obs if o["channel"] is not None}
        intervals = [
            i
            for i in cap["stats"].get("coverage_intervals", [])
            if (i["sensor"], i["channel"]) in sensor_channels and i["start"] < end and i["end"] > start
        ]
        coverage = (
            "declared-gap"
            if any(i["status"] == "gap" for i in intervals)
            else "declared-window"
            if sensor_channels
            and all(
                any(
                    i["status"] == "observed" and (i["sensor"], i["channel"]) == k and i["start"] <= start and i["end"] >= end
                    for i in intervals
                )
                for k in sensor_channels
            )
            else "declared-partial"
            if intervals
            else "unknown"
        )
        events.append(
            {
                "key": digest(key)[:24],
                "ssid": name,
                "bssid": bssid,
                "window_start": window * policy["window_seconds"],
                "window_end": (window + 1) * policy["window_seconds"],
                "group_id": gid,
                "profile_id": pid or None,
                "authorization": auth,
                "consistency": consistency,
                "observability": "partial"
                if len(adequate) < len(obs) or missing or len(adequate) < policy["minimum_observations"]
                else "observed-fields-only",
                "coverage": coverage,
                "coverage_evidence": intervals,
                "verdict": verdict,
                "candidate": candidate,
                "observations": len(obs),
                "reasons": reasons,
                "capture_sha256": cap["sha256"],
                "note": "Profile consistency is not transmitter authentication. No absence or wired-connection inference.",
            }
        )
    counts = {k: sum(e["verdict"] == k for e in events) for k in ("consistent", "suspicious", "inconclusive")}
    inventory = {}
    for o in cap["observations"]:
        k = (o["ssid"] or "", o["bssid"])
        entry = inventory.setdefault(
            k,
            {
                "ssid": o["ssid"],
                "bssid": o["bssid"],
                "first_seen": o["timestamp"],
                "last_seen": o["timestamp"],
                "count": 0,
                "channels": set(),
                "security": set(),
            },
        )
        entry["first_seen"] = min(entry["first_seen"], o["timestamp"])
        entry["last_seen"] = max(entry["last_seen"], o["timestamp"])
        entry["count"] += 1
        if o["channel"] is not None:
            entry["channels"].add(o["channel"])
        if o["security"] is not None:
            entry["security"].add(o["security"])
    observed = [{**v, "channels": sorted(v["channels"]), "security": sorted(v["security"])} for k, v in sorted(inventory.items())]
    return {
        "engine_version": __version__,
        "policy": policy,
        "snapshot_hash": digest(snapshot),
        "capture_sha256": cap["sha256"],
        "provenance": cap["provenance"],
        "stats": cap["stats"],
        "outside_scope_observations": ignored,
        "counts": counts,
        "observed_aps": observed,
        "events": events,
    }


def export_csv(run):
    def safe(v):
        s = "" if v is None else str(v)
        return "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) or s.startswith(("\t", "\r", "\n")) else s

    buf = io.StringIO()
    w = csv.writer(buf)
    cols = [
        "key",
        "ssid",
        "bssid",
        "verdict",
        "authorization",
        "consistency",
        "observability",
        "coverage",
        "profile_id",
        "window_start",
        "capture_sha256",
        "observations",
        "reasons",
        "provenance",
        "engine_version",
        "snapshot_hash",
    ]
    w.writerow(cols)
    for e in run["output"]["events"]:
        row = {
            **e,
            "reasons": canonical(e["reasons"]),
            "provenance": run["provenance"],
            "engine_version": run["output"]["engine_version"],
            "snapshot_hash": run["output"]["snapshot_hash"],
        }
        w.writerow([safe(row.get(k)) for k in cols])
    return buf.getvalue()
