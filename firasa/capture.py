"""Bounded offline AP advertisement reader. No capture, transmission or client tracking."""

import hashlib
import json
import math
import re
import sqlite3
import struct
from pathlib import Path

MAX_BYTES = 32 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_PACKETS = 100_000
MAX_OBSERVATIONS = 20_000
LINKS = {105, 127}
MAC = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")


class InputError(ValueError):
    pass


def mac(value):
    if not isinstance(value, str) or not MAC.fullmatch(value.lower()):
        raise InputError("Invalid BSSID")
    return value.lower()


def ssid(value):
    if not isinstance(value, str) or not 1 <= len(value.encode("utf-8")) <= 32 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise InputError("SSID must be printable UTF-8, 1–32 bytes")
    return value


def number(value, low, high, label):
    if type(value) not in (float, int) or not math.isfinite(value) or not low <= value <= high:
        raise InputError("Invalid " + label)
    return value


def normalize(row):
    if not isinstance(row, dict):
        raise InputError("Observation must be an object")
    if row.get("ssid") is not None and not isinstance(row["ssid"], str):
        raise InputError("Invalid SSID")
    if not isinstance(row.get("sensor", "file"), str):
        raise InputError("Invalid sensor")
    out = {
        "timestamp": float(number(row.get("timestamp"), 0, 4102444800, "timestamp")),
        "packet": int(number(row.get("packet"), 1, MAX_PACKETS, "packet")),
        "sensor": str(row.get("sensor", "file"))[:100],
        "ssid": ssid(row["ssid"]) if row.get("ssid") else None,
        "bssid": mac(row.get("bssid")),
    }
    if row["packet"] != out["packet"]:
        raise InputError("Packet number must be integral")
    for key in ("security", "pmf", "protocol"):
        v = row.get(key)
        if v is not None and (not isinstance(v, str) or len(v) > 512 or any(ord(c) < 32 for c in v)):
            raise InputError("Invalid " + key)
        out[key] = v
    if out["pmf"] not in (None, "disabled", "capable", "required", "invalid"):
        raise InputError("Invalid PMF")
    for k, low, high in [("channel", 1, 233), ("frequency", 2000, 7200), ("rssi", -128, 0), ("beacon_interval", 1, 65535)]:
        v = row.get(k)
        if v is not None:
            number(v, low, high, k)
            if int(v) != v:
                raise InputError("Invalid " + k)
        out[k] = None if v is None else int(v)
    if row.get("quality", "adequate") not in ("adequate", "partial"):
        raise InputError("Invalid quality")
    out["quality"] = row.get("quality", "adequate")
    return out


def suite(b):
    return b.hex()


def rsn(b):
    """Canonical advertised RSN security policy, not authentication."""
    if len(b) < 8 or struct.unpack_from("<H", b)[0] != 1:
        raise InputError("Invalid RSN")
    group = suite(b[2:6])
    p = 6
    values = []
    for _ in range(2):
        if p + 2 > len(b):
            raise InputError("Truncated RSN")
        n = struct.unpack_from("<H", b, p)[0]
        p += 2
        if not 1 <= n <= 32 or p + 4 * n > len(b):
            raise InputError("Invalid RSN suite list")
        values.append(",".join(sorted(set(suite(b[i : i + 4]) for i in range(p, p + 4 * n, 4)))))
        p += 4 * n
    if len(b) == p + 1:
        raise InputError("Truncated RSN capabilities")
    caps = struct.unpack_from("<H", b, p)[0] if len(b) >= p + 2 else 0
    mfpc = bool(caps & 128)
    mfpr = bool(caps & 64)
    pmf = "invalid" if mfpr and not mfpc else "required" if mfpr else "capable" if mfpc else "disabled"
    return f"RSN:{group}:{values[0]}:{values[1]}", pmf


def radio(packet):
    if len(packet) < 8 or packet[0] != 0:
        raise InputError("Invalid radiotap")
    length = struct.unpack_from("<H", packet, 2)[0]
    if not 8 <= length <= len(packet):
        raise InputError("Truncated radiotap")
    present = struct.unpack_from("<I", packet, 4)[0]
    word = present
    p = 8
    while word & 0x80000000:
        if p + 4 > length:
            raise InputError("Truncated radiotap bitmap")
        word = struct.unpack_from("<I", packet, p)[0]
        p += 4
    info = {}
    flags = 0
    for bit, align, size in [(0, 8, 8), (1, 1, 1), (2, 1, 1), (3, 2, 4), (4, 2, 2), (5, 1, 1)]:
        if present & (1 << bit):
            p = (p + align - 1) // align * align
            if p + size > length:
                raise InputError("Truncated radiotap field")
            if bit == 1:
                flags = packet[p]
            if bit == 3:
                info["frequency"] = struct.unpack_from("<H", packet, p)[0]
            if bit == 5:
                info["rssi"] = struct.unpack_from("b", packet, p)[0]
            p += size
    if flags & 0x40:
        raise InputError("Bad FCS reported")
    if flags & 0x10 and len(packet) < length + 4:
        raise InputError("Truncated FCS")
    return packet[length:-4] if flags & 0x10 else packet[length:], info


def decode(packet, link, stamp, index, sensor, truncated=False):
    info = {}
    if link not in LINKS:
        return None
    if link == 127:
        packet, info = radio(packet)
    if len(packet) < 2:
        raise InputError("Truncated frame")
    fc = struct.unpack_from("<H", packet)[0]
    if (fc & 0x000C) != 0 or ((fc >> 4) & 15) not in (5, 8):
        return None
    if fc & 0xC300:
        raise InputError("Unsupported advertisement flags")
    if len(packet) < 36 or truncated:
        raise InputError("Truncated advertisement")
    bssid = packet[16:22].hex(":")
    tx = packet[10:16].hex(":")
    if tx != bssid or packet[16] & 1 or bssid == "00:00:00:00:00:00":
        raise InputError("Unsupported AP address format")
    interval, cap = struct.unpack_from("<HH", packet, 32)
    ies = {}
    p = 36
    while p < len(packet):
        if p + 2 > len(packet):
            raise InputError("Truncated element header")
        tag, n = packet[p : p + 2]
        p += 2
        if p + n > len(packet):
            raise InputError("Truncated element")
        ies.setdefault(tag, []).append(packet[p : p + n])
        p += n
    for tag in (0, 3, 48):
        if len(ies.get(tag, [])) > 1:
            raise InputError("Duplicate critical element")
    if 71 in ies:
        raise InputError("Multiple BSSID element not supported")
    raw = ies.get(0, [b""])[0]
    try:
        name = raw.decode("utf-8") if raw and any(raw) else None
    except UnicodeDecodeError:
        name = None
    if name:
        try:
            ssid(name)
        except InputError:
            name = None
    security, pmf = rsn(ies[48][0]) if 48 in ies else ("legacy-or-unknown", None) if cap & 16 else ("open", "disabled")
    channel = ies.get(3, [b""])[0]
    channel = channel[0] if len(channel) == 1 and 1 <= channel[0] <= 233 else None
    # Capability presence only: not a cryptographic fingerprint.
    protocol = ",".join(k for k, t in [("HT", 45), ("VHT", 191)] if t in ies)
    if any(x and x[0] == 35 for x in ies.get(255, [])):
        protocol += ("," if protocol else "") + "HE"
    return normalize(
        dict(
            timestamp=stamp,
            packet=index,
            sensor=sensor,
            ssid=name,
            bssid=bssid,
            security=security,
            pmf=pmf,
            channel=channel,
            protocol=protocol or None,
            beacon_interval=interval or None,
            quality="partial" if not name or pmf == "invalid" else "adequate",
            **info,
        )
    )


def records(data):
    magic = data[:4]
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e6),
        b"\xa1\xb2\xc3\xd4": (">", 1e6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e9),
        b"\xa1\xb2\x3c\x4d": (">", 1e9),
    }
    if magic in formats:
        e, scale = formats[magic]
        if len(data) < 24:
            raise InputError("Truncated PCAP header")
        major, minor = struct.unpack_from(e + "HH", data, 4)
        snap, link = struct.unpack_from(e + "II", data, 16)
        if (major, minor) != (2, 4) or not snap or link not in LINKS:
            raise InputError("Unsupported PCAP version/link type; need raw 802.11 or radiotap")
        p = 24
        while p < len(data):
            if p + 16 > len(data):
                raise InputError("Truncated PCAP record")
            sec, frac, n, orig = struct.unpack_from(e + "IIII", data, p)
            p += 16
            if n > snap or n > orig or frac >= scale or p + n > len(data):
                raise InputError("Invalid PCAP packet length/timestamp")
            yield data[p : p + n], link, sec + frac / scale, "file:0", n < orig
            p += n
        return
    if magic != b"\x0a\x0d\x0d\x0a":
        raise InputError("Unsupported capture format")
    p = 0
    e = None
    interfaces = []
    section = -1
    while p < len(data):
        if p + 12 > len(data):
            raise InputError("Truncated PCAPNG block")
        if data[p : p + 4] == magic:
            bom = data[p + 8 : p + 12]
            e = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(bom)
            if e is None:
                raise InputError("Invalid PCAPNG byte order")
            interfaces = []
            section += 1
        if e is None:
            raise InputError("Missing PCAPNG section")
        kind, n = struct.unpack_from(e + "II", data, p)
        if n < 12 or n % 4 or p + n > len(data) or struct.unpack_from(e + "I", data, p + n - 4)[0] != n:
            raise InputError("Invalid PCAPNG block size")
        b = data[p + 8 : p + n - 4]
        p += n
        if kind == 0x0A0D0D0A:
            if len(b) < 16 or struct.unpack_from(e + "H", b, 4)[0] != 1:
                raise InputError("Unsupported PCAPNG section")
        elif kind == 1:
            if len(b) < 8:
                raise InputError("Invalid interface block")
            link, _, snap = struct.unpack_from(e + "HHI", b)
            scale = 1e6
            offset = 0
            q = 8
            fcs = None
            while q + 4 <= len(b):
                code, size = struct.unpack_from(e + "HH", b, q)
                q += 4
                if code == 0:
                    break
                if q + size > len(b):
                    raise InputError("Invalid interface option")
                v = b[q : q + size]
                q += (size + 3) // 4 * 4
                if code == 9 and size == 1:
                    exponent = v[0] & 127
                    if exponent > 63:
                        raise InputError("Unsupported timestamp resolution")
                    scale = (2 if v[0] & 128 else 10) ** exponent
                if code == 14 and size == 8:
                    offset = struct.unpack(e + "q", v)[0]
                if code == 13 and size == 1:
                    fcs = v[0]
            # Raw 802.11 with an explicit FCS is not decoded in this release.
            interfaces.append((link if not (link == 105 and fcs) else -1, scale, offset, snap))
        elif kind == 6:
            if len(b) < 20:
                raise InputError("Truncated enhanced packet block")
            idx, hi, lo, cap, orig = struct.unpack_from(e + "IIIII", b)
            if idx >= len(interfaces) or cap > orig or 20 + (cap + 3) // 4 * 4 > len(b):
                raise InputError("Invalid enhanced packet block")
            link, scale, offset, snap = interfaces[idx]
            if snap and cap > snap:
                raise InputError("Packet exceeds interface snaplen")
            yield b[20 : 20 + cap], link, offset + ((hi << 32) | lo) / scale, f"file:{section}:{idx}", cap < orig
        elif kind in (2, 3):
            # Unsupported timestamp-free/obsolete packet blocks are counted, not silently lost.
            yield b"", -1, 0, f"file:{section}:unsupported", False


SQLITE_MAGIC = b"SQLite format 3\x00"


def kismet(data):
    """Yield AP advertisement frames from a Kismet log (.kismet, an SQLite database).

    The database is deserialised into memory and opened query-only with untrusted schema features off;
    only the `packets` table is read, and every frame goes through the same decoder as PCAP input.
    """
    con = sqlite3.connect(":memory:")
    con.text_factory = lambda b: b.decode("utf-8", "replace")  # text in a damaged log may not be valid UTF-8
    try:
        try:
            con.deserialize(data)
            con.execute("PRAGMA query_only=ON")
            con.execute("PRAGMA trusted_schema=OFF")
            kinds = dict(con.execute("SELECT name, type FROM sqlite_master WHERE name IN ('packets','KISMET')"))
            cols = {r[1] for r in con.execute("PRAGMA table_info(packets)")} if kinds.get("packets") == "table" else set()
        except (sqlite3.Error, ValueError) as e:
            raise InputError("Invalid Kismet log") from e
        if not {"ts_sec", "ts_usec", "phyname", "dlt", "packet", "datasource"} <= cols:
            raise InputError("Not a Kismet log with packet records. Enable packet logging in Kismet (kismetdb) and export again.")
        try:
            rows = con.execute(
                "SELECT ts_sec, ts_usec, dlt, packet, datasource FROM packets WHERE phyname='IEEE802.11' ORDER BY ts_sec, ts_usec LIMIT ?",
                (MAX_PACKETS + 1,),
            )
            for ts, us, dlt, pkt, src in rows:
                ok = isinstance(ts, int) and isinstance(us, int) and isinstance(pkt, bytes) and 0 <= us < 1_000_000
                link = dlt if ok and dlt in LINKS else -1
                yield (pkt if ok else b""), link, (ts + us / 1e6 if ok else math.nan), "kismet:" + str(src)[:60], False
        except (sqlite3.Error, ValueError) as e:
            raise InputError("Damaged Kismet log") from e
    finally:
        con.close()


def load_bytes(data, name, provenance="recorded"):
    if len(data) > MAX_BYTES:
        raise InputError("Input exceeds 32 MiB")
    if provenance not in ("recorded", "synthetic", "authorized-export"):
        raise InputError("Invalid provenance")
    obs = []
    stats = {"packets": 0, "ignored": 0, "errors": 0, "unsupported": 0, "coverage": "unknown", "warnings": []}
    stamps = []
    if name.lower().endswith(".json"):
        if len(data) > MAX_JSON_BYTES:
            raise InputError("JSON input exceeds 4 MiB")
        try:
            doc = json.loads(data)
        except (ValueError, UnicodeError, RecursionError) as e:
            raise InputError("Invalid JSON") from e
        if not isinstance(doc, dict) or not isinstance(doc.get("observations"), list):
            raise InputError("Expected observations array")
        if doc.get("provenance") == "synthetic":
            provenance = "synthetic"
        if len(doc["observations"]) > MAX_OBSERVATIONS:
            raise InputError("Too many observations")
        seen = set()
        for row in doc["observations"]:
            item = normalize(row)
            key = (item["sensor"], item["packet"])
            if key in seen:
                raise InputError("Duplicate evidence reference")
            seen.add(key)
            obs.append(item)
            stamps.append(item["timestamp"])
        stats["packets"] = len(obs)
        intervals = doc.get("coverage_intervals", [])
        if not isinstance(intervals, list) or len(intervals) > 2000:
            raise InputError("Invalid coverage intervals")
        stats["coverage_intervals"] = []
        for item in intervals:
            if not isinstance(item, dict):
                raise InputError("Invalid coverage interval")
            a = number(item.get("start"), 0, 4102444800, "coverage start")
            b = number(item.get("end"), 0, 4102444800, "coverage end")
            ch = number(item.get("channel"), 1, 233, "coverage channel")
            if (
                a >= b
                or int(ch) != ch
                or item.get("status") not in ("observed", "gap")
                or not isinstance(item.get("sensor"), str)
                or not item["sensor"]
                or len(item["sensor"]) > 100
                or not isinstance(item.get("source"), str)
                or not item["source"].strip()
                or len(item["source"]) > 256
            ):
                raise InputError("Invalid coverage declaration")
            stats["coverage_intervals"].append(
                {"start": a, "end": b, "channel": int(ch), "sensor": item["sensor"], "status": item["status"], "source": item["source"]}
            )
        if intervals:
            stats["coverage"] = "operator-declared; not independently verified"
    else:
        source = kismet(data) if data[:16] == SQLITE_MAGIC else records(data)
        for i, (packet, link, t, sensor, trunc) in enumerate(source, 1):
            if i > MAX_PACKETS:
                raise InputError("Too many packets")
            stats["packets"] = i
            if link not in LINKS:
                stats["unsupported"] += 1
                continue
            if not math.isfinite(t) or not 0 <= t <= 4102444800:
                stats["errors"] += 1
                continue
            stamps.append(t)
            try:
                item = decode(packet, link, t, i, sensor, trunc)
            except (InputError, struct.error):
                stats["errors"] += 1
                continue
            if item is None:
                stats["ignored"] += 1
            else:
                obs.append(item)
            if len(obs) > MAX_OBSERVATIONS:
                raise InputError("Too many AP observations")
    stats["observations"] = len(obs)
    stats["start"] = min(stamps) if stamps else None
    stats["end"] = max(stamps) if stamps else None
    if not obs:
        stats["warnings"].append("No supported AP advertisements; no absence inference.")
    if stats["errors"] or stats["unsupported"]:
        stats["warnings"].append("Some records could not be interpreted; coverage remains unknown.")
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "name": Path(name).name,
        "provenance": provenance,
        "stats": stats,
        "observations": sorted(obs, key=lambda x: (x["timestamp"], x["sensor"], x["packet"])),
    }


def load(path, provenance="recorded"):
    with open(path, "rb") as f:
        data = f.read(MAX_BYTES + 1)
    return load_bytes(data, str(path), provenance)
