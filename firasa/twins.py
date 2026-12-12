"""Evil-twin signs across access points that share (or imitate) a network name.

These are signs worth a look, not proof: a mesh system or a mixed-vendor office network
can show some of them legitimately. Approved inventory records turn signs into decisions.

Each sign names the access points it is about. When an approved access point is present,
network-wide signs point at the others; without an inventory they point at the newer ones,
so an established access point is not flagged because a newcomer differs from it.
"""

import unicodedata

SAE_AKMS = {"000fac08", "000fac09", "000fac18", "000fac19"}
CLOCK_GAP_MS = 10_000  # legitimate APs drift by under 2 s within a scan (measured); clones differ by far more
MIN_LOOKALIKE = 4

# Visually confusable characters (a practical subset of Unicode UTS #39 confusables).
# fmt: off
CONFUSABLE = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t",
    "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ү": "y", "һ": "h",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "τ": "t", "υ": "u", "ι": "i", "κ": "k", "χ": "x",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P",
    "Τ": "T", "Υ": "Y", "Χ": "X",
    # Digits and Latin lookalikes
    "0": "O", "1": "l", "I": "l", "|": "l", "5": "S", "$": "S", "@": "a",
    # Arabic-script variants that render alike (Persian/Urdu forms)
    "ی": "ي", "ى": "ي", "ک": "ك", "ہ": "ه", "ھ": "ه", "ۃ": "ة", "ۀ": "ه",
}
# fmt: on
ZERO_WIDTH = {"​", "‌", "‍", "⁠", "﻿"}


def protected(security):
    return bool(security) and security not in ("open", "legacy-or-unknown")


def skeleton(name):
    """Fold a name to what it looks like on screen. Case is kept: 'Home' and 'home' look different."""
    n = unicodedata.normalize("NFKC", name or "")
    n = "".join(CONFUSABLE.get(ch, ch) for ch in n if ch not in ZERO_WIDTH)
    n = n.replace("rn", "m").replace("vv", "w")
    return " ".join(n.split())


def scripts(name):
    """Letter scripts used in a name (Latin, Cyrillic, Greek, Arabic, ...)."""
    out = set()
    for ch in name or "":
        if ch.isalpha():
            try:
                out.add(unicodedata.name(ch).split(" ")[0])
            except ValueError:
                pass
    return out


def _akms(fp):
    s = fp.get("security") or ""
    return set(s.split(":")[3].split(",")) if s.startswith("RSN") and s.count(":") >= 3 else set()


def _sec_class(fp):
    s = fp.get("security")
    if s == "open":
        return "Open (no password)"
    if s == "WPA1":
        return "WPA1"
    if s and s.startswith("RSN"):
        return "Protected (WPA2/WPA3)"
    return "Unknown"


def _six_ghz_sae(ap):
    """A 6 GHz radio must use WPA3 (SAE) with protected management frames, so it legitimately differs from a 2.4/5 GHz transition network."""
    akms = _akms(ap["fp"])
    return ap.get("bands") == ["6 GHz"] and bool(akms) and akms <= SAE_AKMS


def vendors(fp):
    """Vendor organisations advertised. Older fingerprints stored OUI+type; compare by organisation only."""
    return tuple(sorted({v[:6] for v in fp.get("vendor_elements") or ()}))


def _same(prev, cur, key):
    return vendors(prev) == vendors(cur) if key == "vendor_elements" else prev.get(key) == cur.get(key)


def _age(a):
    return (a.get("scans_seen") or 0, -(a.get("first_seen") or 0))


def _odd_ones(members, key, approved, fallback=None):
    """Access points whose `key` differs from the reference. Reference = approved APs, else the most established AP.

    When equally established APs already disagree (a first scan, or a mixed mesh) there is no reference:
    `fallback` is returned if given; otherwise both are named when there are exactly two, and none when more.
    """
    if len({key(a) for a in members}) < 2:
        return []
    if approved:
        ref = {key(a) for a in members if a["bssid"] in approved}
        return [a["bssid"] for a in members if a["bssid"] not in approved and key(a) not in ref]
    top = max(_age(a) for a in members)
    leaders = [a for a in members if _age(a) == top]
    if len({key(a) for a in leaders}) > 1:
        if fallback is not None:
            return fallback
        return [a["bssid"] for a in members] if len(members) == 2 else []
    ref = key(leaders[0])
    return [a["bssid"] for a in members if key(a) != ref]


def analyse(aps, snapshot, known=None, acks=None):
    """aps: one scan's named access points. known: {ssid: {bssids seen in earlier scans}}. acks: {bssid: {hash, kind, note}}."""
    known = known or {}
    acks = acks or {}
    groups = {g["ssid"]: g for g in snapshot.get("groups", [])}
    approved_profiles = {}
    for p in sorted(snapshot.get("profiles", []), key=lambda p: (p["effective_at"], p["recorded"], p["id"])):
        approved_profiles[(p["ssid"], p["bssid"])] = p
    by_name = {}
    for ap in aps:
        if ap["ssid"]:
            by_name.setdefault(ap["ssid"], []).append(ap)
    known_names = set(by_name) | set(groups) | set(known)
    networks = []
    for name, members in by_name.items():
        signs = []

        def sign(level, code, text, bssids, signs=signs):
            if bssids:
                signs.append({"level": level, "code": code, "text": text, "bssids": sorted(set(bssids))})

        group = groups.get(name)
        approved = set()
        for ap in members:
            p = approved_profiles.get((name, ap["bssid"]))
            ap["inventory"] = "approved" if p else "not approved" if group else "no inventory"
            if p:
                approved.add(ap["bssid"])
            if group and not p:
                sign(
                    "strong" if group["complete"] else "some",
                    "UNAPPROVED",
                    "Not in the approved inventory for this network" + (", which is marked complete." if group["complete"] else "."),
                    [ap["bssid"]],
                )
            if p:
                diffs = [
                    k
                    for k in ("security", "pmf", "protocol", "beacon_interval")
                    if p.get(k) is not None and ap["fp"].get(k) is not None and p[k] != ap["fp"][k]
                ]
                if diffs:
                    sign(
                        "strong" if {"security", "pmf"} & set(diffs) else "some",
                        "APPROVED_MISMATCH",
                        "Uses an approved address but differs from its approved record: "
                        + ", ".join(d.replace("_", " ") for d in diffs)
                        + ".",
                        [ap["bssid"]],
                    )
            older = [h for h in ap.get("history", []) if h["hash"] != ap["hash"]]
            if older:
                prev = older[-1]["data"]
                weaker = (protected(prev.get("security")) and not protected(ap["fp"].get("security"))) or (
                    prev.get("pmf") == "required" and ap["fp"].get("pmf") != "required"
                )
                changed = [
                    k
                    for k in ("security", "pmf", "protocol", "beacon_interval", "vendor_elements", "rates", "country")
                    if not _same(prev, ap["fp"], k)
                ]
                if changed:
                    sign(
                        "strong" if weaker else "some",
                        "FINGERPRINT_CHANGED",
                        (
                            "Security got weaker since this address was first seen: "
                            if weaker
                            else "Fingerprint changed since this address was first seen: "
                        )
                        + ", ".join(c.replace("_", " ") for c in changed)
                        + ".",
                        [ap["bssid"]],
                    )
            # One address on two channels in the same sweep cannot be one radio.
            per_sweep = {}
            for s in ap.get("sweeps", []):
                if s.get("channel"):
                    per_sweep.setdefault(s["seen"], set()).add(s["channel"])
            clash = sorted({c for chans in per_sweep.values() if len(chans) > 1 for c in chans})
            if clash:
                sign(
                    "strong",
                    "CLONED_ADDRESS",
                    f"The same address was seen on channels {', '.join(map(str, clash))} at the same time: two radios are using it.",
                    [ap["bssid"]],
                )
            offsets = [s["tsf_offset_ms"] for s in ap.get("sweeps", []) if s.get("tsf_offset_ms") is not None]
            if len(offsets) >= 2 and max(offsets) - min(offsets) > CLOCK_GAP_MS:
                gap = (max(offsets) - min(offsets)) / 1000
                sign(
                    "strong",
                    "CLOCK_MISMATCH",
                    f"Beacon clocks under this address disagree by {gap:,.0f} s: two radios are using it, or it restarted during the scan.",
                    [ap["bssid"]],
                )
        # New address under a name seen in earlier scans (the common evil twin when there is no inventory).
        before = known.get(name, set())
        if before and not (group and group["complete"]):
            fresh = [a["bssid"] for a in members if a.get("new") and a["bssid"] not in before and a["bssid"] not in approved]
            sign("some", "NEW_ADDRESS", "A new access point appeared under a name that earlier scans saw only from other addresses.", fresh)
        # Network-wide comparisons, band-aware: a 6 GHz WPA3-only radio beside a WPA2/WPA3 transition network is normal.
        sae = [a for a in members if SAE_AKMS & _akms(a["fp"])]
        comparable = [a for a in members if not (_six_ghz_sae(a) and any(b is not a for b in sae))]
        classes = {_sec_class(a["fp"]) for a in comparable}
        if len(classes) > 1:
            weak = [a["bssid"] for a in comparable if not protected(a["fp"].get("security"))]
            odd = _odd_ones(comparable, lambda a: _sec_class(a["fp"]), approved, fallback=weak or None)
            sign(
                "strong",
                "SECURITY_MISMATCH",
                "Access points with this name advertise different security: " + " vs ".join(sorted(classes)) + ".",
                odd,
            )
        else:
            suites = [a for a in comparable if protected(a["fp"].get("security"))]
            if len({a["fp"]["security"] for a in suites}) > 1:
                sign(
                    "some",
                    "SECURITY_MISMATCH",
                    "Access points with this name use different encryption or key-management settings. One network normally uses one setting everywhere.",
                    _odd_ones(suites, lambda a: a["fp"]["security"], approved),
                )
            pmf_aps = [a for a in comparable if a["fp"].get("pmf")]
            if len({a["fp"]["pmf"] for a in pmf_aps}) > 1:
                sign(
                    "some",
                    "PMF_MISMATCH",
                    "Management-frame protection differs between access points with this name.",
                    _odd_ones(pmf_aps, lambda a: a["fp"]["pmf"], approved),
                )
        if not any(x["code"] == "SECURITY_MISMATCH" for x in signs):
            # Compared within one band only: one router's 2.4 GHz and 5 GHz radios legitimately advertise different capabilities.
            odd_hw = []
            raw = [a for a in members if a["fp"].get("source") == "raw-elements"]
            for band in sorted({b for a in raw for b in a.get("bands", [])}):
                in_band = [a for a in raw if band in a.get("bands", [])]
                odd_hw += _odd_ones(
                    in_band, lambda a: (a["fp"].get("protocol"), vendors(a["fp"]), a["fp"].get("beacon_interval")), approved
                )
            sign(
                "some",
                "HARDWARE_MISMATCH",
                "Hardware fingerprint differs from the other access points with this name on the same band.",
                odd_hw,
            )
        # Lookalike names: flag the newer or unapproved one, never both.
        sk = skeleton(name)
        imitates = None
        for other in sorted(known_names - {name}):
            if len(sk) < MIN_LOOKALIKE or skeleton(other) != sk:
                continue
            mine_known = name in groups or name in known
            other_known = other in groups or other in known
            if mine_known and not other_known:
                continue
            if mine_known == other_known:
                if (name in groups) != (other in groups):
                    if name in groups:
                        continue
                elif other in by_name:
                    mine_first = min((a.get("first_seen") or 0) for a in members)
                    other_first = min((a.get("first_seen") or 0) for a in by_name[other])
                    if (mine_first, name) < (other_first, other):
                        continue
            imitates = imitates or other
            sign("some", "LOOKALIKE_NAME", f"Name looks like “{other}”.", [a["bssid"] for a in members])
        mixed = scripts(name) & {"LATIN", "CYRILLIC", "GREEK"}
        if len(mixed) > 1:
            sign(
                "some",
                "MIXED_ALPHABETS",
                "Name mixes " + " and ".join(sorted(s.title() for s in mixed)) + " letters, a common way to imitate a name.",
                [a["bssid"] for a in members],
            )
        # Acknowledged access points (marked by the operator as a known neighbour) raise no flag
        # while their fingerprint is unchanged; a changed fingerprint brings the flag back.
        for ap in members:
            ack = acks.get(ap["bssid"])
            ap["acknowledged"] = ack if ack and ack.get("hash") == ap.get("hash") else None
        quiet = {a["bssid"] for a in members if a["acknowledged"]}
        kept = []
        for s in signs:
            s["bssids"] = [b for b in s["bssids"] if b not in quiet]
            if s["bssids"]:
                kept.append(s)
        signs = kept
        level = "strong" if any(s["level"] == "strong" for s in signs) else "some" if signs else "none"
        for ap in members:
            mine = {s["level"] for s in signs if ap["bssid"] in s["bssids"]}
            ap["flag"] = "strong" if "strong" in mine else "some" if mine else "none"
        networks.append(
            {
                "ssid": name,
                "level": level,
                "signs": signs,
                "aps": sorted(members, key=lambda a: -(a.get("rssi") or -999)),
                "inventory": "complete" if group and group["complete"] else "partial" if group else "none",
                "imitates": imitates if any(s["code"] == "LOOKALIKE_NAME" for s in signs) else None,
            }
        )
    rank = {"strong": 0, "some": 1, "none": 2}
    networks.sort(key=lambda n: (rank[n["level"]], -len(n["aps"]), n["ssid"].casefold()))
    return networks
