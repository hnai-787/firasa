"""Session-level evaluation, with explicit abstentions and honest provenance."""

import random
import math
import json
from pathlib import Path
from .capture import load, InputError
from .core import assess


def metrics(rows):
    tp = fp = tn = fn = abstain = 0
    benign_hours = 0
    for r in rows:
        positive = r["label"] == "suspicious"
        pred = r["prediction"]
        alert = pred == "suspicious"
        tp += positive and alert
        fp += (not positive) and alert
        tn += (not positive) and not alert
        fn += positive and not alert
        abstain += pred == "inconclusive"
        benign_hours += r.get("authorized_ap_hours", 0)
    div = lambda a, b: a / b if b else None
    precision = div(tp, tp + fp)
    recall = div(tp, tp + fn)
    return {
        "sessions": len(rows),
        "tp": tp,
        "fp": fp,
        "tn_non_alert": tn,
        "fn_including_abstentions": fn,
        "precision": precision,
        "recall": recall,
        "f1": div(2 * tp, 2 * tp + fp + fn),
        "inconclusive_rate": div(abstain, len(rows)),
        "classification_coverage": div(len(rows) - abstain, len(rows)),
        "false_alert_sessions_per_authorized_ap_hour": div(fp, benign_hours),
        "review_session_rate": div(sum(r["prediction"] in ("suspicious", "inconclusive") for r in rows), len(rows)),
    }


def bootstrap(rows, iterations=1000):
    rng = random.Random(232095)
    result = {k: [] for k in ("recall", "precision", "false_alert_sessions_per_authorized_ap_hour")}
    if not rows:
        return {}
    for _ in range(iterations):
        m = metrics([rng.choice(rows) for _ in rows])
        for k in result:
            if m[k] is not None:
                result[k].append(m[k])
    out = {}
    for k, values in result.items():
        values.sort()
        out[k] = [values[int(0.025 * (len(values) - 1))], values[int(0.975 * (len(values) - 1))]] if values else None
    return out


def session_decision(events):
    labels = {e["verdict"] for e in events}
    return "suspicious" if "suspicious" in labels else "inconclusive" if "inconclusive" in labels or not labels else "consistent"


def compare(cap, snapshot):
    full = assess(cap, snapshot)
    # Baseline uses first documented group/profile per identity; no later approved changes.
    first = {}
    groups = {}
    for p in snapshot["profiles"]:
        k = (p["ssid"], p["bssid"])
        first.setdefault(k, p)
    for g in snapshot["groups"]:
        groups.setdefault(g["ssid"], g)
    static = {**snapshot, "groups": list(groups.values()), "profiles": list(first.values())}
    fixed = assess(cap, static)
    # Conventional binary allowlist; abstain if there is no protected observation.
    relevant = [o for o in cap["observations"] if o["ssid"] in groups]
    allow = (
        "inconclusive" if not relevant else "suspicious" if any((o["ssid"], o["bssid"]) not in first for o in relevant) else "consistent"
    )
    return {"allowlist": allow, "fixed_profile": session_decision(fixed["events"]), "firasa": session_decision(full["events"])}


def evaluate(manifest, store):
    path = Path(manifest)
    doc = json.loads(path.read_text(encoding="utf-8"))
    rows = doc.get("sessions", [])
    if not rows or len(rows) > 1000:
        raise InputError("Manifest requires 1–1000 sessions")
    seen = set()
    hashes = set()
    results = {k: [] for k in ("allowlist", "fixed_profile", "firasa")}
    provenance = set()
    snapshot = store.inventory()
    for r in rows:
        sid = r["id"]
        partition = r.get("partition")
        if sid in seen:
            raise InputError("Duplicate session ID")
        seen.add(sid)
        if partition not in ("development", "validation", "test"):
            raise InputError("Missing/invalid partition")
        cap = load(path.parent / r["file"], r.get("provenance", "recorded"))
        if cap["sha256"] in hashes:
            raise InputError("Duplicate capture across sessions/partitions")
        hashes.add(cap["sha256"])
        if partition != "test":
            continue
        label = r["label"]
        hours = r.get("authorized_ap_hours", 0)
        if label not in ("suspicious", "benign") or type(hours) not in (int, float) or not math.isfinite(hours) or hours < 0:
            raise InputError("Invalid ground truth")
        provenance.add(cap["provenance"])
        for k, pred in compare(cap, snapshot).items():
            results[k].append(
                {"id": sid, "condition": r.get("condition", "unknown"), "label": label, "prediction": pred, "authorized_ap_hours": hours}
            )
    if len(provenance) > 1:
        raise InputError("Do not mix synthetic and recorded test sessions")
    if not provenance:
        raise InputError("No test sessions")
    return {
        "provenance": next(iter(provenance)),
        "warning": "Session-level smoke/feasibility metrics, not event-level validation or statistical non-inferiority. Kismet not executed. Snapshot uses currently recorded trust; use only independently pre-established records for a valid locked test.",
        "methods": {k: {"metrics": metrics(v), "bootstrap_95_percent": bootstrap(v), "sessions": v} for k, v in results.items()},
    }
