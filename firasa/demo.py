"""Explicitly synthetic normalized metadata examples; not radio captures."""

import json
from .capture import load_bytes, InputError

BASE = 1760000000
SEC = "RSN:000fac04:000fac04:000fac08"
GROUP = {
    "ssid": "FIRASA-DEMO",
    "complete": True,
    "operator": "Demo fixture",
    "source": "Synthetic inventory — not empirical",
    "effective_at": BASE - 1000,
}
PROFILE = {
    **{k: GROUP[k] for k in ("ssid", "operator", "source", "effective_at")},
    "bssid": "02:00:00:00:00:01",
    "security": SEC,
    "pmf": "required",
    "channel": 36,
    "protocol": "HT,VHT,HE",
    "beacon_interval": 100,
}


def example(condition):
    conditions = {
        "C0": {},
        "C1": {"channel": 44},
        "C2": {"bssid": "02:00:00:00:00:09"},
        "C3": {"pmf": "disabled"},
        "C4": {"security": "open", "pmf": "disabled"},
        "C5": {},
        "C6": {"quality": "partial", "security": None},
    }
    idx = int(condition[1:])
    t = BASE + idx * 60
    obs = []
    for j in range(3):
        o = {k: PROFILE[k] for k in ("ssid", "bssid", "security", "pmf", "channel", "protocol", "beacon_interval")}
        o.update(timestamp=t + j, packet=j + 1, sensor="synthetic", quality="adequate")
        o.update(conditions[condition])
        obs.append(o)
    if condition == "C3":
        obs[0]["pmf"] = "required"
    if condition == "C0":
        obs.extend([{**o, "bssid": "02:00:00:00:00:02", "packet": o["packet"] + 3} for o in obs])
    return {"provenance": "synthetic", "condition": condition, "observations": obs}


def seed(store):
    if store.inventory()["groups"] or store.runs():
        raise InputError("Demo requires a fresh, separate database")
    store.add_group(GROUP)
    store.add_profile(PROFILE)
    store.add_profile({**PROFILE, "bssid": "02:00:00:00:00:02"})
    # The independently documented channel change is only effective for later observations.
    store.add_profile({**PROFILE, "channel": 44, "effective_at": BASE + 60, "source": "Synthetic approved maintenance record"})
    # Scope this version to a particular fixture sequence; restore at next condition.
    store.add_profile({**PROFILE, "effective_at": BASE + 120, "source": "Synthetic approved restore record"})
    ids = []
    for i in range(7):
        condition = f"C{i}"
        data = json.dumps(example(condition)).encode()
        ids.append(store.analyze(load_bytes(data, condition + ".json", "synthetic")))
    return {"provenance": "synthetic", "run_ids": ids, "note": "Demo fixtures only. No real attack, RF capture or measured performance."}
