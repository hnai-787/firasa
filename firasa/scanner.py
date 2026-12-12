"""Nearby access point scanning through the operating system's own Wi-Fi service.

FiRasa asks the OS to run an ordinary Wi-Fi scan (the same scan the network menu runs)
and reads the access point advertisements it reports. It never sends frames itself,
never uses monitor mode, never joins networks, and never records client devices.
"""

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time

from .capture import InputError, mac, rsn
from .capture import ssid as check_ssid

SCAN_WAIT = 4.0  # seconds the OS needs to finish one scan
MAX_SWEEPS = 6
WINDOW = 30  # seconds; matches the assessment policy window
MAX_BSS = 2000


class ScanUnavailable(RuntimeError):
    pass


# ---------------------------------------------------------------- parsing


def channel_for(freq_mhz):
    if not freq_mhz:
        return None
    if freq_mhz == 2484:
        return 14
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5
    if 5000 < freq_mhz < 5900:
        return (freq_mhz - 5000) // 5
    if 5950 < freq_mhz <= 7125:
        return (freq_mhz - 5950) // 5
    return None


def band_for(freq_mhz):
    if not freq_mhz:
        return None
    return "2.4 GHz" if freq_mhz < 3000 else "5 GHz" if freq_mhz < 5925 else "6 GHz"


def elements(blob):
    """Split raw 802.11 information elements; tolerate a truncated tail."""
    out = {}
    p = 0
    while p + 2 <= len(blob):
        tag, n = blob[p], blob[p + 1]
        p += 2
        if p + n > len(blob):
            break
        out.setdefault(tag, []).append(bytes(blob[p : p + n]))
        p += n
    return out


def decode_name(raw):
    """Return (name, encoding). Names that are not valid UTF-8 are kept with \\xNN escapes so they are still compared."""
    if not raw or not any(raw):
        return None, None
    try:
        name, enc = raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        name, enc = raw.decode("utf-8", "backslashreplace"), "non-utf-8"
    name = "".join(c if 32 <= ord(c) != 127 else f"\\x{ord(c):02x}" for c in name)
    if enc == "utf-8" and name != raw.decode("utf-8"):
        enc = "control-characters"
    # Escapes can push a 32-byte name past the SSID limit; keep the readable start.
    while len(name.encode("utf-8")) > 32:
        name = name[:-1]
    try:
        check_ssid(name)
    except InputError:
        return None, None
    return name, enc


def from_elements(*, bssid, ies, freq_mhz=None, rssi=None, beacon_interval=None, capability=None, ssid_raw=None):
    """Build one observation plus its fingerprint attributes from raw advertisement data."""
    e = elements(ies)
    name, encoding = decode_name(e.get(0, [ssid_raw or b""])[0])
    privacy = bool(capability & 16) if capability is not None else None
    wpa1 = any(x[:4] == b"\x00\x50\xf2\x01" for x in e.get(221, []))
    try:
        if 48 in e:
            security, pmf = rsn(e[48][0])
        elif wpa1:
            security, pmf = "WPA1", "disabled"
        elif privacy is False:
            security, pmf = "open", "disabled"
        else:
            security, pmf = "legacy-or-unknown", None
    except Exception:
        security, pmf = "legacy-or-unknown", "invalid"
    ext = e.get(255, [])
    gens = [
        g
        for g, ok in (
            ("HT", 45 in e),
            ("VHT", 191 in e),
            ("HE", any(x[:1] == b"\x23" for x in ext)),
            ("EHT", any(x[:1] == b"\x6c" for x in ext)),
        )
        if ok
    ]
    all_rates = e.get(1, []) + e.get(50, [])
    rates = sorted({b & 0x7F for x in all_rates for b in x})
    basic = sorted({b & 0x7F for x in all_rates for b in x if b & 0x80})
    vendor_tags = {x[:4].hex() for x in e.get(221, []) if len(x) >= 4}
    # Vendor organisations (OUIs) only: APs vary vendor element types between beacons and probe responses.
    vendors = sorted({v[:6] for v in vendor_tags})
    country = next((x[:2].decode("ascii", "replace") for x in e.get(7, []) if len(x) >= 2 and x[:2].isalpha()), None)
    ds = e.get(3, [b""])[0]
    channel = ds[0] if len(ds) == 1 and 1 <= ds[0] <= 233 else channel_for(freq_mhz)
    obs = {
        "ssid": name,
        "bssid": mac(bssid),
        "security": security,
        "pmf": pmf,
        "protocol": ",".join(gens) or None,
        "channel": channel,
        "frequency": freq_mhz if freq_mhz and 2000 <= freq_mhz <= 7200 else None,
        "rssi": int(rssi) if rssi is not None and -128 <= rssi <= 0 else None,
        "beacon_interval": beacon_interval if beacon_interval and 1 <= beacon_interval <= 65535 else None,
        "quality": "adequate" if name and pmf != "invalid" else "partial",
    }
    traits = {
        "rates": rates,
        "basic_rates": basic,
        "vendor_elements": vendors,
        "country": country,
        "wps": "0050f204" in vendor_tags,
        "privacy": privacy,
        "band": band_for(freq_mhz),
        "source": "raw-elements",
    }
    if encoding and encoding != "utf-8":
        traits["ssid_encoding"] = encoding
    return obs, traits


STABLE = ("ssid", "security", "pmf", "protocol", "beacon_interval")
STABLE_TRAITS = ("rates", "basic_rates", "vendor_elements", "country", "privacy")


def fingerprint(obs, traits):
    """Stable identity attributes. Channel, signal and beacon clock change legitimately, so they are not part of it."""
    fp = {k: obs.get(k) for k in STABLE}
    fp.update({k: traits.get(k) for k in STABLE_TRAITS})
    fp["bssid"] = obs["bssid"]
    fp["source"] = traits.get("source")
    return fp


def fingerprint_hash(fp):
    return hashlib.sha256(json.dumps(fp, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:20]


# ---------------------------------------------------------------- nmcli (Linux) text output


def split_nmcli(line):
    """Split one `nmcli -t` line on unescaped colons and undo nmcli's backslash escapes."""
    fields, cur, i = [], [], 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            cur.append(line[i + 1])
            i += 2
            continue
        if ch == ":":
            fields.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    fields.append("".join(cur))
    return fields


def parse_nmcli(text, sensor):
    rows = []
    for line in text.splitlines():
        parts = split_nmcli(line)
        if len(parts) < 6:
            continue
        name, bssid, chan, freq, signal, sec = parts[:6]
        try:
            b = mac(bssid)
        except InputError:
            continue
        digits = "".join(ch for ch in freq.split(" ")[0] if ch.isdigit())
        mhz = int(digits) if digits else None
        pct = int(signal) if signal.isdigit() and int(signal) <= 100 else None
        o = {
            "ssid": decode_name(name.encode("utf-8"))[0],
            "bssid": b,
            "security": "open" if sec.strip() in ("", "--") else None,
            "pmf": None,
            "protocol": None,
            "channel": int(chan) if chan.isdigit() and 1 <= int(chan) <= 233 else None,
            "frequency": mhz if mhz and 2000 <= mhz <= 7200 else None,
            "rssi": int(pct / 2 - 100) if pct is not None else None,
            "beacon_interval": None,
            "quality": "partial",
        }
        traits = {
            "auth_text": sec,
            "band": band_for(mhz),
            "source": "nmcli-summary",
            "privacy": None,
            "rates": [],
            "basic_rates": [],
            "vendor_elements": [],
            "country": None,
            "wps": None,
            "sensor": sensor,
        }
        rows.append((o, traits))
    return rows


# ---------------------------------------------------------------- Windows Native Wi-Fi API


class _Windows:
    name = "windows-wlanapi"

    def __init__(self):
        import ctypes
        from ctypes import wintypes as w

        self.c, self.w = ctypes, w
        try:
            api = ctypes.WinDLL("wlanapi.dll")
        except OSError as e:
            raise ScanUnavailable("The Windows WLAN service is not available on this computer.") from e
        P, H, D = ctypes.c_void_p, w.HANDLE, w.DWORD
        api.WlanOpenHandle.argtypes = [D, P, ctypes.POINTER(D), ctypes.POINTER(H)]
        api.WlanCloseHandle.argtypes = [H, P]
        api.WlanEnumInterfaces.argtypes = [H, P, ctypes.POINTER(P)]
        api.WlanScan.argtypes = [H, P, P, P, P]
        api.WlanGetNetworkBssList.argtypes = [H, P, P, ctypes.c_int, w.BOOL, P, ctypes.POINTER(P)]
        api.WlanFreeMemory.argtypes = [P]
        api.WlanFreeMemory.restype = None
        for fn in (api.WlanOpenHandle, api.WlanCloseHandle, api.WlanEnumInterfaces, api.WlanScan, api.WlanGetNetworkBssList):
            fn.restype = D
        self.api = api

        class GUID(ctypes.Structure):
            _fields_ = [("a", w.DWORD), ("b", w.WORD), ("c", w.WORD), ("d", ctypes.c_ubyte * 8)]

        class IFACE(ctypes.Structure):
            _fields_ = [("guid", GUID), ("desc", ctypes.c_wchar * 256), ("state", w.DWORD)]

        class IFLIST(ctypes.Structure):
            _fields_ = [("n", w.DWORD), ("i", w.DWORD)]

        class SSID(ctypes.Structure):
            _fields_ = [("len", ctypes.c_ulong), ("ssid", ctypes.c_ubyte * 32)]

        class RATES(ctypes.Structure):
            _fields_ = [("len", ctypes.c_ulong), ("rates", ctypes.c_ushort * 126)]

        class BSS(ctypes.Structure):
            _fields_ = [
                ("ssid", SSID),
                ("phy", ctypes.c_ulong),
                ("bssid", ctypes.c_ubyte * 6),
                ("bss_type", w.DWORD),
                ("phy_type", w.DWORD),
                ("rssi", ctypes.c_long),
                ("quality", ctypes.c_ulong),
                ("in_reg", ctypes.c_ubyte),
                ("beacon", ctypes.c_ushort),
                ("ts", ctypes.c_ulonglong),
                ("host_ts", ctypes.c_ulonglong),
                ("cap", ctypes.c_ushort),
                ("freq_khz", ctypes.c_ulong),
                ("rates", RATES),
                ("ie_off", ctypes.c_ulong),
                ("ie_len", ctypes.c_ulong),
            ]

        class BSSLIST(ctypes.Structure):
            _fields_ = [("size", w.DWORD), ("n", w.DWORD)]

        self.IFACE, self.IFLIST, self.BSS, self.BSSLIST, self.GUID = IFACE, IFLIST, BSS, BSSLIST, GUID
        self.handle = w.HANDLE()
        ver = w.DWORD()
        if api.WlanOpenHandle(2, None, ctypes.byref(ver), ctypes.byref(self.handle)) != 0:
            raise ScanUnavailable("Could not open the Windows WLAN service. Check that Wi-Fi is turned on.")

    def close(self):
        if self.handle:
            self.api.WlanCloseHandle(self.handle, None)
            self.handle = None

    def adapters(self):
        c = self.c
        ptr = c.c_void_p()
        if self.api.WlanEnumInterfaces(self.handle, None, c.byref(ptr)) != 0:
            raise ScanUnavailable("Could not list Wi-Fi adapters.")
        try:
            n = c.cast(ptr, c.POINTER(self.IFLIST)).contents.n
            arr = c.cast(ptr.value + 8, c.POINTER(self.IFACE * n)).contents
            states = {
                0: "not ready",
                1: "connected",
                2: "connecting",
                3: "disconnecting",
                4: "disconnected",
                5: "associating",
                6: "discovering",
                7: "authenticating",
            }
            out = []
            for i, it in enumerate(arr):
                g = self.GUID()
                c.memmove(c.byref(g), c.byref(it.guid), c.sizeof(g))
                out.append({"id": f"wlan{i}", "label": it.desc, "state": states.get(it.state, "unknown"), "_guid": g})
            return out
        finally:
            self.api.WlanFreeMemory(ptr)

    def trigger(self, adapter):
        # The same request the Windows network menu makes; the OS runs and paces the scan.
        rc = self.api.WlanScan(self.handle, self.c.byref(adapter["_guid"]), None, None, None)
        if rc != 0:
            raise ScanUnavailable(f"{adapter['label']} refused the scan request (error {rc}). Check that the adapter is still connected.")

    def read(self, adapter):
        c = self.c
        ptr = c.c_void_p()
        rc = self.api.WlanGetNetworkBssList(self.handle, c.byref(adapter["_guid"]), None, 3, False, None, c.byref(ptr))
        if rc == 5:
            raise ScanUnavailable(
                "Windows blocked access to Wi-Fi scan results. Allow location access for desktop apps in Settings › Privacy & security › Location."
            )
        if rc != 0:
            raise ScanUnavailable(f"Windows could not return scan results for {adapter['label']} (error {rc}).")
        try:
            head = c.cast(ptr, c.POINTER(self.BSSLIST)).contents
            start, end = ptr.value, ptr.value + head.size
            size = c.sizeof(self.BSS)
            count = min(head.n, MAX_BSS, max(0, (head.size - 8) // size))
            out = []
            for i in range(count):
                addr = start + 8 + i * size
                b = self.BSS.from_address(addr)
                ies = b""
                if 0 < b.ie_len <= 8192 and addr + b.ie_off + b.ie_len <= end:
                    ies = c.string_at(addr + b.ie_off, b.ie_len)
                raw = bytes(b.ssid.ssid[: min(b.ssid.len, 32)])
                try:
                    o, tr = from_elements(
                        bssid=":".join(f"{x:02x}" for x in b.bssid),
                        ies=ies,
                        freq_mhz=b.freq_khz // 1000 or None,
                        rssi=b.rssi,
                        beacon_interval=b.beacon,
                        capability=b.cap,
                        ssid_raw=raw,
                    )
                except InputError:
                    continue
                # Beacon clock (µs) and the host time it was received (100 ns); used to spot two radios behind one address.
                if b.ts and b.host_ts:
                    tr["tsf_offset_ms"] = round(b.host_ts / 10_000 - b.ts / 1000, 1)
                out.append((o, tr))
            return out
        finally:
            self.api.WlanFreeMemory(ptr)


# ---------------------------------------------------------------- public entry points


def backend_status():
    system = platform.system()
    if system == "Windows":
        try:
            w = _Windows()
            try:
                ads = w.adapters()
            finally:
                w.close()
            if not ads:
                return {
                    "available": False,
                    "backend": "windows-wlanapi",
                    "adapters": [],
                    "reason": "No Wi-Fi adapter found. Connect an adapter and refresh.",
                }
            return {
                "available": True,
                "backend": "windows-wlanapi",
                "adapters": [{k: v for k, v in a.items() if not k.startswith("_")} for a in ads],
            }
        except ScanUnavailable as e:
            return {"available": False, "backend": "windows-wlanapi", "adapters": [], "reason": str(e)}
        except OSError as e:
            return {"available": False, "backend": "windows-wlanapi", "adapters": [], "reason": f"The Windows WLAN service failed: {e}"}
    if system == "Linux" and shutil.which("nmcli"):
        return {
            "available": True,
            "backend": "nmcli",
            "adapters": [{"id": "default", "label": "NetworkManager default adapter", "state": "unknown"}],
        }
    return {
        "available": False,
        "backend": None,
        "adapters": [],
        "reason": "Scanning needs FiRasa running directly on a computer with Wi-Fi (Windows, or Linux with NetworkManager). It is not available inside Docker.",
    }


def check_sweeps(sweeps):
    if type(sweeps) is not int or not 1 <= sweeps <= MAX_SWEEPS:
        raise InputError(f"Sweeps must be a whole number from 1 to {MAX_SWEEPS}")
    return sweeps


def system_env(env=None):
    """Environment for running system tools from a bundled app.

    PyInstaller points LD_LIBRARY_PATH at its bundled libraries; a system program such as nmcli must get the
    original value back, or it may load the bundle's copies of shared libraries instead of the system's.
    """
    env = dict(os.environ if env is None else env)
    if getattr(sys, "frozen", False) and "LD_LIBRARY_PATH" in env:
        orig = env.pop("LD_LIBRARY_PATH_ORIG", None)
        if orig:
            env["LD_LIBRARY_PATH"] = orig
        else:
            del env["LD_LIBRARY_PATH"]
    return env


def _nmcli_once():
    try:
        res = subprocess.run(
            ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "yes"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env=system_env(),
        )
    except subprocess.TimeoutExpired as e:
        raise ScanUnavailable("NetworkManager did not finish the scan within 30 seconds.") from e
    except OSError as e:
        raise ScanUnavailable(f"Could not run nmcli: {e}") from e
    if res.returncode != 0:
        detail = (res.stderr or "").strip().splitlines()[:1]
        raise ScanUnavailable("NetworkManager could not scan" + (f": {detail[0][:200]}" if detail else f" (exit code {res.returncode})."))
    return res.stdout


def scan(sweeps=3, adapter_ids=None, sleep=time.sleep, clock=time.time, deadline=None):
    """Run up to `sweeps` OS scans and return (observations, traits, adapters_used, sweeps_done).

    Each AP sighting is one observation; `traits` is keyed by the observation's packet number.
    When `deadline` is given, no sweep starts that would end after it (at least one sweep always runs).
    """
    check_sweeps(sweeps)
    system = platform.system()
    results = []
    done = 0
    last = SCAN_WAIT + 0.5

    def room():
        return deadline is None or done == 0 or clock() + last <= deadline

    if system == "Windows":
        w = _Windows()
        try:
            ads = [a for a in w.adapters() if adapter_ids in (None, []) or a["id"] in adapter_ids]
            if not ads:
                raise InputError("Choose at least one connected Wi-Fi adapter")
            used = [{k: v for k, v in a.items() if not k.startswith("_")} for a in ads]
            while done < sweeps and room():
                t0 = clock()
                for a in ads:
                    w.trigger(a)
                sleep(SCAN_WAIT)
                t = clock()
                for a in ads:
                    for o, tr in w.read(a):
                        results.append((t, a["id"], o, tr))
                done += 1
                last = max(clock() - t0, SCAN_WAIT)
        except OSError as e:
            raise ScanUnavailable(f"The Wi-Fi adapter stopped responding during the scan ({e}). Check that it is still connected.") from e
        finally:
            w.close()
    elif system == "Linux" and shutil.which("nmcli"):
        used = [{"id": "default", "label": "NetworkManager default adapter", "state": "unknown"}]
        while done < sweeps and room():
            t0 = clock()
            if done:
                sleep(SCAN_WAIT)
            text = _nmcli_once()
            t = clock()
            for o, tr in parse_nmcli(text, "default"):
                results.append((t, "default", o, tr))
            done += 1
            last = max(clock() - t0, SCAN_WAIT)
    else:
        raise ScanUnavailable(backend_status()["reason"])
    obs, traits = [], {}
    for i, (t, sensor, o, tr) in enumerate(results, 1):
        obs.append({**o, "timestamp": t, "packet": i, "sensor": f"scan:{sensor}"})
        traits[i] = tr
    return obs, traits, used, done


def live_scan(store, sweeps=3, adapter_ids=None, sleep=time.sleep, clock=time.time):
    """Scan, store sightings and fingerprints, and return the stored scan id.

    A session stays inside one 30-second assessment window so its sightings are judged together:
    FiRasa waits for a fresh window when the planned scan would not fit, and stops early if it runs long.
    """
    check_sweeps(sweeps)
    duration = sweeps * (SCAN_WAIT + 0.5)
    left = WINDOW - clock() % WINDOW
    if left < duration + 1 and duration < WINDOW:
        sleep(left + 0.05)
    started = clock()
    deadline = started - started % WINDOW + WINDOW - 0.25
    obs, traits, used, done = scan(sweeps, adapter_ids, sleep=sleep, clock=clock, deadline=deadline)
    backend = "windows-wlanapi" if platform.system() == "Windows" else "nmcli" if platform.system() == "Linux" else platform.system()
    return store.record_scan(started, clock(), backend, done, used, obs, traits)
