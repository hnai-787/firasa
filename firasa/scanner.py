"""Nearby access point scanning through the operating system's own Wi-Fi service.

FiRasa asks the OS to run an ordinary Wi-Fi scan (the same scan the network menu runs)
and reads the access point advertisements it reports. It never sends frames itself,
never uses monitor mode, never joins networks, and never records client devices.
"""
import hashlib, json, platform, re, shutil, subprocess, sys, time
from .capture import InputError, mac, ssid as check_ssid, rsn

SCAN_WAIT = 4.0          # seconds the OS needs to finish one scan
MAX_SWEEPS = 6
class ScanUnavailable(RuntimeError): pass

# ---------------------------------------------------------------- parsing

def channel_for(freq_mhz):
    if not freq_mhz: return None
    if freq_mhz == 2484: return 14
    if 2412 <= freq_mhz <= 2472: return (freq_mhz - 2407) // 5
    if 5000 < freq_mhz < 5900: return (freq_mhz - 5000) // 5
    if 5950 < freq_mhz <= 7125: return (freq_mhz - 5950) // 5
    return None

def band_for(freq_mhz):
    if not freq_mhz: return None
    return '2.4 GHz' if freq_mhz < 3000 else '5 GHz' if freq_mhz < 5925 else '6 GHz'

def elements(blob):
    """Split raw 802.11 information elements; tolerate a truncated tail."""
    out = {}; p = 0
    while p + 2 <= len(blob):
        tag, n = blob[p], blob[p + 1]; p += 2
        if p + n > len(blob): break
        out.setdefault(tag, []).append(bytes(blob[p:p + n])); p += n
    return out

def _name(raw):
    if not raw or not any(raw): return None
    try:
        name = raw.decode('utf-8'); check_ssid(name); return name
    except (UnicodeDecodeError, InputError): return None

def from_elements(*, bssid, ies, freq_mhz=None, rssi=None, beacon_interval=None, capability=None, ssid_raw=None):
    """Build one observation plus its fingerprint attributes from raw advertisement data."""
    e = elements(ies)
    name = _name(e.get(0, [ssid_raw or b''])[0])
    privacy = bool(capability & 16) if capability is not None else None
    wpa1 = any(x[:4] == b'\x00\x50\xf2\x01' for x in e.get(221, []))
    try:
        security, pmf = rsn(e[48][0]) if 48 in e else (('WPA1', 'disabled') if wpa1 else ('open', 'disabled') if privacy is False else ('legacy-or-unknown', None))
    except Exception:
        security, pmf = 'legacy-or-unknown', 'invalid'
    gens = [g for g, ok in (('HT', 45 in e), ('VHT', 191 in e), ('HE', any(x[:1] == b'\x23' for x in e.get(255, []))), ('EHT', any(x[:1] == b'\x6c' for x in e.get(255, [])))) if ok]
    rates = sorted({b & 0x7f for x in e.get(1, []) + e.get(50, []) for b in x})
    basic = sorted({b & 0x7f for x in e.get(1, []) + e.get(50, []) for b in x if b & 0x80})
    vendors = sorted({x[:4].hex() for x in e.get(221, []) if len(x) >= 4})
    country = next((x[:2].decode('ascii', 'replace') for x in e.get(7, []) if len(x) >= 2 and x[:2].isalpha()), None)
    ds = e.get(3, [b''])[0]
    channel = ds[0] if len(ds) == 1 and 1 <= ds[0] <= 233 else channel_for(freq_mhz)
    obs = {'ssid': name, 'bssid': mac(bssid), 'security': security, 'pmf': pmf, 'protocol': ','.join(gens) or None,
           'channel': channel, 'frequency': freq_mhz if freq_mhz and 2000 <= freq_mhz <= 7200 else None,
           'rssi': int(rssi) if rssi is not None and -128 <= rssi <= 0 else None,
           'beacon_interval': beacon_interval if beacon_interval and 1 <= beacon_interval <= 65535 else None,
           'quality': 'adequate' if name and pmf != 'invalid' else 'partial'}
    traits = {'rates': rates, 'basic_rates': basic, 'vendor_elements': vendors, 'country': country,
              'wps': '0050f204' in vendors, 'privacy': privacy, 'band': band_for(freq_mhz), 'source': 'raw-elements'}
    return obs, traits

STABLE = ('ssid', 'security', 'pmf', 'protocol', 'beacon_interval')
STABLE_TRAITS = ('rates', 'basic_rates', 'vendor_elements', 'country', 'privacy')

def fingerprint(obs, traits):
    """Stable identity attributes. Channel and signal change legitimately, so they are not part of it."""
    fp = {k: obs.get(k) for k in STABLE}
    fp.update({k: traits.get(k) for k in STABLE_TRAITS})
    fp['bssid'] = obs['bssid']; fp['source'] = traits.get('source')
    return fp

def fingerprint_hash(fp):
    return hashlib.sha256(json.dumps(fp, sort_keys=True, separators=(',', ':')).encode()).hexdigest()[:20]

# ---------------------------------------------------------------- netsh / nmcli text fallbacks

def _auth_to_security(auth):
    a = (auth or '').lower()
    return 'open' if a == 'open' else None   # summary text cannot be compared with approved RSN suites

def parse_netsh(text, sensor):
    """Parse English `netsh wlan show networks mode=bssid` output (fallback only)."""
    rows = []; cur_ssid = None; auth = enc = None; ap = None
    def flush():
        if ap: rows.append(ap)
    for line in text.splitlines():
        m = re.match(r'^SSID \d+ : ?(.*)$', line)
        if m:
            flush(); ap = None; cur_ssid = m.group(1).strip() or None; continue
        m = re.match(r'^\s+(\w[\w ()]*?)\s*: (.*)$', line)
        if not m: continue
        key, val = m.group(1).strip().lower(), m.group(2).strip()
        if key == 'authentication': auth = val
        elif key == 'encryption': enc = val
        elif key.startswith('bssid'):
            flush()
            try: b = mac(val)
            except InputError: ap = None; continue
            name = _name(cur_ssid.encode('utf-8')) if cur_ssid else None
            ap = ({'ssid': name, 'bssid': b, 'security': _auth_to_security(auth), 'pmf': None, 'protocol': None, 'channel': None,
                   'frequency': None, 'rssi': None, 'beacon_interval': None, 'quality': 'partial'},
                  {'auth_text': auth, 'cipher_text': enc, 'band': None, 'source': 'netsh-summary', 'privacy': None,
                   'rates': [], 'basic_rates': [], 'vendor_elements': [], 'country': None, 'wps': None})
        elif ap and key == 'signal':
            pct = re.match(r'(\d+)%', val)
            if pct: ap[0]['rssi'] = int(int(pct.group(1)) / 2 - 100)
        elif ap and key == 'channel' and val.isdigit(): ap[0]['channel'] = int(val)
        elif ap and key == 'band': ap[1]['band'] = val
        elif ap and key == 'radio type': ap[0]['protocol'] = val
    flush()
    return [(o, {**t, 'sensor': sensor}) for o, t in rows]

def parse_nmcli(text, sensor):
    rows = []
    for line in text.splitlines():
        parts = re.split(r'(?<!\\):', line)
        if len(parts) < 6: continue
        name, bssid, chan, freq, signal, sec = [p.replace('\\:', ':') for p in parts[:6]]
        try: b = mac(bssid)
        except InputError: continue
        f = re.match(r'(\d+)', freq)
        mhz = int(f.group(1)) if f else None
        o = {'ssid': _name(name.encode('utf-8')), 'bssid': b, 'security': 'open' if sec.strip() in ('', '--') else None, 'pmf': None,
             'protocol': None, 'channel': int(chan) if chan.isdigit() and 1 <= int(chan) <= 233 else None,
             'frequency': mhz if mhz and 2000 <= mhz <= 7200 else None,
             'rssi': int(int(signal) / 2 - 100) if signal.isdigit() else None, 'beacon_interval': None, 'quality': 'partial'}
        rows.append((o, {'auth_text': sec, 'band': band_for(mhz), 'source': 'nmcli-summary', 'privacy': None, 'rates': [],
                         'basic_rates': [], 'vendor_elements': [], 'country': None, 'wps': None, 'sensor': sensor}))
    return rows

# ---------------------------------------------------------------- Windows Native Wi-Fi API

class _Windows:
    name = 'windows-wlanapi'
    def __init__(self):
        import ctypes
        from ctypes import wintypes as w
        self.c, self.w = ctypes, w
        try: self.api = ctypes.WinDLL('wlanapi.dll')
        except OSError as e: raise ScanUnavailable('The Windows WLAN service is not available on this computer.') from e
        class GUID(ctypes.Structure): _fields_ = [('a', w.DWORD), ('b', w.WORD), ('c', w.WORD), ('d', ctypes.c_ubyte * 8)]
        class IFACE(ctypes.Structure): _fields_ = [('guid', GUID), ('desc', ctypes.c_wchar * 256), ('state', w.DWORD)]
        class IFLIST(ctypes.Structure): _fields_ = [('n', w.DWORD), ('i', w.DWORD), ('items', IFACE * 1)]
        class SSID(ctypes.Structure): _fields_ = [('len', ctypes.c_ulong), ('ssid', ctypes.c_ubyte * 32)]
        class RATES(ctypes.Structure): _fields_ = [('len', ctypes.c_ulong), ('rates', ctypes.c_ushort * 126)]
        class BSS(ctypes.Structure):
            _fields_ = [('ssid', SSID), ('phy', ctypes.c_ulong), ('bssid', ctypes.c_ubyte * 6), ('bss_type', w.DWORD),
                        ('phy_type', w.DWORD), ('rssi', ctypes.c_long), ('quality', ctypes.c_ulong), ('in_reg', ctypes.c_ubyte),
                        ('beacon', ctypes.c_ushort), ('ts', ctypes.c_ulonglong), ('host_ts', ctypes.c_ulonglong),
                        ('cap', ctypes.c_ushort), ('freq_khz', ctypes.c_ulong), ('rates', RATES), ('ie_off', ctypes.c_ulong), ('ie_len', ctypes.c_ulong)]
        class BSSLIST(ctypes.Structure): _fields_ = [('size', w.DWORD), ('n', w.DWORD)]
        self.IFACE, self.IFLIST, self.BSS, self.BSSLIST, self.GUID = IFACE, IFLIST, BSS, BSSLIST, GUID
        self.handle = w.HANDLE(); ver = w.DWORD()
        if self.api.WlanOpenHandle(2, None, ctypes.byref(ver), ctypes.byref(self.handle)) != 0:
            raise ScanUnavailable('Could not open the Windows WLAN service. Check that Wi-Fi is turned on.')

    def close(self):
        if self.handle: self.api.WlanCloseHandle(self.handle, None); self.handle = None

    def adapters(self):
        c = self.c; ptr = c.c_void_p()
        if self.api.WlanEnumInterfaces(self.handle, None, c.byref(ptr)) != 0: raise ScanUnavailable('Could not list Wi-Fi adapters.')
        try:
            n = c.cast(ptr, c.POINTER(self.IFLIST)).contents.n
            arr = c.cast(ptr.value + 8, c.POINTER(self.IFACE * n)).contents
            states = {1: 'connected', 4: 'disconnected', 2: 'connecting', 5: 'associating', 6: 'discovering', 7: 'authenticating', 3: 'disconnecting', 0: 'not ready'}
            out = []
            for i, it in enumerate(arr):
                g = self.GUID(); c.memmove(c.byref(g), c.byref(it.guid), c.sizeof(g))
                out.append({'id': f'wlan{i}', 'label': it.desc, 'state': states.get(it.state, 'unknown'), '_guid': g})
            return out
        finally: self.api.WlanFreeMemory(ptr)

    def trigger(self, adapter):
        # The same request the Windows network menu makes; the OS runs and paces the scan.
        self.api.WlanScan(self.handle, self.c.byref(adapter['_guid']), None, None, None)

    def read(self, adapter):
        c = self.c; ptr = c.c_void_p()
        rc = self.api.WlanGetNetworkBssList(self.handle, c.byref(adapter['_guid']), None, 3, False, None, c.byref(ptr))
        if rc == 5: raise ScanUnavailable('Windows blocked access to Wi-Fi scan results. Allow location access for desktop apps in Settings › Privacy & security › Location.')
        if rc != 0: raise ScanUnavailable(f'Windows could not return scan results (error {rc}).')
        try:
            head = c.cast(ptr, c.POINTER(self.BSSLIST)).contents; base = ptr.value + 8; size = c.sizeof(self.BSS); out = []
            for i in range(min(head.n, 2000)):
                addr = base + i * size; b = self.BSS.from_address(addr)
                ies = c.string_at(addr + b.ie_off, b.ie_len) if 0 < b.ie_len <= 8192 else b''
                raw = bytes(b.ssid.ssid[:min(b.ssid.len, 32)])
                try:
                    out.append(from_elements(bssid=':'.join(f'{x:02x}' for x in b.bssid), ies=ies, freq_mhz=b.freq_khz // 1000 or None,
                                             rssi=b.rssi, beacon_interval=b.beacon, capability=b.cap, ssid_raw=raw))
                except InputError: continue
            return out
        finally: self.api.WlanFreeMemory(ptr)

# ---------------------------------------------------------------- public entry points

def backend_status():
    system = platform.system()
    if system == 'Windows':
        try:
            w = _Windows()
            try: ads = w.adapters()
            finally: w.close()
            if not ads: return {'available': False, 'backend': 'windows-wlanapi', 'adapters': [], 'reason': 'No Wi-Fi adapter found. Connect an adapter and refresh.'}
            return {'available': True, 'backend': 'windows-wlanapi', 'adapters': [{k: v for k, v in a.items() if not k.startswith('_')} for a in ads]}
        except ScanUnavailable as e:
            return {'available': False, 'backend': 'windows-wlanapi', 'adapters': [], 'reason': str(e)}
    if system == 'Linux' and shutil.which('nmcli'):
        return {'available': True, 'backend': 'nmcli', 'adapters': [{'id': 'default', 'label': 'NetworkManager default adapter', 'state': 'unknown'}]}
    return {'available': False, 'backend': None, 'adapters': [],
            'reason': 'Scanning needs FiRasa running directly on a computer with Wi-Fi (Windows, or Linux with NetworkManager). It is not available inside Docker.'}

def scan(sweeps=3, adapter_ids=None, sleep=time.sleep, clock=time.time):
    """Run `sweeps` OS scans and return (observations, traits, adapters_used). Each AP sighting is one observation."""
    if not isinstance(sweeps, int) or not 1 <= sweeps <= MAX_SWEEPS: raise InputError(f'Sweeps must be 1–{MAX_SWEEPS}')
    system = platform.system(); results = []
    if system == 'Windows':
        w = _Windows()
        try:
            ads = [a for a in w.adapters() if adapter_ids in (None, []) or a['id'] in adapter_ids]
            if not ads: raise InputError('Choose at least one connected Wi-Fi adapter')
            for s in range(sweeps):
                for a in ads: w.trigger(a)
                sleep(SCAN_WAIT)
                t = clock()
                for a in ads:
                    for o, tr in w.read(a): results.append((t, a['id'], o, tr))
            used = [{k: v for k, v in a.items() if not k.startswith('_')} for a in ads]
        finally: w.close()
    elif system == 'Linux' and shutil.which('nmcli'):
        used = [{'id': 'default', 'label': 'NetworkManager default adapter', 'state': 'unknown'}]
        for s in range(sweeps):
            text = subprocess.run(['nmcli', '-t', '-f', 'SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY', 'dev', 'wifi', 'list', '--rescan', 'yes'],
                                  capture_output=True, text=True, timeout=30, check=False).stdout
            t = clock()
            for o, tr in parse_nmcli(text, 'default'): results.append((t, 'default', o, tr))
            if s + 1 < sweeps: sleep(SCAN_WAIT)
    else:
        raise ScanUnavailable(backend_status()['reason'])
    obs, traits = [], {}
    for i, (t, sensor, o, tr) in enumerate(results, 1):
        obs.append({**o, 'timestamp': t, 'packet': i, 'sensor': f'scan:{sensor}'})
        traits[(sensor, o['bssid'])] = tr
    return obs, traits, used

WINDOW = 30  # seconds; matches the assessment policy window

def live_scan(store, sweeps=3, adapter_ids=None, sleep=time.sleep, clock=time.time):
    """Scan, store sightings and fingerprints, and return the stored scan id."""
    duration = sweeps * (SCAN_WAIT + 0.5)
    left = WINDOW - clock() % WINDOW
    # Keep one session inside one assessment window so its sightings are judged together.
    if left < duration + 1 and duration < WINDOW: sleep(left + 0.05)
    started = clock()
    obs, traits, used = scan(sweeps, adapter_ids, sleep=sleep, clock=clock)
    backend = backend_status().get('backend') or platform.system()
    return store.record_scan(started, clock(), backend, sweeps, used, obs, traits)
