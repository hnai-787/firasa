"""Evil-twin signs across access points that share (or imitate) a network name.

These are signs worth a look, not proof: a mesh system or a mixed-vendor office network
can show some of them legitimately. Approved inventory records turn signs into decisions.
"""
import re, unicodedata

PROTECTED = lambda s: bool(s) and s not in ('open', 'legacy-or-unknown')

def _norm(name):
    n = unicodedata.normalize('NFKC', name or '').casefold()
    n = n.translate(str.maketrans({'0': 'o', '1': 'i', 'l': 'i', '|': 'i', '!': 'i', '3': 'e', '5': 's', '$': 's', '@': 'a'}))
    return re.sub(r'[^a-z0-9]', '', n)

def _sec(fp):
    s = fp.get('security')
    return 'Open (no password)' if s == 'open' else 'WPA1' if s == 'WPA1' else 'Protected (WPA2/WPA3)' if s and s.startswith('RSN') else 'Unknown'

def analyse(aps, snapshot):
    """aps: [{bssid, ssid, fp, history:[{hash,data,first_seen}], first_seen, ...}] for one scan."""
    groups = {g['ssid']: g for g in snapshot.get('groups', [])}
    approved = {}
    for p in sorted(snapshot.get('profiles', []), key=lambda p: (p['effective_at'], p['recorded'], p['id'])):
        approved[(p['ssid'], p['bssid'])] = p
    by_name = {}
    for ap in aps:
        if ap['ssid']: by_name.setdefault(ap['ssid'], []).append(ap)
    known_names = set(by_name) | set(groups)
    networks = []
    for name, members in by_name.items():
        signs = []
        def sign(level, code, text, bssids):
            signs.append({'level': level, 'code': code, 'text': text, 'bssids': sorted(set(bssids))})
        group = groups.get(name)
        for ap in members:
            p = approved.get((name, ap['bssid']))
            ap['inventory'] = 'approved' if p else 'not approved' if group else 'no inventory'
            if group and not p:
                sign('strong' if group['complete'] else 'some', 'UNAPPROVED',
                     'Not in the approved inventory for this network' + (', which is marked complete.' if group['complete'] else '.'), [ap['bssid']])
            if p:
                diffs = [k for k in ('security', 'pmf', 'protocol', 'beacon_interval') if p.get(k) is not None and ap['fp'].get(k) is not None and p[k] != ap['fp'][k]]
                if diffs:
                    sign('strong' if {'security', 'pmf'} & set(diffs) else 'some', 'APPROVED_MISMATCH',
                         'Uses an approved address but differs from its approved record: ' + ', '.join(d.replace('_', ' ') for d in diffs) + '.', [ap['bssid']])
            older = [h for h in ap.get('history', []) if h['hash'] != ap['hash']]
            if older:
                prev = older[-1]['data']
                weaker = (PROTECTED(prev.get('security')) and not PROTECTED(ap['fp'].get('security'))) or (prev.get('pmf') == 'required' and ap['fp'].get('pmf') != 'required')
                changed = [k for k in ('security', 'pmf', 'protocol', 'beacon_interval', 'vendor_elements', 'rates', 'country') if prev.get(k) != ap['fp'].get(k)]
                if changed:
                    sign('strong' if weaker else 'some', 'FINGERPRINT_CHANGED',
                         ('Security got weaker since this address was first seen: ' if weaker else 'Fingerprint changed since this address was first seen: ') + ', '.join(c.replace('_', ' ') for c in changed) + '.', [ap['bssid']])
        # Network-wide signs point at the access points that are not approved, when an approved one is present.
        ok = {a['bssid'] for a in members if a['inventory'] == 'approved'}
        suspects = [a['bssid'] for a in members if a['bssid'] not in ok] if ok and len(ok) < len(members) else [a['bssid'] for a in members]
        secs = {_sec(a['fp']) for a in members}
        suites = {a['fp'].get('security') for a in members if PROTECTED(a['fp'].get('security'))}
        if len(secs) > 1:
            sign('strong', 'SECURITY_MISMATCH', 'Access points with this name advertise different security: ' + ' vs '.join(sorted(secs)) + '.', suspects)
        elif len(suites) > 1:
            sign('some', 'SECURITY_MISMATCH', 'Access points with this name use different encryption or key-management settings. One network normally uses one setting everywhere.', suspects)
        else:
            pmfs = {a['fp'].get('pmf') for a in members if a['fp'].get('pmf')}
            if len(pmfs) > 1:
                sign('some', 'PMF_MISMATCH', 'Management-frame protection differs between access points with this name.', suspects)
            hw = {(a['fp'].get('protocol'), tuple(a['fp'].get('vendor_elements') or ()), a['fp'].get('beacon_interval')) for a in members if a['fp'].get('source') == 'raw-elements'}
            if len(hw) > 1:
                sign('some', 'HARDWARE_MISMATCH', 'Access points with this name have different hardware fingerprints. This is normal for mixed hardware, so compare them with your inventory.', suspects)
        for other in known_names - {name}:
            if _norm(other) and _norm(other) == _norm(name):
                sign('some', 'LOOKALIKE_NAME', f'Name looks like “{other}”.', [a['bssid'] for a in members])
        level = 'strong' if any(s['level'] == 'strong' for s in signs) else 'some' if signs else 'none'
        for ap in members:
            mine = {s['level'] for s in signs if ap['bssid'] in s['bssids']}
            ap['flag'] = 'strong' if 'strong' in mine else 'some' if mine else 'none'
        networks.append({'ssid': name, 'level': level, 'signs': signs, 'aps': sorted(members, key=lambda a: -(a.get('rssi') or -999)),
                         'inventory': 'complete' if group and group['complete'] else 'partial' if group else 'none'})
    rank = {'strong': 0, 'some': 1, 'none': 2}
    networks.sort(key=lambda n: (rank[n['level']], -len(n['aps']), n['ssid'].casefold()))
    return networks
