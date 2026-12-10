"""QA: inspect demo verdicts, replays and exports over the live loopback API (stdlib only)."""
import csv, io, json, sys, urllib.request
BASE = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:8765'
def get(path):
    with urllib.request.urlopen(BASE + path, timeout=10) as r:
        return r.status, r.headers, r.read()
EXPECT = {'C0': ['consistent', 'consistent'], 'C1': ['consistent'], 'C2': ['suspicious'], 'C3': ['suspicious'],
          'C4': ['suspicious'], 'C5': ['consistent'], 'C6': ['inconclusive']}
ok = True
for rid in range(1, 8):
    _, _, b = get(f'/api/runs/{rid}'); r = json.loads(b); o = r['output']
    cond = r['name'].split('.')[0]
    verdicts = [e['verdict'] for e in o['events']]
    codes = [sorted({x['code'] + ':' + x['field'] for x in e['reasons']}) for e in o['events']]
    rep = json.loads(get(f'/api/runs/{rid}/replay')[2])
    s, h, j = get(f'/api/runs/{rid}/export/json'); js = json.loads(j)
    s2, h2, c = get(f'/api/runs/{rid}/export/csv'); rows = list(csv.DictReader(io.StringIO(c.decode())))
    checks = {
        'verdicts': verdicts == EXPECT[cond], 'provenance': r['provenance'] == 'synthetic' == o['provenance'],
        'replay': rep['match'], 'json_hash': js['output_hash'] == r['output_hash'] and js['run_id'] == rid,
        'json_disposition': f'cornsweet-run-{rid}.json' in h['Content-Disposition'],
        'csv_rows': len(rows) == len(o['events']) and all(x['provenance'] == 'synthetic' for x in rows),
        'csv_type': h2['Content-Type'].startswith('text/csv'),
    }
    ok &= all(checks.values())
    print(f"run {rid} {cond}: verdicts={verdicts} expected={EXPECT[cond]} counts={o['counts']} cov={o['stats']['coverage']}")
    print(f"   reasons={codes}")
    print(f"   checks={checks}")
cands = json.loads(get('/api/candidates')[2]); print('candidates after synthetic demo:', cands); ok &= cands == []
print('ALL_OK' if ok else 'FAILURES')
