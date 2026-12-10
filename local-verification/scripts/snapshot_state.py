"""Print a deterministic fingerprint of QA workspace state via the loopback API."""
import json, sys, urllib.request
B = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:8765'
g = lambda p: json.load(urllib.request.urlopen(B + p, timeout=10))
runs = sorted((r['id'], r['sha'], r['output_hash']) for r in g('/api/runs'))
inv = g('/api/inventory')
reps = [g(f'/api/runs/{i}/replay')['match'] for i, _, _ in runs]
print(json.dumps({'runs': runs, 'groups': len(inv['groups']), 'profiles': len(inv['profiles']),
                  'profile_ids': [p['id'] for p in inv['profiles']], 'candidates': len(g('/api/candidates')),
                  'all_replays_match': all(reps)}, sort_keys=True))
