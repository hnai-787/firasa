import argparse,json,sys,time
from pathlib import Path
from . import __version__
from .capture import load,InputError
from .core import Store,export_csv
from .evaluation import evaluate

def print_json(obj):print(json.dumps(obj,indent=2,ensure_ascii=True))
def read_json(path):return json.loads(Path(path).read_text(encoding='utf-8'))
LEGACY_DB='cornsweet.sqlite3'
def resolve_db(path):
    """Open a database left under the pre-rename filename instead of silently starting an empty one."""
    path=Path(path);old=path.with_name(LEGACY_DB)
    if path.name=='firasa.sqlite3' and not path.exists() and old.is_file():
        print(f'Note: using existing pre-rename database {old}',file=sys.stderr);return old
    return path
def main(argv=None):
    p=argparse.ArgumentParser(prog='firasa',description='Local defensive wireless identity assessment');p.add_argument('--db',default='workspace/firasa.sqlite3');p.add_argument('--version',action='version',version=__version__);s=p.add_subparsers(dest='cmd',required=True)
    s.add_parser('init');s.add_parser('inventory');s.add_parser('runs');s.add_parser('candidates')
    for cmd in ('group-add','profile-add','evaluate'):
        a=s.add_parser(cmd);a.add_argument('file')
    a=s.add_parser('analyze');a.add_argument('file');a.add_argument('--provenance',choices=['recorded','synthetic','authorized-export'],default='recorded');a.add_argument('--as-of',type=float)
    a=s.add_parser('review');a.add_argument('id',type=int);a.add_argument('file')
    for cmd in ('show','replay','export'):
        a=s.add_parser(cmd);a.add_argument('id',type=int)
        if cmd=='export':a.add_argument('--format',choices=['json','csv'],default='json');a.add_argument('--out',required=True)
    a=s.add_parser('watch',help='Analyze finalized authorized capture files in a local handoff directory');a.add_argument('directory');a.add_argument('--once',action='store_true');a.add_argument('--interval',type=float,default=3)
    a=s.add_parser('serve');a.add_argument('--port',type=int,default=8765);a.add_argument('--host',choices=['127.0.0.1','0.0.0.0'],default='127.0.0.1',help='Use 0.0.0.0 only inside an isolated container with a loopback-only published port')
    a=s.add_parser('scan',help='Scan nearby access points through the OS Wi-Fi service and store their fingerprints');a.add_argument('--sweeps',type=int,default=3);a.add_argument('--adapter',action='append',help='Adapter id from scan-status (repeatable)')
    s.add_parser('scan-status',help='Show whether scanning is available and list Wi-Fi adapters')
    a=s.add_parser('demo',help='Seed a fresh database with explicitly synthetic examples')
    args=p.parse_args(argv)
    try:
        st=Store(resolve_db(args.db));c=args.cmd
        if c=='init':print_json({'database':str(st.path),'status':'ready'})
        elif c=='group-add':print_json({'group_version':st.add_group(read_json(args.file))})
        elif c=='profile-add':print_json({'profile_version':st.add_profile(read_json(args.file))})
        elif c=='inventory':print_json(st.inventory())
        elif c=='runs':print_json(st.runs())
        elif c=='candidates':print_json(st.candidates())
        elif c=='analyze':print_json({'run_id':st.analyze(load(args.file,args.provenance),args.as_of)})
        elif c=='show':print_json(st.run(args.id)['output'])
        elif c=='replay':
            result=st.replay(args.id);print_json(result);return 0 if result['match'] else 1
        elif c=='review':print_json({'approved_profile_id':st.review(args.id,read_json(args.file))})
        elif c=='export':
            run=st.run(args.id);data=export_csv(run) if args.format=='csv' else json.dumps({'run_id':args.id,'snapshot':run['snapshot'],'output':run['output'],'output_hash':run['output_hash']},indent=2);Path(args.out).write_text(data,encoding='utf-8');print_json({'export':args.out})
        elif c=='evaluate':print_json(evaluate(args.file,st))
        elif c=='watch':
            folder=Path(args.directory)
            if not folder.is_dir() or not .5<=args.interval<=3600:raise InputError('Invalid directory or interval')
            seen={}
            while True:
                for f in sorted(folder.glob('*')):
                    if f.is_symlink() or not f.is_file() or f.suffix.lower() not in ('.pcap','.pcapng','.json'):continue
                    stat=f.stat();signature=(stat.st_size,stat.st_mtime_ns)
                    if seen.get(f)==signature:continue
                    try:
                        cap=load(f,'authorized-export');after=f.stat()
                        if signature!=(after.st_size,after.st_mtime_ns):continue
                        print_json({'file':f.name,'run_id':st.analyze(cap,dedupe=True)});seen[f]=signature
                    except (InputError,OSError) as e:print(f'{f.name}: {e}',file=sys.stderr);seen[f]=signature
                if args.once:break
                time.sleep(args.interval)
        elif c=='serve':
            import uvicorn
            from .webapp import create_app
            if args.host=='0.0.0.0':print('Warning: container bind requires loopback-only host port publishing; no remote authentication is provided.',file=sys.stderr)
            uvicorn.run(create_app(st),host=args.host,port=args.port,proxy_headers=False)
        elif c=='scan-status':
            from .scanner import backend_status
            print_json(backend_status())
        elif c=='scan':
            from .scanner import live_scan,ScanUnavailable
            try:sid=live_scan(st,args.sweeps,args.adapter)
            except ScanUnavailable as e:print(f'Scanning unavailable: {e}',file=sys.stderr);return 3
            r=st.scan_result(sid)
            print_json({'scan_id':sid,'counts':r['counts'],'networks':[{'ssid':n['ssid'],'level':n['level'],'access_points':len(n['aps']),'signs':[x['text'] for x in n['signs']]} for n in r['networks']]})
        elif c=='demo':
            from .demo import seed
            print_json(seed(st))
        return 0
    except KeyboardInterrupt:return 130
    except (InputError,OSError,ValueError,KeyError,TypeError) as e:print(f'Error: {e}',file=sys.stderr);return 2
