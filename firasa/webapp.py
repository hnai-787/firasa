"""Loopback-only operator UI. Do not expose to a network."""
import re, secrets, json, sqlite3, logging, threading
from importlib.resources import files
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from starlette.concurrency import run_in_threadpool
from .capture import MAX_BYTES,InputError,load_bytes
from .core import Store,NotFound,export_csv
from . import scanner

MAX_JSON=64*1024
MAX_JSON_IMPORT=4*1024*1024  # parsed JSON costs ~25x its size in memory; captures (pcap) stream at up to 32 MiB
# Validate the raw Host header, not the reconstructed request.url (which a non-'/' request-target can rewrite).
LOCAL_HOST=re.compile(r'(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?',re.IGNORECASE)

def start_retention(store:Store,interval=86400):
    """Purge expired live-scan data now and then once a day, on a daemon thread."""
    log=logging.getLogger('firasa')
    def run():
        try:
            r=store.purge()
            if r['deleted']:log.info('Retention purge (%s days): %s',r['retention_days'],r['deleted'])
        except Exception as e:log.error('Retention purge failed: %s',type(e).__name__)
    stop=threading.Event()
    def loop():
        run()
        while not stop.wait(interval):run()
    threading.Thread(target=loop,name='firasa-retention',daemon=True).start()
    return stop

def create_app(store:Store):
    app=FastAPI(title='FiRasa',docs_url=None,redoc_url=None,openapi_url=None);token=secrets.token_urlsafe(32)
    # Checked once at startup: a structurally damaged database must not report healthy.
    problems=store.integrity()
    if problems:logging.getLogger('firasa').error('Database integrity check failed: %s',problems[:5])
    @app.middleware('http')
    async def local_only(request,call_next):
        host=request.headers.get('host','')
        if not LOCAL_HOST.fullmatch(host) or not request.scope.get('path','').startswith('/'):
            return JSONResponse({'detail':'Loopback only'},status_code=403)
        mutating=request.method not in ('GET','HEAD')
        origin=request.headers.get('origin')
        # Every API call (reads included) needs the per-launch token; only the page, icon and health check are open.
        if (mutating or request.scope['path'].startswith('/api/')) and ((mutating and origin and origin!='http://'+host.lower()) or not secrets.compare_digest(request.headers.get('x-firasa-token',''),token)):
            return JSONResponse({'detail':'Invalid local request token or origin'},status_code=403)
        response=await call_next(request)
        response.headers['X-Content-Type-Options']='nosniff';response.headers['X-Frame-Options']='DENY';response.headers['Cache-Control']='no-store';response.headers['Referrer-Policy']='no-referrer';response.headers['Content-Security-Policy']="default-src 'none'; img-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        return response
    @app.exception_handler(InputError)
    async def invalid(request,exc):return JSONResponse({'detail':str(exc)},status_code=404 if isinstance(exc,NotFound) else 400)
    @app.exception_handler(ValueError)
    async def invalid_value(request,exc):return JSONResponse({'detail':'Invalid input'},status_code=400)
    async def bounded(request,limit):
        parts=bytearray()
        async for chunk in request.stream():
            if len(parts)+len(chunk)>limit:raise HTTPException(413,'Input too large')
            parts.extend(chunk)
        return bytes(parts)
    async def body(request):
        try:v=json.loads(await bounded(request,MAX_JSON))
        except (ValueError,UnicodeError,RecursionError):raise HTTPException(400,'Invalid JSON')
        if not isinstance(v,dict):raise HTTPException(400,'Expected object')
        return v
    @app.get('/',response_class=HTMLResponse)
    def home():return files('firasa').joinpath('ui.html').read_text(encoding='utf-8').replace('__LOCAL_TOKEN__',token)
    STATIC={'app.css':'text/css; charset=utf-8','app.js':'text/javascript; charset=utf-8'}
    @app.get('/static/{name}')
    def static(name:str):
        if name not in STATIC:raise HTTPException(404,'Not found')
        return Response(files('firasa').joinpath('static',name).read_bytes(),media_type=STATIC[name])
    @app.get('/favicon.svg')
    def favicon():return Response(files('firasa').joinpath('favicon.svg').read_bytes(),media_type='image/svg+xml')
    @app.get('/healthz')
    def health():
        try:
            with store.db() as c:c.execute('SELECT id FROM runs LIMIT 1').fetchone()
        except (sqlite3.Error,OSError):
            return JSONResponse({'status':'unavailable'},status_code=503)
        if problems:return JSONResponse({'status':'unavailable','reason':'integrity'},status_code=503)
        return {'status':'ok'}
    scan_lock=threading.Lock()
    @app.get('/api/scan/status')
    def scan_status():return {**scanner.backend_status(),'busy':scan_lock.locked()}
    @app.post('/api/scan')
    async def scan_now(request:Request):
        v=await body(request);sweeps=v.get('sweeps',3);adapters=v.get('adapters')
        if adapters is not None and (not isinstance(adapters,list) or len(adapters)>8 or not all(isinstance(a,str) and len(a)<40 for a in adapters)):raise InputError('Invalid adapter list')
        if not scan_lock.acquire(blocking=False):raise HTTPException(409,'A scan is already running')
        try:sid=await run_in_threadpool(scanner.live_scan,store,sweeps,adapters)
        except scanner.ScanUnavailable as e:raise HTTPException(503,str(e))
        finally:scan_lock.release()
        return await run_in_threadpool(store.scan_result,sid)
    @app.get('/api/scans')
    def scans():return store.scans()
    @app.get('/api/scans/latest')
    def latest():return store.scan_result()
    @app.get('/api/scans/{sid}')
    def scan_one(sid:int):return store.scan_result(sid)
    @app.get('/api/aps')
    def aps():return store.access_points()
    @app.get('/api/aps/{bssid}')
    def ap(bssid:str):return store.access_point(bssid)
    @app.get('/api/runs')
    def runs():return store.runs()
    @app.get('/api/runs/{rid}')
    def run(rid:int):
        r=store.run(rid);return {k:r[k] for k in ('id','name','provenance','created','output','output_hash')}
    @app.get('/api/runs/{rid}/replay')
    def replay(rid:int):return store.replay(rid)
    @app.get('/api/runs/{rid}/export/{fmt}')
    def export(rid:int,fmt:str):
        r=store.run(rid);h={'Content-Disposition':f'attachment; filename="firasa-run-{rid}.{fmt}"'}
        if fmt=='csv':return PlainTextResponse(export_csv(r),media_type='text/csv',headers=h)
        if fmt=='json':return JSONResponse({'run_id':rid,'snapshot':r['snapshot'],'output':r['output'],'output_hash':r['output_hash']},headers=h)
        raise HTTPException(404,'Unknown export format')
    @app.get('/api/inventory')
    def inventory():return store.inventory()
    @app.get('/api/candidates')
    def candidates():return store.candidates()
    @app.post('/api/groups')
    async def group(request:Request):return {'group_version':await run_in_threadpool(store.add_group,await body(request))}
    @app.post('/api/profiles')
    async def profile(request:Request):return {'profile_version':await run_in_threadpool(store.add_profile,await body(request))}
    @app.post('/api/candidates/{cid}/review')
    async def review(cid:int,request:Request):return {'approved_profile_id':await run_in_threadpool(store.review,cid,await body(request))}
    @app.post('/api/aps/{bssid}/forget')
    async def forget(bssid:str):return await run_in_threadpool(store.forget,bssid)
    @app.get('/api/settings')
    def settings():return {'retention_days':store.retention_days(),'purges':store.purges()[:5]}
    @app.post('/api/settings')
    async def set_settings(request:Request):
        v=await body(request);days=store.set_retention_days(v.get('retention_days'))
        return {'retention_days':days,'purge':await run_in_threadpool(store.purge)}
    @app.post('/api/aps/{bssid}/ack')
    async def ack(bssid:str,request:Request):
        v=await body(request)
        return await run_in_threadpool(store.acknowledge,bssid,v.get('kind','neighbour'),v.get('note'))
    import_slot=threading.BoundedSemaphore(1)
    @app.post('/api/import')
    async def ingest(request:Request,name:str,provenance:str='recorded'):
        if not 1<=len(name)<=200 or any(ord(ch)<32 for ch in name):raise InputError('Invalid file name')
        if not import_slot.acquire(blocking=False):raise HTTPException(409,'Another import is running. Try again when it finishes.')
        try:
            data=await bounded(request,MAX_JSON_IMPORT if name.lower().endswith('.json') else MAX_BYTES)
            cap=await run_in_threadpool(load_bytes,data,name,provenance)
            return {'run_id':await run_in_threadpool(store.analyze,cap)}
        finally:import_slot.release()
    return app
