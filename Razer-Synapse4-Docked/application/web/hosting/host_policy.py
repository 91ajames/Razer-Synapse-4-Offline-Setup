"""Verified public hosting policies: recovery, device pages, release navigation,
local cookies and typed resources. No policy widening or new upstream access.
Each policy layer has independent validation coverage.
"""
import os, re, socket, ssl, threading, time
from concurrent.futures import Future
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl
import server, external_tls, diagnostics, recovery, feedback
import data_farm
import discovery as d
import acquisition as a

BASE_EXACT_RESOLVER=server.resolve_exact
BASE_COMPATIBILITY_CANDIDATES=server.compatibility.candidates
BASE_MODULE_RESOLVER=server.compatibility.module_base
BASE_DIAGNOSTIC_DESCRIBER=diagnostics.describe
SLOTS=threading.BoundedSemaphore(2)
MODE=os.getenv('MIRROR_RECOVERY_MODE','offline')
# Short-lived hosting-side suppression of definitive worker outcomes only.
# No persistence or change to the worker's independent catalog/authorization.
RECOVERY_LOCK=threading.Lock()
RECOVERY_MISSES={}
RECOVERY_INFLIGHT=set()
DEVICE_FLIGHTS={}
DEVICE_WAIT=20
DEVICE_QUEUE=6
UNDECLARED=set()
RECOVERY_MISS_LIMIT=512
RECOVERY_MISS_TTL={b'ineligible':300,b'upstream_404':300,b'upstream_410':300,b'cooldown':15,b'retry_deferred':300,b'already_indexed':15}


def split(url):
    try:
        p=urlsplit(url); base=p._replace(query='').geturl()
        return (p,base) if recovery.safe_url(base) and not p.fragment else (None,None)
    except ValueError: return None,None

def exact(host,target):
    item=BASE_EXACT_RESOLVER(host,target)
    if item is not None: return item
    return recovery.read_record(recovery.ROOT,'https://'+host+target)

def indexed(base):
    p=urlsplit(base); item=exact(p.netloc,p.path)
    if item and item[2]=='package_integrity.json' and item[1].get('source')==base and item[1].get('status',200)==200: return item
    return None

def segment(p,base):
    return d.package_allowed(base) and (not p.query or bool(re.fullmatch(r'pindex=(?:0|[1-9][0-9]{0,8})',p.query)))

def recovery_candidates(url):
    old=list(BASE_COMPATIBILITY_CANDIDATES(url))
    yield from old
    if old: return
    p,base=split(url)
    if not p or not p.query: return
    if segment(p,base) and indexed(base): yield base,None,None; return
    # Generic numeric cache-busters for preserved public static files only, never APIs or signed flags.
    if p.netloc=='apps.razer.com' and base!=recovery.a.SIGNED_FLAGS_URL and Path(p.path).suffix.lower() in recovery.g.ASSETS and re.fullmatch(r'(?:d|_|t|timestamp)=[0-9]{13}',p.query) and indexed(base):
        yield base,None,None; return
    # A new Workbox MD5 revision may resolve only if the actual local bytes match.
    m=re.fullmatch(r'__WB_REVISION__=([a-fA-F0-9]{32})',p.query)
    if m and p.netloc=='apps.razer.com' and m[1] not in server.compatibility.RULES.get('revisions',{}).get(base,[]) and indexed(base): yield base,'md5',m[1].lower()

def module_base(url):
    old=BASE_MODULE_RESOLVER(url)
    if old: return old
    p,base=split(url)
    if p and segment(p,base) and indexed(base): return base
    # Other exact cross-origin indexed public assets are eligible too; no arbitrary API.
    if p and not p.query and p.netloc=='app-assets.razer.com' and indexed(base): return base
    return None

def recoverable(url):
    p,base=split(url)
    if not p:return None
    if not recovery.scope(base,{base}):
        from tools import device_links
        if base not in device_links.pins():return None
    if not p.query or segment(p,base): return base
    # Only the four independent static pins can trigger base-only recovery from
    # their exact revision URLs. The upstream worker never sees the query.
    pin=a.THX_MEDIA_PINS.get(base)
    if pin is not None and p.query=='__WB_REVISION__='+pin[0]: return base
    # Never send client query values upstream, including unrecognized revision selectors.
    return None

def request_recovery(base, *, panel=False):
    if MODE=='offline' or not base or not recovery.safe_url(base): return False
    if recovery.a.maintenance_miss(base,server.ROOT.parent):
        # Exact prior maintenance evidence: learn the public demand without
        # requesting the blocked/missing original again.
        import usage
        if not panel:usage.record_pending(base)
        return False
    import usage
    model=usage.model_id(base)
    with RECOVERY_LOCK:
        if RECOVERY_MISSES.get(base,0)>time.monotonic():return False
        RECOVERY_MISSES.pop(base,None)
        UNDECLARED.discard(base)
        if model or panel:
            job=DEVICE_FLIGHTS.get(base)
            if job is None:
                if len(DEVICE_FLIGHTS)>=DEVICE_QUEUE:return 'pending'
                DEVICE_FLIGHTS[base]=job=Future()
                try:
                    threading.Thread(target=_device_request,args=(base,job,panel),daemon=True).start()
                except RuntimeError:
                    DEVICE_FLIGHTS.pop(base,None)
                    return 'pending'
        else:
            if base in RECOVERY_INFLIGHT:return 'pending'
            if not SLOTS.acquire(blocking=False):return False
            RECOVERY_INFLIGHT.add(base)
    if model or panel:
        # The socket stays with the shared job if a browser stops waiting.
        try:return job.result(timeout=155 if panel else DEVICE_WAIT)
        except TimeoutError:return 'pending'
    try:return _worker_reply(base,10)
    finally:
        with RECOVERY_LOCK:
            RECOVERY_INFLIGHT.discard(base); SLOTS.release()


def _device_request(base,job,panel=False):
    result='pending'
    try:
        if SLOTS.acquire(timeout=DEVICE_WAIT):
            try:
                # The worker has its own 120-second download limit. No response
                # bytes are passed through this socket, only an outcome.
                result=_worker_reply(base,130,panel=True) if panel else _worker_reply(base,130)
            finally:SLOTS.release()
    finally:
        with RECOVERY_LOCK:
            DEVICE_FLIGHTS.pop(base,None)
            job.set_result(result)


def _worker_reply(base,timeout,*,panel=False):
    import usage
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(str(recovery.ROOT/'worker.sock'))
            s.sendall((b'open ' if panel else b'')+base.encode('ascii')+b'\n')
            response=s.recv(128).strip()
    except TimeoutError:return 'pending'
    except OSError:return 'pending' if usage.model_id(base) else False
    if response in RECOVERY_MISS_TTL:
        with RECOVERY_LOCK:
            now=time.monotonic()
            for url,expiry in list(RECOVERY_MISSES.items()):
                if expiry<=now:RECOVERY_MISSES.pop(url,None)
            if len(RECOVERY_MISSES)>=RECOVERY_MISS_LIMIT:
                RECOVERY_MISSES.pop(min(RECOVERY_MISSES,key=RECOVERY_MISSES.get),None)
            UNDECLARED.intersection_update(RECOVERY_MISSES)
            RECOVERY_MISSES[base]=now+RECOVERY_MISS_TTL[response]
            if response==b'ineligible' and usage.model_id(base):UNDECLARED.add(base)
    if response in (b'available',b'recovered'):
        model=usage.model_id(base)
        if model and recovery.device_manifest(base):
            # A new declaration can make a previously unknown child eligible.
            # Preserve real upstream misses, retry limits and cooldowns.
            with RECOVERY_LOCK:
                for url in tuple(UNDECLARED):
                    if usage.model_id(url)==model:
                        RECOVERY_MISSES.pop(url,None)
                        UNDECLARED.discard(url)
        return True
    if response==b'pending' or (not response and usage.model_id(base)):return 'pending'
    return False


def valid_preflight(h):
    fields=h.get_all('Access-Control-Request-Headers',[])
    names=[x.strip().lower() for x in fields[0].split(',')] if len(fields)==1 and fields[0] else []
    return (h.get_all('Origin',[])==['https://apps.razer.com'] and h.get_all('Access-Control-Request-Method',[]) in (['GET'],['HEAD']) and len(fields)<=1 and all(x in {'range','cache-control','pragma','x-customer-header'} for x in names))

class RecoveryHandler(diagnostics.DiagnosticHandler):
    def host(self): return self.headers.get_all('Host')[0].lower().removesuffix(':443').removesuffix(':80')
    def deliver(self,head):
        # Retain the request privacy guard before attempting resource recovery.
        host=self.host()
        if not server.feedback.privacy(self.path,self.headers,host) and self.path!='/healthz' and MODE!='offline':
            try:
                if server.resolve(host,self.path) is None:
                    base=recoverable('https://'+host+self.path)
                    outcome=request_recovery(base) if base else False
                    if base and outcome is False and not urlsplit(self.path).query:
                        alternate=lighting_target(base)
                        if alternate and recovery.devices.path_allowed(urlsplit(alternate).path):
                            outcome=request_recovery(alternate)
                    if outcome=='pending':
                        # A second client may have arrived while the first copy was in flight.
                        for delay in (0.1,0.2,0.4,0.8):
                            time.sleep(delay)
                            if server.resolve(host,self.path) is not None:break
                        else:
                            self.recovery_pending=True;self.reply(503,[('Retry-After','15')]); return
            except (OSError,ValueError,TypeError,AttributeError): pass
        super().deliver(head)
    def do_OPTIONS(self):
        host=self.host(); url='https://'+host+self.path
        if MODE!='offline' and valid_preflight(self.headers) and not server.feedback.privacy(self.path,self.headers,host) and not module_base(url):
            p,base=split(url)
            if p and segment(p,base) and request_recovery(base)=='pending':
                self.recovery_pending=True;self.reply(503,[('Retry-After','15')]); return
        # Original handler checks origin, method, headers and full SHA-256 before responding.
        super().do_OPTIONS()

def recovery_describe(handler,status):
    info=BASE_DIAGNOSTIC_DESCRIBER(handler,status)
    # Fixed query-shape enums only; never raw keys or values.
    query=getattr(handler,'path','').partition('?')[2]
    info['query_shape']=('none' if not info['query_present'] else
        'segment_selector' if re.fullmatch(r'pindex=(?:0|[1-9][0-9]{0,8})',query) else
        'cache_buster' if re.fullmatch(r'(?:d|_|t|timestamp)=[0-9]{13}',query) else
        'workbox_revision' if re.fullmatch(r'__WB_REVISION__=[a-fA-F0-9]{1,128}',query) else 'other')
    if info['method']=='OPTIONS': info['preflight_policy_match']=valid_preflight(handler.headers)
    if info['public_path'] and info['query_present'] and info['alias_declaration']=='bundled_declared':
        url='https://'+info['host']+handler.path
        if not any(BASE_COMPATIBILITY_CANDIDATES(url)) and not any(server.compatibility.release_api_candidates(url)):
            info['alias_declaration']='catalog_declared'
    return info


STRICT_PRIVACY=feedback.privacy


def device_local_privacy(target,headers,host=None):
    reason=STRICT_PRIVACY(target,headers,host)
    # Hosting permits device identifiers only through subsequent local resource policy checks.
    return None if reason=='device_identifier' else reason


def device_page(url):
    """Normalize only recognized device selectors on a verified public HTML page."""
    try:
        p=urlsplit(url)
        if p.netloc!='apps.razer.com' or not p.query or len(url)>8192 or p.fragment:
            return None
        if not p.path.endswith(('/','/index.html')):
            return None
        base=p._replace(query='').geturl()
        if not recovery.safe_url(base) or STRICT_PRIVACY(p.path,recovery.EmptyHeaders(),p.netloc): return None
        if STRICT_PRIVACY(p.path+'?'+p.query,recovery.EmptyHeaders(),p.netloc)!='device_identifier': return None
        fields=parse_qsl(p.query,keep_blank_values=True,strict_parsing=True,max_num_fields=8,errors='strict')
        keys=[k.lower() for k,v in fields]
        if not fields or len(set(keys))!=len(keys): return None
        if any(not feedback.DEVICE.fullmatch('?'+k+'=') or not v or len(v)>2048 or any(ord(c)<32 or ord(c)==127 for c in v) for k,v in fields): return None
        if indexed(base): return base
    except (ValueError,UnicodeError,OSError,TypeError,AttributeError): pass
    return None


def lighting_target(url):
    """Known public model and edition only. Exact routes and historical pins take precedence."""
    m=re.fullmatch(r'https://apps\.razer\.com/synapse/products/([1-9][0-9]{0,7})/mw/lighting-manifests/DeviceManifest_\1_([0-9]{1,8})\.json',url)
    if not m or url in a.STATIC_KNOWN or url in a.HISTORICAL_RESOURCE_HASHES or url in a.compatibility.RULES.get('pins',{}):return None
    return 'https://apps.razer.com/synapse/lighting-engine/manifest/'+url.rsplit('/',1)[1]


def lighting_alias(url):
    candidate=lighting_target(url)
    if not candidate:return None
    import device_catalog as devices
    try:
        item=indexed(candidate)
        if not item:return None
        path,row,_=item
        if path.is_symlink() or not 0<path.stat().st_size<=devices.MAX_BYTES:return None
        raw=path.read_bytes()
        if len(raw)!=row['bytes'] or d.sha(raw)!=row['sha256']:return None
        devices.validate_resource(url,raw)
        obj=devices.parse(raw)
        edition=int(devices.LIGHTING.fullmatch(urlsplit(candidate).path)[2])
        if obj.get('editionId',0)!=edition:return None
        return candidate,'sha256',row['sha256']
    except (OSError,ValueError,KeyError,TypeError,AttributeError,RecursionError):return None


def device_candidates(url):
    yield from recovery_candidates(url)
    lighting=lighting_alias(url)
    if lighting:yield lighting
    base=device_page(url)
    if base: yield base,None,None


def device_describe(handler,status):
    info=recovery_describe(handler,status)
    # Fixed classification only. No identifier value, header or raw query output.
    info['local_device_request']=bool(STRICT_PRIVACY(getattr(handler,'path',''),handler.headers,info.get('host'))=='device_identifier')
    if info['local_device_request'] and status in (200,206): info['alias_declaration']='catalog_declared'
    return info


class DeviceHandler(RecoveryHandler):
    def deliver(self,head):
        if STRICT_PRIVACY(self.path,self.headers,self.host())=='device_identifier':
            # Explicitly bypass the acquisition trigger, not integrity verification.
            server.Handler.deliver(self,head)
        else: super().deliver(head)
    def do_OPTIONS(self):
        if STRICT_PRIVACY(self.path,self.headers,self.host())=='device_identifier':
            server.Handler.do_OPTIONS(self)
        else: super().do_OPTIONS()




RELEASE_HOST='apps.razer.com'
RELEASE_ROOT='https://'+RELEASE_HOST+'/release-patch-note/'
RELEASE_PIN=server.compatibility.RULES['pins'][RELEASE_ROOT+'index.html?__WB_REVISION__=f9d9cafd4fba1b34e9a1ea91f16475ef']
RELEASE_KEYS=frozenset(('org_app_name','version','app_name'))


def navigation(url):
    """Recognized public UI parameters only; never normalize API queries."""
    try:
        if len(url)>4096 or re.search(r'%(?![0-9a-fA-F]{2})',url): return None
        p=urlsplit(url)
        if p.scheme!='https' or p.netloc!=RELEASE_HOST or p.path not in ('/release-patch-note/','/release-patch-note/index.html') or p.fragment or not p.query: return None
        if STRICT_PRIVACY(p.path+'?'+p.query,recovery.EmptyHeaders(),RELEASE_HOST): return None
        fields=parse_qsl(p.query,keep_blank_values=True,strict_parsing=True,max_num_fields=3,errors='strict')
        values=dict(fields)
        if len(fields)!=len(values) or not values.keys()<=RELEASE_KEYS: return None
        # Exact observed Chroma selector; never normalize arbitrary app names.
        if values=={'org_app_name':'chroma-app'}: return p._replace(query='').geturl()
        if not re.fullmatch(r'(?:synapse|synapse4|synapse 4|razer synapse(?: 4)?)',values.get('org_app_name',''),re.I): return None
        if 'version' in values and not re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,12}){1,4}',values['version']): return None
        if 'app_name' in values and values['app_name']!='synapse-release-patch-notes': return None
        return p._replace(query='').geturl()
    except (ValueError,UnicodeError,TypeError): return None


def release_candidates(url):
    yield from device_candidates(url)
    base=navigation(url)
    if base:
        # Both preserved forms are SHA-pinned. The actual byte check remains in server.deliver.
        for target in dict.fromkeys((base,RELEASE_ROOT,RELEASE_ROOT+'index.html')):
            yield target,'sha256',RELEASE_PIN


def release_describe(handler,status):
    info=device_describe(handler,status)
    if info.get('host')==RELEASE_HOST and info.get('public_path') in ('/release-patch-note/','/release-patch-note/index.html') and info.get('query_present'):
        query=handler.path.partition('?')[2]
        if navigation('https://'+RELEASE_HOST+handler.path):
            info['query_shape']='release_navigation'
            info['alias_declaration']='catalog_declared'
        else:
            info['query_shape']='release_navigation_unrecognized'
        # Only fixed key presence and counts, not raw names/values, even for invalid requests.
        try:
            fields=parse_qsl(query,keep_blank_values=True,strict_parsing=True,max_num_fields=24,errors='strict')
            info['navigation_fields']={k:any(n==k for n,v in fields) for k in sorted(RELEASE_KEYS)}
            info['navigation_other_fields']=sum(n not in RELEASE_KEYS for n,v in fields)
        except (ValueError,UnicodeError): info['navigation_parse_failed']=True
    return info

class ReleaseHandler(DeviceHandler):
    def deliver(self,head):
        # Shell alias is local-only, including if its preserved bytes are unavailable.
        if navigation('https://'+self.host()+self.path): server.Handler.deliver(self,head)
        else: super().deliver(head)

class WithoutCookies:
    def __init__(self, headers): self.headers=headers
    def get_all(self, key, *args):
        return [] if key.lower()=='cookie' else self.headers.get_all(key,*args)


def public_local(host,target):
    """Resolve only public indexed files; APIs, signed settings and credentialed recovery excluded."""
    if host not in recovery.HOSTS: return False
    try:
        u='https://'+host+target
        p=urlsplit(u); base=p._replace(query='').geturl()
        if not recovery.safe_url(base) or base==a.SIGNED_FLAGS_URL: return False
        item=server.resolve(host,target)
        if not item: return False
        _,rec,index=item
        if index not in ('package_integrity.json','visual_integrity.json') or rec.get('status',200)!=200: return False
        src=urlsplit(rec['source']); origin=src._replace(query='').geturl()
        if src.netloc!=host or not recovery.safe_url(origin) or origin==a.SIGNED_FLAGS_URL: return False
        if STRICT_PRIVACY(src.path+('?' + src.query if src.query else ''),recovery.EmptyHeaders(),host): return False
        if not (recovery.scope(origin,{origin}) or a.static_base(origin) or origin==a.THX_VIDEO or index=='visual_integrity.json'): return False
        # Do not let a script/media/manifest request be admitted via an HTML fallback.
        requested=Path(p.path).suffix.lower(); actual=Path(src.path).suffix.lower()
        if requested!=actual and not (p.path.endswith('/') and src.path.endswith('/index.html')) and not (p.path.endswith('/index.html') and src.path.endswith('/')): return False
        return True
    except (OSError,ValueError,TypeError,KeyError,AttributeError): return False


def cookie_describe(handler,status):
    info=release_describe(handler,status)
    flags=info['credential_headers']
    info['local_cookie_ignored']=bool(flags['cookie'] and info['method'] in ('GET','HEAD','OPTIONS') and status in (200,206) and not flags['authorization'] and not flags['proxy_authorization'])
    if flags['cookie']:
        info['local_device_request']=STRICT_PRIVACY(handler.path,WithoutCookies(handler.headers),info.get('host'))=='device_identifier'
    return info

class CookieHandler(ReleaseHandler):
    def deliver(self,head):
        if self.headers.get_all('Cookie'):
            # No acquisition request, no header persistence and no forwarding.
            server.Handler.deliver(self,head)
        else: super().deliver(head)
    def do_OPTIONS(self):
        if self.headers.get_all('Cookie'): server.Handler.do_OPTIONS(self)
        else: super().do_OPTIONS()


class CookieTLS(diagnostics.DiagnosticTLS):
    def __init__(self,*args): super().__init__(*args); self.RequestHandlerClass=CookieHandler
    def process_request_thread(self,request,address):
        # Record TLS completion separately from HTTP; retain only approved hostnames.
        wrapped=None
        try:
            request.settimeout(30)
            wrapped=self.tls.current().wrap_socket(request,server_side=True,do_handshake_on_connect=False)
            wrapped.do_handshake()
        except (OSError,ssl.SSLError) as exc:
            category=diagnostics.tls_failure_category(exc)
            host=getattr(wrapped,'mirror_name',None)
            if getattr(wrapped,'mirror_covered',True) is False:host=None
            from optional_domains import DOMAINS
            rejected=getattr(wrapped,'mirror_rejected_name',None)
            if category=='tls_sni_or_callback' and rejected in {*DOMAINS,'razerid.razer.com'}:host=rejected
            diagnostics.emit('connection',category=category,stage='tls_handshake',host=host if host in {*external_tls.NAMES,*DOMAINS,'razerid.razer.com'} else None,peer_timeout=isinstance(exc,TimeoutError))
            self.shutdown_request(wrapped if wrapped is not None else request); return
        name=getattr(wrapped,'mirror_name',None) if getattr(wrapped,'mirror_covered',True) else None
        data_farm.tls_opened(443,name)
        if name in external_tls.NAMES:
            data_farm.observe(('connection', name, 'resource_tls_accepted'), 0)
        if name in external_tls.DENIED_HOSTS:
            diagnostics.emit('connection',category='diagnostic_host_tls_accepted',stage='tls_handshake',host=name)
        server.ThreadingHTTPServer.process_request_thread(self,wrapped,address)



HOST='apps.razer.com'; ORIGIN='https://'+HOST
FEEDBACK=ORIGIN+'/feedback/'
FEEDBACK_PIN=a.TOUR_OBSERVED_HASHES[FEEDBACK]
# Read-only original-origin audit: the actual Sophie root and recovered
# index.html returned identical 2172-byte THX HTML. This is a local navigation
# alias only, not an independent acquisition declaration or licensing route.
THX_ROOT=ORIGIN+'/sophie/'
THX_INDEX=THX_ROOT+'index.html'
THX_PIN='48de9aa720d172759ec3a2ea430d3e3a308aece2412be283daba6456511ca477'
THX_BYTES=2172
# Reject historical aliases that map typed resources to HTML.
BAD_ALIASES=frozenset(u for u,(target,_) in server.compatibility.RULES['launcher'].items() if urlsplit(u).path.endswith(('.js','.json','.ico')) and urlsplit(target).path.endswith('/'))
BAD_ALIASES |= frozenset(u for u,(target,_) in server.compatibility.RULES['navigation'].items() if urlsplit(u).path.endswith('.json') and urlsplit(target).path.endswith(('/','/index.html')))
API_PINS={u:'8becf377f4d37551efa0c44c30ec34509324269b078e2b1c488e01c7a39654a7' for u in server.compatibility.RULES['release_api']}
API_PINS.update(a.PUBLIC_SERVICE_DISCOVERY_HASHES)
BASE_RESOURCE_RESOLVER=server.resolve
AUDIT_RELEASE_URLS=frozenset((a.RELEASE_NOTES_API,a.RELEASE_NOTES_SNAPSHOT_URL,a.CHROMA_RELEASE_NOTES_URL))
AUDIT_RELEASE_DIGEST=server.compatibility.AUDIT_RELEASE_DIGEST

def media_ok(url,rec):
    p=urlsplit(url); suffix=Path(p.path).suffix.lower()
    mime=(rec.get('content_type') or '').split(';',1)[0].strip().lower()
    return mime in a.APP_MIME.get(suffix,set()) and rec.get('status',200)==200

def feedback_navigation(url):
    try:
        p=urlsplit(url)
        if p.scheme!='https' or p.netloc!=HOST or p.path not in ('/feedback/','/feedback/index.html') or p.fragment or not p.query or len(url)>4096 or re.search(r'%(?![0-9a-fA-F]{2})',url): return False
        if STRICT_PRIVACY(p.path+'?'+p.query,recovery.EmptyHeaders(),HOST): return False
        fields=parse_qsl(p.query,keep_blank_values=True,strict_parsing=True,max_num_fields=2,errors='strict'); values=dict(fields)
        if len(fields)!=2 or set(values)!={'app','path'}: return False
        app,path=values['app'],values['path']
        if app not in ('synapse','chroma-app') or not re.fullmatch(r'/[A-Za-z0-9_/-]{1,256}/',path) or '//' in path: return False
        if path.startswith('/synapse/products/'): return False
        if not (path.startswith('/'+app+'/') or (app=='synapse' and path in ('/rz-user-profile-menu/','/rz-app-menu/'))): return False
        if (HOST,path) not in diagnostics.PUBLIC and (HOST,path+'index.html') not in diagnostics.PUBLIC: return False
        return not STRICT_PRIVACY(path,recovery.EmptyHeaders(),HOST)
    except (ValueError,TypeError,UnicodeError): return False

AUDIT_PINS=server.compatibility.RULES['audit_public_pins']
MIGRATION_ROOT=ORIGIN+'/profile-migration/'
MACRO_ICON=ORIGIN+'/synapse/macro/static/media/macro.eba30c35.ico'


def audit_alias(url):
    """Only the two observed failure paths; no general query stripping."""
    try:
        p=urlsplit(url);base=p._replace(query='').geturl()
        if base not in (MIGRATION_ROOT,MIGRATION_ROOT+'index.html',MACRO_ICON) or not p.query or p.fragment or len(url)>1024:return None
        if re.search(r'%(?![a-fA-F0-9]{2})',url) or STRICT_PRIVACY(p.path+'?'+p.query,recovery.EmptyHeaders(),HOST):return None
        fields=parse_qsl(p.query,keep_blank_values=True,strict_parsing=True,max_num_fields=4,errors='strict');values=dict(fields)
        if len(fields)!=len(values):return None
        for k,v in fields:
            if k in ('app','app_name','org_app_name') and base!=MACRO_ICON:
                if v not in ('synapse','synapse4','synapse 4','chroma-app','chroma'):return None
            elif k in ('d','_','t','timestamp','cacheBust','cache_bust','cachebuster'):
                if not re.fullmatch(r'[0-9]{10,13}',v):return None
            elif k in ('v','version'):
                if not re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,12}){0,4}',v):return None
            else:return None
        return base if fields and base in AUDIT_PINS else None
    except (ValueError,UnicodeError,TypeError):return None


def audit_public_local(host,target):
    """Exact acquisition-evidenced digest only. No new fetch authorization."""
    if host!=HOST:return False
    try:
        url=ORIGIN+target;p=urlsplit(url);base=p._replace(query='').geturl()
        if p.fragment or base not in AUDIT_PINS or (p.query and not audit_alias(url)):return False
        if STRICT_PRIVACY(target,recovery.EmptyHeaders(),host):return False
        item=server.resolve(host,target)
        if not item:return False
        _,rec,index=item
        return (index=='package_integrity.json' and rec.get('source')==base and rec.get('status',200)==200 and rec.get('sha256')==AUDIT_PINS[base] and (p.path.endswith('/') and (rec.get('content_type') or '').split(';',1)[0].strip().lower()=='text/html' or media_ok(base,rec)))
    except (OSError,ValueError,TypeError,AttributeError):return False


def typed_candidates(url):
    if url==a.ALISHA_INDEX_ALIAS:
        yield a.SHARED_INDEX,'sha256',a.ALISHA_INDEX_SHA256
        return
    if url==THX_ROOT:
        yield THX_INDEX,'sha256',THX_PIN
        return
    if url not in BAD_ALIASES: yield from release_candidates(url)
    base=audit_alias(url)
    if base: yield base,'sha256',AUDIT_PINS[base]
    if feedback_navigation(url):
        yield FEEDBACK,'sha256',FEEDBACK_PIN
        yield FEEDBACK+'index.html','sha256',FEEDBACK_PIN

def typed_resolve(host,target):
    if 'https://'+host+target==a.ALISHA_INDEX_ALIAS:
        # Bind only the current ordinary shared-index resolution. Do not fall
        # back to a superseded baseline after a current index change.
        item=server.resolve_exact(host,urlsplit(a.SHARED_INDEX).path)
        if item is None:return None
        _,rec,index=item
        if (index!='package_integrity.json' or rec.get('source')!=a.SHARED_INDEX
                or rec.get('status',200)!=200 or rec.get('bytes')!=a.ALISHA_INDEX_BYTES
                or rec.get('sha256')!=a.ALISHA_INDEX_SHA256
                or (rec.get('content_type') or '').split(';',1)[0].strip().lower()!='application/json'):
            return None
        return item
    item=BASE_RESOURCE_RESOLVER(host,target)
    if item is None and host in ('apps.razer.com','app-assets.razer.com') and '?' not in target:
        # This is the last exact-URL lookup. Never feed a device object to the
        # compatibility alias resolver or forward the incoming URL upstream.
        from tools import device_delivery
        item=device_delivery.resolve(host,target)
    base='https://'+host+target.partition('?')[0]
    pin=a.THX_MEDIA_PINS.get(base)
    if pin is not None and item:
        rev,size,sha=pin
        _,rec,index=item
        if (target not in (urlsplit(base).path,urlsplit(base).path+'?__WB_REVISION__='+rev)
                or index!='package_integrity.json' or rec.get('source') not in (base,'https://'+host+target)
                or rec.get('bytes')!=size or rec.get('sha256')!=sha or not media_ok(base,rec)):
            return None
    # Exact URL only. Check alias metadata here; server.deliver independently
    # checks actual object size, SHA-256 and alias digest before serving.
    if 'https://'+host+target==THX_ROOT and item:
        _,rec,index=item
        if index!='package_integrity.json' or rec.get('status',200)!=200 or not media_ok(THX_INDEX,rec):
            return None
        if rec.get('source')!=THX_ROOT and not (rec.get('source')==THX_INDEX and rec.get('sha256')==THX_PIN and rec.get('bytes')==THX_BYTES):
            return None
    if base in BAD_ALIASES and item and not media_ok(base,item[1]):
        return None
    alias=audit_alias('https://'+host+target)
    if alias and item and item[1].get('source')==alias:
        mime=(item[1].get('content_type') or '').split(';',1)[0].strip().lower()
        if not (mime=='text/html' if urlsplit(alias).path.endswith('/') else media_ok(alias,item[1])):return None
    return item

def audit_release_record(host,target):
    """Admit the exact publicly acquired app/version tuple, not another app's record."""
    if host!=HOST:return False
    try:
        canonical=server.compatibility.canonical_release_api(ORIGIN+target)
        if canonical not in AUDIT_RELEASE_URLS:return False
        item=server.resolve(host,target)
        if not item:return False
        _,rec,index=item
        return (index=='api_integrity.json' and rec.get('source')==canonical and rec.get('status',200)==200 and rec.get('sha256')==AUDIT_RELEASE_DIGEST and
                type(rec.get('bytes')) is int and 0<rec['bytes']<=a.MAX_API and
                (rec.get('content_type') or '').split(';',1)[0].strip().lower()=='application/json')
    except (OSError,ValueError,TypeError,AttributeError):return False


def public_api(host,target):
    if audit_release_record(host,target):return True
    try:
        url='https://'+host+target
        allowed={url,*server.compatibility.release_api_candidates(url)} & API_PINS.keys()
        canonical=server.compatibility.canonical_release_api(url)
        if not allowed and not canonical:return False
        item=server.resolve(host,target)
        if not item:return False
        _,rec,index=item; src=rec.get('source')
        if index!='api_integrity.json' or rec.get('status',200)!=200:return False
        if allowed:
            if src not in allowed:return False
            if rec.get('sha256')==API_PINS[src]:return True
            # Only the verified current public release-note overlay can supersede
            # its original digest. Historical version and discovery pins remain.
            return (server.OVERLAY_ENABLED and server.activation.mutable_api(src) and
                    server.activation.PUBLIC_LOADER.rows.get(src)==item)
        # Public API records without a historical pin require an independent declaration.
        # Body size, hash and public JSON shape are checked by server.deliver before sending.
        return (src==canonical and canonical not in API_PINS and
                isinstance(rec.get('bytes'),int) and 0<rec['bytes']<=a.MAX_API and
                re.fullmatch(r'[a-f0-9]{64}',str(rec.get('sha256',''))) is not None and
                isinstance(rec.get('content_type'),str) and rec['content_type'].split(';',1)[0].strip().lower()=='application/json')
    except (OSError,ValueError,TypeError,AttributeError):return False

def typed_local_privacy(target,headers,host=None):
    # For independently acquired, exact public assets, discard credential headers
    # logically for authorization only. Never forward them or use them for recovery.
    # Proxy credentials are never admitted by this exception.
    if not headers.get_all('Proxy-Authorization') and (headers.get_all('Authorization') or headers.get_all('Cookie')) and (audit_public_local(host,target) or audit_release_record(host,target)):
        return None
    if not headers.get_all('Cookie'):return device_local_privacy(target,headers,host)
    reason=device_local_privacy(target,WithoutCookies(headers),host)
    if reason:return reason
    if public_api(host,target) or public_local(host,target):return None
    # Fixed historical public asset paths only; worker receives no Cookie or query.
    if 'https://'+str(host)+target in BAD_ALIASES:return None
    return 'account_credentials'

class TypedHandler(CookieHandler):
    def do_OPTIONS(self):
        if self.headers.get_all('Authorization'):
            self.reply(403);return
        super().do_OPTIONS()
    def deliver(self,head):
        url='https://'+self.host()+self.path
        if url in (THX_ROOT,a.ALISHA_INDEX_ALIAS) or self.headers.get_all('Authorization') or audit_alias(url):
            # Local-only; missing or corrupted content never initiates upstream fetch.
            server.Handler.deliver(self,head)
        elif url in BAD_ALIASES and self.headers.get_all('Cookie'):
            if not typed_local_privacy(self.path,self.headers,self.host()) and server.resolve(self.host(),self.path) is None:
                outcome=request_recovery(url)
                if outcome=='pending':self.recovery_pending=True;self.reply(503,[('Retry-After','15')]);return
            server.Handler.deliver(self,head)
        elif feedback_navigation(url): server.Handler.deliver(self,head)
        else:super().deliver(head)

def typed_describe(handler,status):
    info=cookie_describe(handler,status);host=info.get('host');target=handler.path;url='https://'+str(host)+target
    if url.partition('?')[0] in BAD_ALIASES:info['typed_asset_request']=True
    if host==HOST and target.partition('?')[0] in ('/feedback/','/feedback/index.html') and '?' in target:
        info['query_shape']='feedback_navigation' if feedback_navigation(url) else 'feedback_navigation_unrecognized'
    if info['method']=='POST' and host in ('manifest.razerapi.com','manifest3.razerapi.com'):
        # Classify without reading or retaining POST bodies or arbitrary header values.
        h=handler.headers; ct=h.get_all('Content-Type',[]) or []; cl=h.get_all('Content-Length',[]) or []
        media=ct[0].partition(';')[0].strip().lower() if len(ct)==1 else ''
        info['manifest_post']={'media':media if media in ('application/json','application/x-www-form-urlencoded','application/octet-stream') else 'other','length_class':'empty' if cl==['0'] else 'bounded' if len(cl)==1 and re.fullmatch(r'[0-9]{1,6}',cl[0]) else 'unknown_or_large','body_read':False}
    return info

def typed_install():
    server.resolve_exact=exact
    server.compatibility.candidates=typed_candidates
    server.compatibility.module_base=module_base
    server.resolve=typed_resolve
    feedback.privacy=typed_local_privacy
    diagnostics.describe=typed_describe

