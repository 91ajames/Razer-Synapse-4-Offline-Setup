"""Bounded public recovery, independent declarations and typed outcome reporting.
No client headers or upstream proxy.
"""
from tools import resolvers
import data_farm
import farm_maintenance
import sys
# Direct execution and imports by the hosting policy must share one module instance.
if __name__ == '__main__':
    sys.modules['recovery'] = sys.modules[__name__]
from log_display import message, report_record
import contextlib, fcntl, hashlib, http.client, ipaddress, json, os, re, shutil, socket, socketserver, ssl, tempfile, time
from pathlib import Path
from urllib.parse import urlsplit
import acquisition as a
import discovery as d
import graph_discovery as g
import device_catalog as devices
import feedback
import refresh
import usage
import retry_state
import sqlite3

ROOT=Path(os.getenv('MIRROR_RECOVERY_DIR','/recovery'))
DATA=Path(os.getenv('RAZER_DATA_DIR','/data'))/'Resources'
MAX_OBJECT=1024**3
MAX_STORE=4*1024**3  # fixed recovery object ceiling, not a disk allocation
MIN_FREE=2*1024**3
MAX_RECORDS=30000
MAX_DOCUMENTS=4096
MAX_SCAN_BYTES=512*1024**2
MAINTENANCE_LIMIT=MAX_RECORDS  # safety bound: no fixed 60-item batch cap
MAINTENANCE_WINDOW=300
MAINTENANCE_PACE=5
CLIENT_HOURLY_LIMIT=60
MAINTENANCE_REQUEST="maintenance-recovery"
RETRY_SECONDS=retry_state.INTERVAL
RETRY_STATE='background_retry.json'
COMMIT_LOCK='commit.lock'
HEX=re.compile(r'[0-9a-f]{64}')
HOSTS={'apps.razer.com','app-assets.razer.com','manifest-assets.razersynapse.com','cdn.razersynapse.com'}
class EmptyHeaders:
    def get_all(self,*args): return []

def safe_url(url):
    if not isinstance(url,str) or len(url)>1024 or not url.isascii(): return False
    try:
        p=urlsplit(url)
        return (p.scheme=='https' and p.netloc in HOSTS and not p.query and not p.fragment
                and bool(re.fullmatch(r'/[A-Za-z0-9_./@+\-]+',p.path))
                and all(x not in ('','.','..') for x in p.path.strip('/').split('/'))
                and (url in a.THX_MEDIA_PINS or not g.PRIVATE.search(p.path)) and not a.private_device_url(url)
                and not feedback.privacy(p.path,EmptyHeaders(),p.netloc))
    except ValueError: return False

def scope(url,known):
    return safe_url(url) and (url==a.SIGNED_FLAGS_URL or g.allowed(url,known))

def digest(path):
    return refresh.digest_file(path)

def record_path(root,url): return root/'records'/(hashlib.sha256(url.encode()).hexdigest()+'.json')

def read_record(root,url):
    # Rollback-reader compatibility only. This does not grant acquisition scope.
    # Four independently verified static THX files have exact immutable metadata.
    pin=a.THX_MEDIA_PINS.get(url) if isinstance(url,str) else None
    if not safe_url(url) and pin is None: return None
    try:
        f=record_path(root,url)
        if f.is_symlink() or f.stat().st_size>16384: return None
        r=json.loads(f.read_bytes(),object_pairs_hook=d.unique_pairs)
        if r.get('source')!=url or not HEX.fullmatch(r.get('sha256','')) or type(r.get('bytes')) is not int or not 0<r['bytes']<=MAX_OBJECT or r.get('status')!=200: return None
        if pin is not None:
            _,size,sha=pin
            if r['bytes']!=size or r['sha256']!=sha or (r.get('content_type') or '').partition(';')[0].strip().lower() not in a.app_allowed_mime(urlsplit(url)):
                return None
        path=root/'objects'/r['sha256']
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to((root/'objects').resolve()): return None
        return path,r,'package_integrity.json'
    except (OSError,ValueError,TypeError,AttributeError): return None

class Catalog:
    """Independent declarations; no new URL is authorized merely by a client request."""
    def __init__(self,data=DATA,root=ROOT,graph=Path('/graph/latest.json')):
        self.data,self.root,self.graph=data,root,graph; self.rows={}; self.conflicts=set(); self.scanned=0; self.indexed=set(); self.dependencies={}
    def add(self,url,size=None,sha=None,md5=None):
        if not scope(url,{url}): return
        if size is not None and (type(size)is not int or not 0<size<=MAX_OBJECT): return
        if sha is not None and (not isinstance(sha,str) or not HEX.fullmatch(sha)): return
        if md5 is not None and not re.fullmatch(r'[a-f0-9]{32}',md5): return
        if url not in self.rows and len(self.rows)>=MAX_RECORDS: return
        old=self.rows.setdefault(url,{'bytes':None,'sha256':None,'md5':None})
        for k,v in (('bytes',size),('sha256',sha),('md5',md5)):
            if v is not None:
                if old[k] is not None and old[k]!=v: self.conflicts.add(url)
                else: old[k]=v
    def refresh(self):
        self.rows={}; self.conflicts=set(); self.scanned=0; self.indexed=set(); self.dependencies={}
        self.observed=None
        for u in sorted(a.STATIC_DISCOVERED): self.add(u)
        for u,(sha,size,_) in a.STATIC_KNOWN.items(): self.add(u,size,sha)
        for u,size in a.EXPECTED.items(): self.add(u,size)
        for u,(size,sha) in a.MODULES.items(): self.add(u,size,sha)
        self.add(a.SIGNED_FLAGS_URL)
        # Graph observations only prioritize source documents; independently rehash and parse.
        idx=self.data/'package_integrity.json'
        try: records=refresh.read_json(idx,32*1024**2)
        except (OSError,ValueError,TypeError): records={}
        self.indexed=set(records)
        known=set(records)|set(self.rows)
        for u,r in records.items():
            if isinstance(r,dict) and r.get('source')==u and r.get('status',200)==200: self.add(u,r.get('bytes'),r.get('sha256'))
        priority=[]
        try:
            report=refresh.read_json(self.graph,16*1024**2)
            priority=[e['source'] for e in report.get('edges',[]) if isinstance(e,dict) and e.get('target') not in records and isinstance(e.get('source'),str) and e['source'] in records]
        except (OSError,ValueError,TypeError,KeyError): pass
        recovered={}
        for f in sorted((self.root/'records').glob('*.json'))[:MAX_RECORDS]:
            try:
                if f.is_symlink() or f.stat().st_size>16384: continue
                r=json.loads(f.read_bytes()); u=r['source']; item=read_record(self.root,u)
                if item:
                    recovered[u]=item; self.add(u,r['bytes'],r['sha256'])
            except (OSError,ValueError,TypeError,KeyError): continue
        # Catalog candidates use only public model selectors, not attached devices or aliases.
        for u in sorted(devices.seeds(devices.load())): self.add(u)
        known.update(recovered)
        known.update(self.rows)
        candidates=list(dict.fromkeys(priority+list(recovered)+g.seed_urls(set(records))))
        total=0
        for u in candidates:
            if self.scanned>=MAX_DOCUMENTS or total>=MAX_SCAN_BYTES: break
            if not scope(u,known) or not g.text_url(u): continue
            try:
                if u in recovered: path,r,_=recovered[u]
                else:
                    r=records[u]; p=urlsplit(u)
                    path=(self.data/p.netloc/(hashlib.sha256(u.encode()).hexdigest()+'.resource')) if p.netloc=='apps.razer.com' else self.data/p.netloc/p.path.lstrip('/')
                if r.get('source')!=u or not 0<r['bytes']<=g.MAX_BODY or total+r['bytes']>MAX_SCAN_BYTES or path.is_symlink() or not path.resolve().is_relative_to(self.data.resolve() if u not in recovered else self.root.resolve()): continue
                body=path.read_bytes(); total+=len(body)
                if len(body)!=r['bytes'] or d.sha(body)!=r['sha256']: continue
                self.scanned+=1
                for ref,kind,rev,size,sha in g.extract(u,body):
                    target=g.resolve(u,ref,known)
                    if target:
                        self.add(target,size,sha,rev.lower() if rev and len(rev)==32 else None)
                        self.dependencies.setdefault(u,set()).add(target)
            except (OSError,ValueError,TypeError,KeyError,AttributeError): continue
        return self
    def eligible(self,url): return self.rows.get(url) if url not in self.conflicts else None

class PinnedHTTPS(http.client.HTTPSConnection):
    """Connect to a checked IP while validating original vendor TLS hostname."""
    def connect(self):
        addresses={ipaddress.ip_address(x[4][0]) for x in resolvers.getaddrinfo(self.host,443,type=socket.SOCK_STREAM)}
        if not addresses or not all(x.is_global for x in addresses): raise OSError('nonpublic DNS')
        raw=socket.create_connection((str(sorted(addresses,key=str)[0]),443),self.timeout)
        try:
            if not ipaddress.ip_address(raw.getpeername()[0]).is_global: raise OSError('nonpublic peer')
            self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException: raw.close(); raise

# A generic download header is not evidence of a different file format.
# Limit fallback to public formats with independently checkable container structure.
GENERIC_MEDIA={'application/octet-stream','binary/octet-stream'}
FORMAT_FALLBACK={'.wav':'audio/wav','.ico':'image/x-icon'}


def fallback_media(url,media):
    p=urlsplit(url)
    if p.netloc!=a.APP_HOST or media not in GENERIC_MEDIA: return None
    return FORMAT_FALLBACK.get(Path(p.path).suffix.lower())


def verify_fallback_format(url,body):
    suffix=Path(urlsplit(url).path).suffix.lower()
    def le(data): return int.from_bytes(data,'little')
    if suffix=='.wav':
        if len(body)<44 or body[:4]!=b'RIFF' or body[8:12]!=b'WAVE' or le(body[4:8])+8!=len(body): raise ValueError('payload format')
        offset=12; fmt=False; audio=False
        while offset+8<=len(body):
            tag=body[offset:offset+4]; size=le(body[offset+4:offset+8]); start=offset+8; end=start+size
            if end+(size&1)>len(body): raise ValueError('payload format')
            if tag==b'fmt ':
                if fmt or size<16 or not all(le(body[start+i:start+j]) for i,j in ((0,2),(2,4),(4,8),(8,12),(12,14))): raise ValueError('payload format')
                fmt=True
            elif tag==b'data':
                if not fmt or audio or not size: raise ValueError('payload format')
                audio=True
            offset=end+(size&1)
        if offset!=len(body) or not fmt or not audio: raise ValueError('payload format')
    elif suffix=='.ico':
        count=le(body[4:6]); directory=6+16*count
        if len(body)<6 or body[:4]!=b'\x00\x00\x01\x00' or not 0<count<=256 or directory>len(body): raise ValueError('payload format')
        for i in range(count):
            entry=body[6+16*i:22+16*i]; size=le(entry[8:12]); start=le(entry[12:16]); end=start+size
            if start<directory or not size or end>len(body): raise ValueError('payload format')
            image=body[start:end]
            if image.startswith(b'\x89PNG\r\n\x1a\n'):
                if len(image)<45 or image[8:16]!=b'\x00\x00\x00\x0dIHDR' or not int.from_bytes(image[16:20],'big') or not int.from_bytes(image[20:24],'big') or image[-12:]!=b'\x00\x00\x00\x00IEND\xaeB`\x82': raise ValueError('payload format')
            elif len(image)<12 or le(image[:4]) not in (12,40,52,56,108,124) or le(image[:4])>=len(image): raise ValueError('payload format')
    else: raise ValueError('payload format')
    # Existing historical and scoped validation still applies.
    a.validate_static_bytes(url,body)


BINARY_MEDIA={'application/octet-stream','application/x-msdownload','application/x-msdos-program','application/x-msi','application/zip','application/x-zip-compressed','application/vnd.microsoft.portable-executable','application/x-msix','application/x-7z-compressed','application/vnd.ms-cab-compressed'}


def payload_hint(prefix):
    p=prefix.lstrip(b'\xef\xbb\xbf \t\r\n').lower()
    if p.startswith((b'<!doctype html',b'<html',b'<head',b'<body')):return 'html'
    if prefix[:4]==b'RIFF' and prefix[8:12]==b'WAVE':return 'wav'
    if prefix[:4]==b'\x00\x00\x01\x00':return 'ico'
    if prefix.startswith(b'\x89PNG\r\n\x1a\n'):return 'png'
    if prefix.startswith(b'\xff\xd8'):return 'jpeg'
    if prefix.startswith(b'MZ'):return 'pe'
    if prefix[:4] in (b'wOFF',b'wOF2'):return 'woff' if prefix[:4]==b'wOFF' else 'woff2'
    if prefix[:4] in (b'\x00\x01\x00\x00',b'OTTO'):return 'sfnt'
    if prefix[4:8]==b'ftyp':return 'mp4_like'
    if prefix[:4]==b'\x1aE\xdf\xa3':return 'ebml'
    if prefix[:3]==b'ID3' or len(prefix)>=2 and prefix[0]==255 and prefix[1]&224==224:return 'mpeg_like'
    if prefix[:4]==b'RIFF' and prefix[8:12]==b'WEBP':return 'webp'
    if prefix[:6] in (b'GIF87a',b'GIF89a'):return 'gif'
    if re.match(rb'<svg(?:\s|>)',p):return 'svg_like'
    if p.startswith((b'{',b'[')):return 'json_like'
    return 'unknown' if prefix else 'unavailable'


class MIMEFailure(ValueError):
    def __init__(self,reason,expected,media,response):
        super().__init__(reason)
        from log_display import safe_media_label
        # Do not retain header parameters, unknown header values or response bytes.
        self.diagnostic={'expected':sorted({safe_media_label(m) for m in expected}), 'received':safe_media_label(media)}
        try:
            prefix=response[:512] if isinstance(response,bytes) else data_farm.downloaded(response.read1(512),'recovery')
            self.diagnostic['payload']=payload_hint(prefix) if isinstance(prefix,bytes) else 'unavailable'
        except (OSError,http.client.HTTPException,ValueError):self.diagnostic['payload']='unavailable'


def strong_etag(value):
    # Only conventional public CDN content validators, never arbitrary opaque
    # server values, weak validators, or client-provided header strings.
    return value if isinstance(value,str) and re.fullmatch(r'"[0-9a-fA-F]{32,64}(?:-[0-9]{1,6})?"',value) else None


def fetch(url,expected,tmp,deadline,room, *, visual_png=False, asset_review=False, api_review=False, if_none_match=None, verified_reference=None, haptic=False):
    """Original GET only. No redirects, cookies, client-derived query or headers."""
    if haptic:
        from activation import haptic_version,BUNDLE_BYTES
        if visual_png or asset_review or api_review or not haptic_version(url) or not d.HEX.fullmatch(expected.get('sha256') or ''):raise ValueError('haptic scope')
    elif api_review:
        from activation import api_candidate_scope
        if visual_png or asset_review or not api_candidate_scope(url):raise ValueError('scope')
    elif not safe_url(url): raise ValueError('scope')
    if visual_png or asset_review:
        from activation import visual_scope, indexed_candidate_scope
        if not (visual_scope(url) if visual_png else indexed_candidate_scope(url)):raise ValueError('scope')
    # Comparison may bypass newer format rules only for bytes already verified by
    # the caller. Network scope, MIME, length and declared digests still apply.
    if verified_reference is not None:
        if not (visual_png or asset_review or api_review) or not isinstance(verified_reference,dict) or set(verified_reference)!={'bytes','sha256'} or type(verified_reference['bytes']) is not int or not 0<verified_reference['bytes']<=16*1024**2 or not d.HEX.fullmatch(verified_reference['sha256']):raise ValueError('review reference')
    headers={'Accept-Encoding':'identity','User-Agent':a.USER_AGENT,'Accept':'*/*'}
    if if_none_match is not None:
        if not (visual_png or asset_review or api_review) or not strong_etag(if_none_match):raise ValueError('conditional review scope')
        headers['If-None-Match']=if_none_match
    p=urlsplit(url); c=PinnedHTTPS(p.hostname,timeout=12,context=ssl.create_default_context())
    try:
        c.request('GET',p.path+('?' + p.query if api_review and p.query else ''),headers=headers)
        r=farm_maintenance.upstream_response(c)
        if r.status==304 and if_none_match:
            if r.getheader('Set-Cookie') or r.getheader('Content-Encoding','identity').lower()!='identity' or r.getheader('ETag',if_none_match)!=if_none_match:raise ValueError('conditional response')
            return 'not_modified',None
        if r.status!=200: return 'upstream_'+str(r.status),None
        if r.getheader('Set-Cookie') or r.getheader('Content-Encoding','identity').lower()!='identity': raise ValueError('private or encoded response')
        h=d.headers(r); size=h.get('Content-Length'); sha=h.get('x-amz-meta-sha256'); media=h.get('Content-Type','').split(';',1)[0].strip().lower()
        from tools import device_links
        large = d.package_allowed(url) or (expected['sha256'] and url in device_links.pins() and p.path.lower().endswith(('.dll','.exe')))
        limit=min(room,BUNDLE_BYTES if haptic else MAX_OBJECT if large else 16*1024**2)
        if haptic and media not in {'application/zip','application/x-zip-compressed','application/octet-stream'}:raise ValueError('haptic MIME')
        if size is not None and (not 0<size<=limit or expected['bytes'] not in (None,size)): raise ValueError('size')
        binary=haptic or d.package_allowed(url) or Path(p.path).suffix.lower() in d.BIN_SUFFIX
        if binary and not (expected['sha256'] or sha): raise ValueError('binary requires independent digest')
        if binary and media not in BINARY_MEDIA: raise MIMEFailure('binary MIME',BINARY_MEDIA,media,r)
        normalized=None
        if visual_png or asset_review or api_review:
            from activation import asset_mime
            canonical='application/json' if api_review else asset_mime(url)
            acceptable={canonical} if api_review else a.app_allowed_mime(p)|{canonical}
            if media not in acceptable and media not in GENERIC_MEDIA:raise MIMEFailure('asset MIME',acceptable,media,r)
            if media!=canonical:normalized=canonical
        elif not binary and (not media or media not in a.app_allowed_mime(p) and not (p.path.endswith('/') and media=='text/html') and not (p.netloc=='app-assets.razer.com' and media in {'application/json','application/manifest+json'})):
            normalized=fallback_media(url,media)
            if normalized is None: raise MIMEFailure('asset MIME',a.app_allowed_mime(p),media,r)
        channel='updates' if visual_png or asset_review or api_review or haptic else 'recovery'
        source=('repairs' if channel=='recovery' else 'visuals' if visual_png else 'public_api' if api_review
                else 'scripts' if p.path.lower().endswith(('.js','.js.map','.css','.css.map'))
                else 'manifests' if p.path.lower().endswith('.json') else 'assets')
        sh=hashlib.sha256(); md=hashlib.md5(usedforsecurity=False); n=0
        with tmp.open('wb') as f:
            while True:
                remaining=deadline-time.monotonic()
                if remaining<=0: raise TimeoutError('transfer deadline')
                if c.sock: c.sock.settimeout(min(12,remaining))
                b=data_farm.downloaded(r.read1(min(1024*1024,limit+1-n)),channel,source)
                if not b: break
                n+=len(b)
                if n>limit: raise ValueError('size limit')
                sh.update(b); md.update(b); f.write(b)
            f.flush(); os.fsync(f.fileno())
        result=sh.hexdigest()
        if not n or size not in (None,n) or expected['bytes'] not in (None,n) or expected['sha256'] not in (None,result) or sha and sha.lower()!=result or expected['md5'] not in (None,md.hexdigest()): raise ValueError('integrity')
        same_verified=verified_reference=={'bytes':n,'sha256':result}
        if same_verified:farm_maintenance.add('unchanged_bytes',n)
        if not same_verified:
            if api_review:
                from activation import validate_api_candidate
                validate_api_candidate(url,tmp.read_bytes())
            elif visual_png or asset_review:
                from activation import validate_candidate
                validate_candidate(url,tmp.read_bytes())
            elif normalized: verify_fallback_format(url,tmp.read_bytes())
            if p.netloc==a.APP_HOST and devices.path_allowed(p.path):
                from activation import ASSET_MEDIA, TEXT_MEDIA, suffix, validate_candidate
                raw=tmp.read_bytes()
                if suffix(url) in ASSET_MEDIA|TEXT_MEDIA: validate_candidate(url,raw)
            if p.netloc==a.APP_HOST and 'DeviceManifest_' in p.path and p.path.endswith('.json'):
                devices.validate_resource(url,tmp.read_bytes())
            if url==a.SIGNED_FLAGS_URL: a.validate_signed_flags(tmp.read_bytes())
            if media in {'application/json','application/manifest+json'}: json.loads(tmp.read_bytes(),object_pairs_hook=d.unique_pairs)
        if binary and Path(p.path).suffix.lower() in {'.exe','.dll'}:
            with tmp.open('rb') as f:
                if f.read(2)!=b'MZ': raise ValueError('PE signature')
        original={k:v for k,v in h.items() if k in {'ETag','Last-Modified','x-amz-meta-sha256'}}
        if normalized: original['Content-Type']=h['Content-Type']
        return 'recovered',{'source':url,'status':200,'bytes':n,'sha256':result,'content_type':normalized or h['Content-Type'],'original_headers':original,'verification':'declared_sha256' if expected['sha256'] else 'vendor_sha256' if sha else 'declared_md5' if expected['md5'] else 'vendor_tls_observation','recovered_utc':d.utc()}
    finally: c.close()

@contextlib.contextmanager
def commit_guard(root,writing=False):
    """Serialize the object/record commit with read-only recovery audits.

    Old quiescent volumes may not have a lock file; readers never create one.
    The worker creates it before serving requests. A reader only holds the lock
    during its audit, not during any upstream transfer.
    """
    try:
        fd=os.open(root/COMMIT_LOCK,(os.O_RDWR|os.O_CREAT if writing else os.O_RDONLY)|os.O_NOFOLLOW,0o600)
    except FileNotFoundError:
        if writing: raise
        yield; return
    try:
        fcntl.flock(fd,fcntl.LOCK_EX if writing else fcntl.LOCK_SH)
        yield
    finally: os.close(fd)


def device_manifest(url):
    return bool(re.fullmatch(r'https://apps[.]razer[.]com/synapse/products/[1-9][0-9]{0,7}/(?:mw|ui)/(?:installer-)?manifest[.]json',url))


def next_candidate(worker,eligible,cursor):
    """Give verified direct children of a recent device manifest first turn.

    Only reorder the scheduler's existing selection. A manifest cannot add
    a model, authorize a new URL, override a conflict or reset a retry.
    """
    parents=getattr(worker,'recent_manifests',())
    if isinstance(parents,list):
        allowed=set(eligible)
        for parent in reversed(parents):
            model=usage.model_id(parent)
            linked=worker.catalog.dependencies.get(parent,set()) & allowed
            matches=[u for u in linked if usage.model_id(u)==model]
            if matches:
                return min(matches,key=lambda u:(not bool(worker.catalog.eligible(u).get('sha256')),u))
    return next((u for u in eligible if u>cursor),eligible[0])


class Recovery:
    def __init__(self,root=ROOT,data=DATA,transport=fetch):
        self.recent_manifests=[]
        self.root=root; self.data=data; self.transport=transport; self.catalog=Catalog(data,root); self.last=0; self.cooldown={}; self.attempts=[]
        for p in (root,root/'objects',root/'records'): refresh.ensure_dir(p)
        with commit_guard(root,writing=True): pass
        retry_state.migrate_svg_policy(root)
    def get(self,url,*,maintenance=False,panel=False):
        self.object_reused=False;self.retry_event=None
        if not safe_url(url): return 'ineligible'
        existing=read_record(self.root,url)
        if not existing and record_path(self.root,url).exists(): return 'integrity_failed'
        if existing: return 'available' if digest(existing[0])=={'bytes':existing[1]['bytes'],'sha256':existing[1]['sha256']} else 'integrity_failed'
        now=time.monotonic()
        if now-self.last>=60 or not self.last:
            self.catalog.refresh(); self.last=now
        from tools import device_links
        expected=self.catalog.eligible(url) if maintenance else device_links.specification(url,self.catalog)
        if url in self.catalog.indexed: return 'already_indexed'
        if expected is None: return 'ineligible'
        from tools import device_delivery
        if url in device_delivery.reference()[1] and url in device_delivery.available(self.catalog):
            return 'already_indexed'
        # Only independently declared public resources can enter the request list.
        if not maintenance and not panel:usage.record_pending(url)
        if now<self.cooldown.get(url,0):return 'cooldown'
        key=retry_state.identity(url,expected)
        try:
            failure,count=retry_state.lookup(self.root,url)
            if not retry_state.eligible(failure,key,time.time()):return 'retry_deferred'
            if failure is None and count>=retry_state.MAX_ROWS:return 'budget'
        except (OSError,sqlite3.Error):return 'budget'
        def failed(outcome):
            try:
                self.retry_event=retry_state.failure(self.root,url,key,time.time(),outcome,getattr(self,'detail','none'))
            except (OSError,sqlite3.Error):return 'budget'
            return outcome
        miss=a.maintenance_miss(url,self.data.parent)
        if miss:return failed('upstream_'+str(miss))
        self.attempts=[t for t in self.attempts if now-t<3600]
        if not maintenance:
            if len(self.attempts)>=CLIENT_HOURLY_LIMIT:return 'budget'
            self.attempts.append(now)
        self.cooldown={u:t for u,t in self.cooldown.items() if t>now}; self.cooldown[url]=now+300
        if len(list((self.root/'records').glob('*.json')))>=MAX_RECORDS: return 'budget'
        used=sum(p.stat().st_size for p in (self.root/'objects').iterdir() if p.is_file() and not p.is_symlink())
        room=min(MAX_STORE-used,shutil.disk_usage(self.root).free-MIN_FREE)
        if room<=0 or expected['bytes'] and expected['bytes']>room: return 'budget'
        fd,name=tempfile.mkstemp(prefix='.download-',dir=self.root); os.close(fd); tmp=Path(name)
        try:
            status,rec=self.transport(url,expected,tmp,time.monotonic()+120,room)
            if status!='recovered': return failed(status)
            if rec.get('status')!=200 or rec['source']!=url or expected['sha256'] not in (None,rec['sha256']) or expected['bytes'] not in (None,rec['bytes']) or not 0<rec['bytes']<=min(room,MAX_OBJECT) or digest(tmp)!={'bytes':rec['bytes'],'sha256':rec['sha256']} or not HEX.fullmatch(rec['sha256']): raise ValueError('staging integrity')
            if expected['md5']:
                with tmp.open('rb') as f:
                    if hashlib.file_digest(f,lambda:hashlib.md5(usedforsecurity=False)).hexdigest()!=expected['md5']: raise ValueError('revision digest')
            obj=self.root/'objects'/rec['sha256']
            with commit_guard(self.root,writing=True):
                if obj.exists() or obj.is_symlink():
                    if obj.is_symlink() or digest(obj)!={'bytes':rec['bytes'],'sha256':rec['sha256']}: raise ValueError('existing object corruption')
                    self.object_reused=True
                else: os.replace(tmp,obj); refresh.syncdir(obj.parent)
                refresh.atomic(record_path(self.root,url),refresh.encode(rec))
            # Only newly recovered documents can add dependency declarations.
            if g.text_url(url):self.last=0
            if not maintenance and device_manifest(url):
                self.recent_manifests=(self.recent_manifests+[url])[-12:]
            try:retry_state.clear(self.root,url)
            except (OSError,sqlite3.Error):pass  # verified record excludes future acquisition
            return 'recovered'
        except (OSError,ValueError,TypeError,KeyError,AttributeError,http.client.HTTPException):return failed('recovery_failed')
        finally: tmp.unlink(missing_ok=True)

class Request(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            raw=self.rfile.readline(1031)
            if not raw.endswith(b'\n') or len(raw)>1030: return
            url=raw[:-1].decode('ascii')
            if url==MAINTENANCE_REQUEST:
                result=self.server.maintenance_step()
            elif url.startswith('open '):
                result=self.server.worker.get(url[5:],panel=True)
            else:
                result=self.server.worker.get(url)
                # Only fixed classification, never client-derived URL or error text.
                if not getattr(self.server.worker,'emits_recovery_result',False): message('RECOVERY',result)
            self.wfile.write((result+'\n').encode('ascii'))
        except (OSError,ValueError,UnicodeError): pass
def missing_candidates(catalog):
    from tools import device_delivery
    local=device_delivery.available(catalog)
    return [u for u in sorted(catalog.rows) if u not in catalog.indexed
            and u not in local and catalog.eligible(u) is not None and not read_record(catalog.root,u)]


def scoped_candidates(catalog, candidates, scope, *, initial=False):
    if scope!='requested':return list(candidates)
    requested=usage.requested_scope()
    models=usage.requested_models(requested)
    selected={u for u in catalog.rows if usage.wanted(u,scope,initial=initial,selected=requested,models=models)}
    if isinstance(catalog,Catalog):selected.update(getattr(catalog,'observed',None) or ())
    # Forward dependencies can expand the shared resources, but cannot
    # activate another model simply because a shared dashboard mentions it.
    frontier=set(selected)
    edges=getattr(catalog,'dependencies',{})
    if not isinstance(edges,dict):edges={}
    for _ in range(5):
        children=set().union(*(edges.get(u,set()) for u in frontier)) if frontier else set()
        children={u for u in children if usage.device_wanted(u,scope,models=models)}
        frontier=children-selected;selected.update(frontier)
        if not frontier:break
    return [u for u in candidates if u in selected]


def device_history(root):
    path=root/'device-on-demand.json'
    if not os.path.lexists(path):return {'keys':[], 'history':[]}
    data=refresh.read_json(path,32*1024**2)
    if not isinstance(data,dict):raise ValueError('Invalid device library')
    history=data.setdefault('history',[])
    def keys(items):
        return isinstance(items,list) and all(isinstance(x,str) and HEX.fullmatch(x) for x in items)
    if not keys(data.get('keys')) or not isinstance(history,list):raise ValueError('Invalid device library')
    for row in history:
        if (not isinstance(row,dict) or row.get('kind') not in ('archive','recovery')
                or not re.fullmatch('[0-9A-F]{4,7}',str(row.get('model','')))
                or not keys(row.get('keys')) or not keys([row.get('sha')])
                or not isinstance(row.get('names'),list) or not all(isinstance(x,str) for x in row['names'])
                or not isinstance(row.get('sources',[]),list) or not all(safe_url(u) for u in row.get('sources',[]))
                or type(row.get('when')) is not int or type(row.get('size')) is not int):
            raise ValueError('Invalid device history')
    return data


def on_demand(root):
    """A fresh request on a later server day reopens the model for scheduled recovery."""
    state=device_history(root)
    held=set(state['keys'])
    control=usage.control()
    if not state['history'] or not (control/usage.DB).exists():return held
    from tools import device_inventory
    catalog=device_inventory.snapshot()['devices']
    latest={}
    with contextlib.closing(usage.connection(control,readonly=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='model_activity'").fetchone():
            return held
        for pid,seen in db.execute('SELECT model,seen FROM model_activity'):
            if not re.fullmatch('[1-9][0-9]{0,7}',pid) or type(seen) is not int or not 0<seen<=time.time():continue
            key=f'{int(pid):04X}'
            model=catalog.get(key,{}).get('model',key)
            latest[model]=max(seen,latest.get(model,0))
    for row in sorted(state['history'],key=lambda r:r['when']):
        if farm_maintenance.local_date(latest.get(row['model'],0))>farm_maintenance.local_date(row['when']):
            held.difference_update(row['keys'])
        else:held.update(row['keys'])
    return held


def maintenance_candidate(worker, now=None, seen=None, *, initial=False, scope="full"):
    """Select one independently declared candidate; the existing worker owns all writes.

    A persisted cursor and attempt timestamps survive restart. A changed declaration
    gets a new retry identity without weakening any historical integrity requirement.
    """
    now=time.time() if now is None else now
    path=worker.root/RETRY_STATE
    try:
        state=refresh.read_json(path,8*1024**2)
        if state.get('schema')!=1 or not isinstance(state.get('attempted'),dict): raise ValueError('retry schema')
        cursor=state.get('cursor',''); prior=state['attempted']
        history=state.get('initial_attempted',[])
        if not isinstance(cursor,str) or not isinstance(history,list) or len(history)>MAX_RECORDS or any(not isinstance(k,str) or not HEX.fullmatch(k) for k in history): raise ValueError('retry cursor/history')
    except (OSError,ValueError,TypeError,AttributeError):
        cursor=''; prior={};history=[]
    monotonic=time.monotonic()
    if not worker.last or monotonic-worker.last>=60:
        worker.catalog.refresh(); worker.last=monotonic
    catalog=worker.catalog
    if isinstance(catalog,Catalog) and getattr(catalog,'observed',None) is None:
        from tools.device_links import observed_pins
        catalog.observed=observed_pins(catalog)
    held=on_demand(worker.root)
    candidates=[u for u in missing_candidates(catalog) if not held or record_path(worker.root,u).stem not in held]
    identities={u:retry_state.identity(u,catalog.eligible(u)) for u in candidates}
    identity=identities.__getitem__
    active=set(identities.values())
    attempts={k:v for k,v in prior.items() if k in active and type(v) in (int,float) and 0<=now-v<RETRY_SECONDS}
    historic=set(history)&active
    failure_rows=retry_state.rows(worker.root)
    retry_state.import_legacy(worker.root,identities,historic|set(attempts),attempts,failure_rows)
    failure_rows=retry_state.rows(worker.root)
    # A one-time validator recheck supersedes old attempt/cooldown evidence.
    recheck={identity(u) for u in candidates if (retry_state.current(failure_rows.get(u),identity(u)) or (None,-1))[1]==0}
    historic.difference_update(recheck)
    for key in recheck:attempts.pop(key,None)
    candidates=[u for u in candidates if (retry_state.current(failure_rows.get(u),identity(u)) or (None,0))[1]<retry_state.LIMIT]
    candidates=scoped_candidates(catalog,candidates,scope,initial=initial)
    if initial:
        historic.update(identity(u) for u in candidates if (retry_state.current(failure_rows.get(u),identity(u)) or (None,0))[1]>0)
        # Recent terminal observations from the predecessor count as attempts.
        historic.update(attempts)
        candidates=[u for u in candidates if identity(u) not in historic]
    eligible=[u for u in candidates if u not in (seen or ()) and (initial or identity(u) not in attempts) and monotonic>=worker.cooldown.get(u,0) and retry_state.eligible(failure_rows.get(u),identity(u),now)]
    if not eligible:
        if initial and candidates:return 'maintenance_wait'
        return None
    url=next_candidate(worker,eligible,cursor); key=identity(url)
    if seen is not None: seen.add(url)
    with data_farm.initial_recovery(initial):
        result=worker.get(url,maintenance=True)
    if result not in ('budget','cooldown','retry_deferred'):
        attempts[key]=now
        if initial:historic.add(key)
    # Persist the cursor and completed initial attempts across windows/restarts.
    refresh.atomic(path,refresh.encode({'schema':1,'cursor':url,'attempted':attempts,'initial_attempted':sorted(historic)}))
    return 'recovered_reused_object' if result=='recovered' and getattr(worker,'object_reused',False) is True else result


class Service(socketserver.UnixStreamServer):
    request_queue_size=4
    def maintenance_step(self):
        """Only the local maintenance scheduler may initiate a proactive attempt.

        Each socket request handles one candidate so ordinary client requests retain
        the same worker and separate client quota.
        """
        if os.getenv('MIRROR_RECOVERY_MODE','offline') not in ('automatic','discovery','bypass'):
            return 'maintenance_inactive'
        try:
            control=Path(os.getenv('MIRROR_CONTROL_DIR','/control'))
            state=refresh.read_json(control/'maintenance_status.json',1024*1024)
            cycle=state.get('current',{}).get('started')
            if state.get('state')!='running' or not isinstance(cycle,str) or not cycle:
                return 'maintenance_inactive'
            if getattr(self,'maintenance_cycle',None)!=cycle:
                self.maintenance_cycle=cycle
                self.maintenance_seen=set()
                self.maintenance_deadline=time.monotonic()+MAINTENANCE_WINDOW
                self.worker.last=0
                usage.requested_scope.cache_clear()
                self.initial=not usage.sweep(control)['complete'] and usage.read_settings(control)['acquisition']=='automatic'
            prefs=usage.read_settings(control)
            if prefs['acquisition']=='paused' and (self.initial or not usage.sweep(control)['complete']):return 'maintenance_paused'
            if len(self.maintenance_seen)>=MAINTENANCE_LIMIT or time.monotonic()>=self.maintenance_deadline:
                return 'maintenance_limit'
            scope=prefs['scope']
            with farm_maintenance.recovery(state['current']):
                result=maintenance_candidate(self.worker,seen=self.maintenance_seen,initial=self.initial,scope=scope)
                if result is None and self.initial:
                    # Final re-scan catches declarations from the last recovered documents.
                    self.worker.catalog.refresh()
                    result=maintenance_candidate(self.worker,seen=self.maintenance_seen,initial=True,scope=scope)
                if result in ('recovered', 'recovered_reused_object'):
                    farm_maintenance.add('recovered', 1)
                data_farm.flush()
            return result or 'no_candidates'
        except (OSError,ValueError,TypeError,KeyError,AttributeError,sqlite3.Error):
            return 'maintenance_error'
    def handle_error(self,*args): message('RECOVERY','Worker error','ERROR')

def serve(worker):
    """Start the single-worker local socket service under its exclusive lock."""
    path=ROOT/'worker.sock'
    from operation import exclusive
    with exclusive(ROOT/'worker.lock'):
        path.unlink(missing_ok=True)
        worker.catalog.refresh(); worker.last=time.monotonic()
        for tmp in ROOT.glob('.download-*'):
            if tmp.is_file() and not tmp.is_symlink(): tmp.unlink()
        with Service(str(path),Request) as service:
            service.worker=worker; os.chmod(path,0o600); message('RECOVERY','Worker ready'); service.serve_forever()

def typed_candidates():
    """Use only independently evidenced public paths; import policy lazily."""
    from host_policy import BAD_ALIASES
    return BAD_ALIASES

class TypedCatalog(Catalog):
    def refresh(self):
        super().refresh()
        for u in typed_candidates():self.add(u)
        # Independent evidence from the verified THX manifest and both origin
        # responses. Exact pins do not relax request scope or storage/retry limits.
        for u,(rev,size,sha) in a.THX_MEDIA_PINS.items():
            self.add(u,size,sha,rev)
        return self

def error_kind(exc):
    if isinstance(exc,ssl.SSLCertVerificationError):return 'upstream_certificate'
    if isinstance(exc,ssl.SSLError):return 'upstream_tls'
    if isinstance(exc,socket.gaierror):return 'dns_failure'
    if isinstance(exc,TimeoutError):return 'timeout'
    if isinstance(exc,ValueError):
        reason=str(exc)
        known={'SVG root':'svg_invalid_root','SVG active content':'svg_active_content','SVG active content: embedded styling':'svg_embedded_styling','SVG active content: animation':'svg_animation','SVG active content: executable element':'svg_executable_element','SVG active content: inline styling':'svg_inline_styling','SVG active content: event handler':'svg_event_handler','SVG external content':'svg_external_content','SVG unsupported element':'svg_unsupported_element','SVG foreign object content':'svg_foreign_object_content','SVG CSS unsupported syntax':'svg_css_syntax','SVG CSS unsupported property':'svg_css_property','SVG CSS unsupported selector':'svg_css_selector','SVG CSS unsupported function':'svg_css_function','SVG structure limit':'svg_structure_limit','XML declaration':'xml_declaration_rejected','XML structure':'xml_invalid_structure','lighting model mismatch':'lighting_model_mismatch','lighting manifest identity':'lighting_manifest_identity','JSON shape':'json_shape','duplicate JSON key':'json_duplicate_key','catalog size':'json_size'}
        if reason in known:return known[reason]
        if isinstance(exc,json.JSONDecodeError):return 'json_invalid'
        return {'scope':'scope','size':'size','size limit':'size_limit','binary requires independent digest':'missing_binary_digest','binary MIME':'mime_mismatch','asset MIME':'mime_mismatch','private or encoded response':'private_or_encoded_response','integrity':'integrity','PE signature':'payload_format','payload format':'payload_format','staging integrity':'staging_integrity','revision digest':'revision_digest','existing object corruption':'object_corruption','nonpublic DNS':'nonpublic_dns','nonpublic peer':'nonpublic_peer','HTML instead of asset':'mime_mismatch'}.get(str(exc),'validation_failed')
    if isinstance(exc,OSError):return {'nonpublic DNS':'nonpublic_dns','nonpublic peer':'nonpublic_peer'}.get(str(exc),'io_failure')
    if isinstance(exc,http.client.HTTPException):return 'http_protocol'
    return 'validation_failed'

class TypedRecovery(Recovery):
    emits_recovery_result = True
    def __init__(self,root=ROOT,data=DATA,transport=fetch):
        self.raw_transport=transport;self.detail='none';self.mime_detail=None;super().__init__(root,data,self.fetch);self.catalog=TypedCatalog(data,root)
    def fetch(self,url,expected,tmp,deadline,room):
        try:
            status,rec=self.raw_transport(url,expected,tmp,deadline,room)
            if status=='recovered' and url in a.THX_MEDIA_PINS:
                rev,size,sha=a.THX_MEDIA_PINS[url]
                if rec.get('source')!=url or rec.get('bytes')!=size or rec.get('sha256')!=sha:
                    raise ValueError('integrity')
                from host_policy import media_ok
                if not media_ok(url,rec):
                    raise MIMEFailure('asset MIME',a.app_allowed_mime(urlsplit(url)),(rec.get('content_type') or '').partition(';')[0].strip().lower(),tmp.read_bytes()[:512])
                body=tmp.read_bytes()
                a.validate_static_bytes(url,body)
                if url.endswith('.svg'):
                    from activation import validate_candidate
                    validate_candidate(url,body)
            if status=='recovered' and url in typed_candidates():
                from host_policy import media_ok
                if not media_ok(url,rec):
                    with tmp.open('rb') as f:prefix=f.read(512)
                    raise MIMEFailure('asset MIME',a.app_allowed_mime(urlsplit(url)),(rec.get('content_type') or '').split(';',1)[0].strip().lower(),prefix)
                with tmp.open('rb') as f:prefix=f.read(256).lstrip(b'\xef\xbb\xbf \t\r\n').lower()
                if prefix.startswith((b'<!doctype html',b'<html',b'<head',b'<body')):raise MIMEFailure('HTML instead of asset',a.app_allowed_mime(urlsplit(url)),(rec.get('content_type') or '').split(';',1)[0].strip().lower(),prefix)
            if status=='recovered' and urlsplit(url).netloc==a.APP_HOST and url!=a.SIGNED_FLAGS_URL and not d.package_allowed(url) and urlsplit(url).path.lower().endswith(tuple(g.ASSETS)):
                p=urlsplit(url)
                with tmp.open('rb') as f: prefix=f.read(512).lstrip(b'\xef\xbb\xbf \t\r\n').lower()
                if not p.path.endswith(('/','.html')) and prefix.startswith((b'<!doctype html',b'<html',b'<head',b'<body')):
                    raise MIMEFailure('HTML instead of asset',a.app_allowed_mime(p),(rec.get('content_type') or '').split(';',1)[0].strip().lower(),prefix)
                # Non-executable public app assets are bounded by the original transport.
                a.validate_static_bytes(url,tmp.read_bytes())
            return status,rec
        except (OSError,ValueError,TypeError,KeyError,AttributeError,http.client.HTTPException) as exc:
            self.detail=error_kind(exc)
            if isinstance(exc,MIMEFailure):self.mime_detail=exc.diagnostic
            raise
    def get(self,url,*,maintenance=False,panel=False):
        self.detail='none';self.mime_detail=None;self.retry_event=None;result=super().get(url,maintenance=maintenance,panel=panel)
        if result=='ineligible':self.detail='unsafe_url' if not safe_url(url) else 'conflicting_declaration' if url in self.catalog.conflicts else 'no_independent_declaration'
        if result=='ineligible' and not maintenance:
            import unresolved
            try: unresolved.observe_worker(url,self.detail)
            except (OSError,ValueError,TypeError,AttributeError): pass
        if result=='recovery_failed' and self.detail=='none':self.detail='staging_or_integrity'
        # A verified record or independent catalog declaration is required for
        # discovered-path attribution. Never disclose arbitrary request targets.
        from diagnostics import declared_log_target, recovery_log_target
        candidate=sorted(typed_candidates()).index(url)+1 if url in typed_candidates() else None
        target=None
        if result!='ineligible' and safe_url(url):
            target=declared_log_target(url[8:])
            if target is None and (self.catalog.eligible(url) is not None or result=='available'):
                target=recovery_log_target(url[8:])
        # Successful proactive recoveries already have verified persistent records.
        # Client requests and every non-success outcome retain individual console evidence.
        event=self.retry_event
        if result not in ('retry_deferred','cooldown') and not (maintenance and result=='recovered') and (event is None or event[1]):
            report_record('RECOVERY',{'event':'recovery','result':result,'detail':self.detail,'historical_candidate':candidate,'public_target':target,'mime_diagnostic':self.mime_detail,'failure_attempts':event[0] if event else None})
        return result

def request_maintenance_step(root):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(150)
        conn.connect(str(root/'worker.sock'))
        conn.sendall((MAINTENANCE_REQUEST+'\n').encode('ascii'))
        with conn.makefile('rb') as stream:
            raw=stream.readline(128)
    if not raw.endswith(b'\n') or not re.fullmatch(rb'[a-z0-9_]+\n',raw):
        raise ValueError('invalid worker response')
    return raw[:-1].decode('ascii')


def maintenance_pass(root=ROOT, request=request_maintenance_step, *, pause=None, persist=None):
    """One paced recovery window; the scheduler continues unfinished initial work."""
    if os.getenv('MIRROR_RECOVERY_MODE','offline') not in ('automatic','discovery','bypass'): return 0
    production=request is request_maintenance_step
    if pause is None:pause=time.sleep if production else lambda _:None
    if persist is None:persist=production
    initial=False
    if persist:
        context=usage.sweep_context()
        state=usage.sweep()
        initial=not state['complete'] and usage.read_settings()['acquisition']=='automatic'
    counts={}; stop='limit'; last=time.monotonic(); last_attempt=0; deadline=last+MAINTENANCE_WINDOW
    for _ in range(MAINTENANCE_LIMIT):
        if time.monotonic()>=deadline:stop='window';break
        try: result=request(root)
        except (OSError,ValueError): result='maintenance_error'
        if result in ('no_candidates','maintenance_limit','maintenance_inactive','maintenance_error','budget','maintenance_wait','maintenance_paused'):
            stop=result; break
        counts[result]=counts.get(result,0)+1
        attempted=sum(counts.values());recovered=counts.get("recovered",0)+counts.get("recovered_reused_object",0)
        if attempted<MAINTENANCE_LIMIT and (attempted-last_attempt>=15 or time.monotonic()-last>=30):
            message('RECOVERY',f'Maintenance progress | attempted={attempted} | recovered={recovered} | other={attempted-recovered}')
            last=time.monotonic();last_attempt=attempted
        if attempted<MAINTENANCE_LIMIT:pause(min(MAINTENANCE_PACE,max(0,deadline-time.monotonic())))
    recovered=counts.get("recovered",0)+counts.get("recovered_reused_object",0)
    if persist:
        complete=state['complete'] or (initial and stop=='no_candidates')
        usage.record_sweep(complete,stop,context=context)
    if not counts and stop=='no_candidates':message('RECOVERY','No eligible resources')
    else:
        message('RECOVERY',f'Maintenance summary | attempted={sum(counts.values())} | recovered={recovered} | outcomes={json.dumps(counts,sort_keys=True,separators=(",",":"))} | stop={stop}',
                'WARNING' if stop in ('maintenance_inactive','maintenance_error') else 'INFO')
    return 75 if stop in ('maintenance_inactive','maintenance_error') else 0


def main():
    os.umask(0o077)
    if sys.argv[1:]==["maintenance"]: return maintenance_pass()
    if sys.argv[1:]: raise ValueError("unknown recovery action")
    serve(TypedRecovery()); return 0

def acquisition_holds(candidates):
    """Apply the recovery worker's cooldowns to the same declared missing objects."""
    pending = retry_state.rows(ROOT)
    now = time.time()
    held = [u for u,row in pending.items() if u in candidates and not retry_state.eligible(row,row[0],now)]
    if not held:
        return frozenset()
    catalog = TypedCatalog()
    catalog.refresh()
    return frozenset(u for u in held if (expected := catalog.eligible(u)) is not None
                     and not retry_state.eligible(pending[u],retry_state.identity(u,expected),now))


def failed_inventory(catalog,missing=None,*,requested=None):
    missing=missing_candidates(catalog) if missing is None else missing
    if requested is None:
        requested=set(scoped_candidates(catalog,missing,'requested',initial=not usage.sweep()['complete']))
    rows=retry_state.rows(catalog.root)
    result=[]
    for url in missing:
        row=retry_state.current(rows.get(url),retry_state.identity(url,catalog.eligible(url)))
        if row:
            result.append({'source':url,'failures':row[1],'last_attempt':row[2],'outcome':row[3],
                           'detail':row[4],'purpose':'historical_source_map' if url==a.ALISHA_MAP else 'resource','state':'recheck' if row[1]==0 else 'suspended' if row[1]>=retry_state.LIMIT else
                           'requested' if url in requested else 'deferred'})
    return result


def scoped_inventory(catalog):
    """Read-only report using the same scope/dependency selection as maintenance."""
    catalog.refresh()
    missing=missing_candidates(catalog)
    prefs=usage.read_settings()
    initial=not usage.sweep()['complete']
    requested=scoped_candidates(catalog,missing,'requested',initial=initial)
    scoped=requested if prefs['scope']=='requested' else missing
    failed=failed_inventory(catalog,missing,requested=set(requested))
    return {'scope':prefs['scope'],'missing':missing,'scoped':scoped,'failed':failed}


def object_storage_bytes(root=ROOT):
    """Measure the same regular recovery object bytes counted by the ceiling."""
    with commit_guard(root):
        return sum(p.stat().st_size for p in (root/'objects').glob('*') if p.is_file() and not p.is_symlink())


def catalog_report(catalog):
    snapshot=scoped_inventory(catalog)
    missing,failed,scoped=(snapshot[k] for k in ('missing','failed','scoped'))
    return {'schema':1,'svg_recheck':sum(x['state']=='recheck' for x in failed),'historical_source_map':sum(x.get('purpose')=='historical_source_map' for x in failed),'deferred':sum(x['state']=='deferred' for x in failed),'suspended':sum(x['state']=='suspended' for x in failed),'requested_failures':sum(x['state']=='requested' for x in failed),'declared':len(catalog.rows),'indexed':len(catalog.indexed),'scanned_documents':catalog.scanned,'conflicts':len(catalog.conflicts),'eligible_missing':len(missing),'in_scope_missing':len(scoped),'outside_scope_missing':len(missing)-len(scoped),'candidates':[{'source':u,'expected':catalog.eligible(u)} for u in missing[:100]],'truncated':len(missing)>100}


if __name__=='__main__': sys.exit(main())
