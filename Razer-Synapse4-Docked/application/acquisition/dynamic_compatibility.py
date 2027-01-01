"""Bounded public static revision synchronization; no network or private request data."""
import hashlib
import json
import os
import re
import stat
import threading
from pathlib import Path

FILENAME = 'dynamic_compatibility.json'
MAX_BYTES = 4 * 1024 * 1024
MAX_ROWS = 10000
HOST = 'https://apps.razer.com'
# Conservative subset of public application asset namespaces; no API/identity routes.
ROOTS = ('/synapse/', '/chroma-app/', '/background-manager/', '/notification-manager/',
         '/systray/', '/installer/', '/hapticfolders/', '/natalie/', '/alisha/',
         '/sophie-lite/', '/sophie/', '/app-launcher/')
SUFFIXES = {'.js','.mjs','.css','.png','.jpg','.jpeg','.webp','.svg','.ico','.woff',
            '.woff2','.ttf','.wasm','.json','.webmanifest','.html','.avif','.mp4','.txt','.wav','.map'}
PRIVATE = re.compile(r'(?i)^(?:api|auth|oauth|accounts?|login|logout|session|token|users?|profiles?|identity|callback|sso|credentials?|password|secret|email|api[-_]?key|access[-_]?key|device[-_]?(?:id|guid|serial(?:[-_]?number)?)|serial(?:[-_]?number)?|(?:hardware[-_]?)?instance[-_]?id|container[-_]?id|machine[-_]?id|hardware[-_]?id|hwid)(?:[._-].*)?$')
UUID = re.compile(r'(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')

def public_base(url):
    if not isinstance(url,str) or len(url)>2048 or not url.startswith(HOST+'/'): return False
    path=url[len(HOST):]
    if not re.fullmatch(r'/[A-Za-z0-9_./+-]+',path) or not path.startswith(ROOTS): return False
    if UUID.search(path) or any(p in ('','.','..') or PRIVATE.fullmatch(p) for p in path[1:].split('/')): return False
    return Path(path).suffix.lower() in SUFFIXES and not path.endswith('/installer-manifest.json')

def split_revision(url):
    if not isinstance(url,str): return None
    base,sep,query=url.partition('?')
    m=re.fullmatch(r'__WB_REVISION__=([a-fA-F0-9]{32})',query)
    if sep and m and public_base(base): return base,m[1].lower()
    return None

def unique_object(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError('duplicate JSON key')
        out[k]=v
    return out

def decode(raw):
    if len(raw)>MAX_BYTES: raise ValueError('oversized rules')
    obj=json.loads(raw,object_pairs_hook=unique_object)
    if not isinstance(obj,dict) or set(obj)!={'schema','aliases'} or type(obj['schema']) is not int or obj['schema']!=1: raise ValueError('schema')
    rows=obj['aliases']
    if not isinstance(rows,dict) or len(rows)>MAX_ROWS: raise ValueError('alias count')
    for url,digest in rows.items():
        if not split_revision(url) or not isinstance(digest,str) or not re.fullmatch(r'[a-f0-9]{64}',digest): raise ValueError('invalid alias')
    return rows

def is_bundled(url,rules):
    base,_,query=url.partition('?')
    return query.removeprefix('__WB_REVISION__=') in rules.get('revisions',{}).get(base,[]) or url in rules.get('pins',{})

class ReloadingRules:
    """Request-time stat/reload; invalid or absent replacement retains in-memory snapshot."""
    def __init__(self):
        self.lock=threading.Lock(); self.path=None; self.signature=None; self.rows={}; self.valid=False
    def current(self,path,fallback=None):
        with self.lock:
            if self.path!=path:
                self.path=path; self.signature=None; self.rows={}; self.valid=False
            try:
                s=path.lstat(); sig=(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            except OSError:
                return self.recover(fallback)
            if sig==self.signature: return self.rows if self.valid else self.recover(fallback)
            self.signature=sig
            try:
                if not stat.S_ISREG(s.st_mode) or s.st_size>MAX_BYTES: raise ValueError('unsafe rules file')
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                with os.fdopen(fd,'rb') as stream:
                    before=os.fstat(stream.fileno()); raw=stream.read(MAX_BYTES+1); after=os.fstat(stream.fileno())
                def fingerprint(st): return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
                if fingerprint(before)!=sig or fingerprint(after)!=sig: raise ValueError('changed rules file')
                rows=decode(raw)
            except (OSError,ValueError,TypeError,UnicodeError,RecursionError):
                print('COMPATIBILITY | reload rejected | retaining last known good',flush=True)
                return self.recover(fallback)
            self.rows=rows; self.valid=True
            print(f'COMPATIBILITY | loaded | aliases={len(rows)}',flush=True)
            return self.rows

    def recover(self,fallback):
        if not self.valid and fallback is not None:
            try:
                st=fallback.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_size>MAX_BYTES: raise ValueError('unsafe backup')
                with os.fdopen(os.open(fallback,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f: rows=decode(f.read(MAX_BYTES+1))
                self.rows=rows; self.valid=True
            except (OSError,ValueError,TypeError,RecursionError): pass
        return self.rows

LOADER=ReloadingRules()
GRAPH_LOADER=ReloadingRules()

def candidate(url,data_root,bundled):
    if not split_revision(url) or is_bundled(url,bundled): return None
    control=Path(os.environ.get('MIRROR_CONTROL_DIR','/control')) if os.getenv('MIRROR_OVERLAY_ENABLED','0')=='1' else None
    digest=LOADER.current(Path(data_root)/FILENAME,control/'dynamic_good.json' if control else None).get(url)
    if digest is None and control: digest=GRAPH_LOADER.current(control/'graph_aliases.json').get(url)
    if digest is not None:
        base,md5=split_revision(url)
        return base,'md5-sha256',(md5,digest)
    return None

def matches_open(stream,record,digest):
    md5,sha=digest
    return record.get('sha256')==sha and hashlib.file_digest(stream,lambda:hashlib.md5(usedforsecurity=False)).hexdigest()==md5


def build_aliases(a,bundled):
    """Publish only actual verified base bytes matching a declared revision MD5."""
    aliases={}; counts={'bundled':0,'outside_scope':0,'unsupported_revision':0,'exact_indexed':0,'unverified':0,'exported':0}
    for base,revisions in sorted(a.STATIC_REVISIONS.items()):
        for revision in sorted(revisions):
            url=base+'?__WB_REVISION__='+revision
            if is_bundled(url,bundled): counts['bundled']+=1; continue
            if not public_base(base) or not a.static_managed(base) or a.private_device_url(base): counts['outside_scope']+=1; continue
            if not split_revision(url): counts['unsupported_revision']+=1; continue
            try:
                if url in a.PACKAGES and a.package_valid(url): counts['exact_indexed']+=1; continue
                if not a.package_valid(base): counts['unverified']+=1; continue
                record=a.PACKAGES[base]
                if record.get('source')!=base or record.get('status',200)!=200: counts['unverified']+=1; continue
                path=a.package_path(base)
                with path.open('rb') as f:
                    md5=hashlib.md5(usedforsecurity=False); sha=hashlib.sha256(); size=0
                    while chunk:=f.read(1024*1024): md5.update(chunk); sha.update(chunk); size+=len(chunk)
                if md5.hexdigest()!=revision.lower() or sha.hexdigest()!=record.get('sha256') or size!=record.get('bytes'):
                    counts['unverified']+=1; continue
                aliases[url]=sha.hexdigest(); counts['exported']+=1
            except (OSError,ValueError,TypeError,KeyError): counts['unverified']+=1
    return aliases,counts

def publish():
    import acquisition as a
    bundled=json.loads(Path(__file__).with_name('compatibility_rules.json').read_text())
    aliases,counts=build_aliases(a,bundled)
    raw=(json.dumps({'schema':1,'aliases':aliases},sort_keys=True,indent=2)+'\n').encode()
    decode(raw)
    a.atomic_write(a.ROOT/FILENAME,raw)
    a.atomic_write(a.ROOT/'dynamic_compatibility_report.json',(json.dumps(counts,sort_keys=True,indent=2)+'\n').encode())
    a.logger.info('COMPATIBILITY | EXPORT | %s',counts)
