"""Bounded, observation-only inspection of public distribution metadata."""
from tools import resolvers
import data_farm
import farm_maintenance
import datetime as dt
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import tempfile
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
import acquisition as a
from operation import exclusive, reserve

MAX_MANIFEST = 2 * 1024**2
MAX_CATALOG = 8 * 1024**2
MAX_DOCUMENTS = 256
MAX_DEPENDENCIES = 1024
MAX_HEAD = 96
MAX_SECONDS = 300
HISTORY = 20
MAX_REPORT = 4 * 1024**2
HEX = re.compile(r'[a-f0-9]{64}')
VERSION = re.compile(r'[0-9]{1,12}(?:\.[0-9]{1,12}){1,5}')
BIN_SUFFIX = {'.exe','.dll','.msix','.msi','.cab','.zip','.msixbundle','.msp','.7z'}
ROOTS = tuple('https://'+a.APP_HOST+'/'+root+'/installer-manifest.json' for root in a.MANIFEST_ROOTS)
CATALOG = a.MANIFEST_URL
CATALOGS = a.PRODUCT_CATALOG_URLS  # fixed generic Windows catalogs, never client-derived


def sha(body): return hashlib.sha256(body).hexdigest()
def utc(): return dt.datetime.now(dt.timezone.utc).isoformat()
def safe_version(v): return v if isinstance(v,str) and VERSION.fullmatch(v) else None

def unique_pairs(pairs):
    obj={}
    for key,value in pairs:
        if key in obj: raise ValueError('duplicate JSON key')
        obj[key]=value
    return obj


def document(body,limit):
    if not 0<len(body)<=limit: raise ValueError('document size')
    obj=json.loads(body,object_pairs_hook=unique_pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
    if not isinstance(obj,dict): raise ValueError('document object')
    return obj


def package_allowed(url):
    if not isinstance(url,str) or len(url)>1024: return False
    try:
        p=urlsplit(url)
        return (p.scheme=='https' and p.netloc in {a.CDN,'cdn.razersynapse.com','app-assets.razer.com'}
                and not p.query and not p.fragment and Path(p.path).suffix.lower() in BIN_SUFFIX
                and not re.search(r'(?i)(?:^|/)(?:auth|account|login|token|session|user|secret|credential|deviceid)(?:/|[=._-])',p.path)
                and bool(a.package_url(url)))
    except (TypeError,ValueError): return False


def manifest_entries(url,body):
    if not a.managed_manifest(url): raise ValueError('manifest URL')
    obj=document(body,MAX_MANIFEST)
    jws=obj.get('jws',{}).get('integrity','')
    if not isinstance(jws,str) or not jws.startswith('sha256-') or len(a._decode_wire(jws[7:],validate=True))!=32:
        raise ValueError('JWS declaration')
    if url in ROOTS:
        root=urlsplit(url).path[1:].removesuffix('/installer-manifest.json')
        if obj.get('baseURL')!=a.MANIFEST_BASES[root]: raise ValueError('manifest base')
        archive=obj.get('archive',[])
        if not isinstance(archive,list) or len(archive)>128: raise ValueError('archive size')
        children=[]
        for entry in [obj['latest'],*archive]:
            version=safe_version(entry['version'])
            if not version or entry['url']!='manifest-'+version+'.json': raise ValueError('version reference')
            child='https://'+a.APP_HOST+'/'+obj['baseURL']+'/'+entry['url']
            if not a.managed_manifest(child): raise ValueError('child scope')
            children.append(child)
        return list(dict.fromkeys(children)),[],0
    resources=obj.get('resources')
    if not isinstance(resources,list) or len(resources)>1024: raise ValueError('resources list')
    # New empty manifests are observations only, not proof of a valid install set.
    rows=[]; rejected=0
    for r in resources:
        u=r.get('url'); size=r.get('size'); digest=r.get('sha256')
        if not package_allowed(u) or urlsplit(u).netloc!='app-assets.razer.com': rejected+=1; continue
        if type(size) is not int or not 0<size<=8*1024**3 or not isinstance(digest,str) or not HEX.fullmatch(digest.lower()): raise ValueError('module declaration')
        digest=digest.lower()
        if r.get('integrity')!='sha256-'+a._encode_wire(bytes.fromhex(digest)).decode(): raise ValueError('module integrity declaration')
        rows.append({'url':u,'bytes':size,'sha256':digest,'version':safe_version(r.get('resourceVersion'))})
    return [],rows,rejected


def catalog_entries(body):
    obj=document(body,MAX_CATALOG); a.validate_api(CATALOG,body)
    rows=[]; rejected=0
    for app in obj['data']['items']:
        for r in app['modules']:
            u=r.get('download_url'); raw=r.get('file_size')
            if not package_allowed(u): rejected+=1; continue
            if type(raw) is int: size=raw
            elif isinstance(raw,str) and re.fullmatch(r'[0-9]{1,12}',raw): size=int(raw)
            else: rejected+=1; continue
            if not 0<size<=8*1024**3: rejected+=1; continue
            rows.append({'url':u,'bytes':size,'sha256':None,'version':safe_version(r.get('version') or r.get('resourceVersion'))})
    return [],rows,rejected


def headers(response):
    out={}
    for name in ('ETag','Last-Modified','Content-Type','x-amz-meta-sha256'):
        value=response.getheader(name)
        if value and len(value)<=512 and re.fullmatch(r'[\x20-\x7e]+',value):
            if name=='x-amz-meta-sha256' and not HEX.fullmatch(value.lower()): raise ValueError('vendor digest')
            out[name]=value
    raw=response.getheader('Content-Length')
    if raw is not None:
        if not re.fullmatch(r'[0-9]{1,14}',raw): raise ValueError('content length')
        out['Content-Length']=int(raw)
    return out


def fetch(url,method,deadline):
    if method=='GET' and not (url in CATALOGS or a.managed_manifest(url)): raise ValueError('GET scope')
    if method=='HEAD' and not package_allowed(url): raise ValueError('HEAD scope')
    if method not in ('GET','HEAD'): raise ValueError('method')
    p=urlsplit(url); remaining=deadline-time.monotonic()
    if remaining<=0: raise TimeoutError('pass budget')
    addresses={ipaddress.ip_address(x[4][0]) for x in resolvers.getaddrinfo(p.hostname,443,type=socket.SOCK_STREAM)}
    if not addresses or not all(x.is_global for x in addresses): raise OSError('nonpublic DNS')
    conn=http.client.HTTPSConnection(p.hostname,timeout=min(15,remaining),context=ssl.create_default_context())
    resolvers.pin(conn, addresses)
    try:
        conn.connect()
        if not ipaddress.ip_address(conn.sock.getpeername()[0]).is_global: raise OSError('nonpublic peer')
        conn.request(method,p.path+('?' +p.query if p.query else ''),headers={'Accept-Encoding':'identity','User-Agent':a.USER_AGENT,'Accept':'application/json' if method=='GET' else '*/*'})
        r=farm_maintenance.upstream_response(conn)
        if r.status!=200: return r.status,{},None
        if r.getheader('Set-Cookie') or r.getheader('Content-Encoding','identity').lower()!='identity': raise ValueError('nonpublic or encoded response')
        h=headers(r)
        if method=='HEAD': return 200,h,None
        limit=MAX_CATALOG if url in CATALOGS else MAX_MANIFEST
        if h.get('Content-Type','').split(';',1)[0].strip().lower() not in {'application/json','application/manifest+json'}: raise ValueError('content type')
        if h.get('Content-Length',0)>limit: raise ValueError('body limit')
        chunks=[]; n=0
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0: raise TimeoutError('pass budget')
            if conn.sock: conn.sock.settimeout(min(15,remaining))
            block=data_farm.downloaded(r.read1(min(65536,limit+1-n)),'updates','catalogs')
            if not block: break
            chunks.append(block); n+=len(block)
            if n>limit: raise ValueError('body limit')
        body=b''.join(chunks)
        if 'Content-Length' in h and len(body)!=h['Content-Length']: raise ValueError('truncated body')
        if 'x-amz-meta-sha256' in h and sha(body)!=h['x-amz-meta-sha256'].lower(): raise ValueError('vendor digest mismatch')
        return 200,h,body
    finally: conn.close()


class Inventory:
    def __init__(self):
        self.raw={p:p.read_bytes() for p in (a.PACKAGE_INDEX,a.API_INDEX)}
        self.index={p:document(b,32*1024**2) for p,b in self.raw.items()}
        self.cache={}
    def stable(self): return all(p.read_bytes()==b for p,b in self.raw.items())
    def get(self,url):
        if url in self.cache: return self.cache[url]
        api=url in CATALOGS; index=self.index[a.API_INDEX if api else a.PACKAGE_INDEX]
        r=index.get(url)
        result={'state':'not_indexed'}
        if r is not None:
            result={'state':'invalid_local'}
            try:
                p=a.api_path(url) if api else a.package_path(url)
                if not isinstance(r,dict) or r.get('source')!=url or type(r.get('bytes')) is not int or not HEX.fullmatch(r.get('sha256','')): raise ValueError('index record')
                if not p.is_file() or p.stat().st_size!=r['bytes'] or a.file_digest(p)!=r['sha256']: raise ValueError('local digest')
                h=r.get('original_headers',{})
                result={'state':'verified','bytes':r['bytes'],'sha256':r['sha256'],'etag':h.get('ETag') or r.get('etag'),'last_modified':h.get('Last-Modified')}
                if url in ROOTS and r['bytes']<=MAX_MANIFEST:
                    try: result['latest_version']=safe_version(document(p.read_bytes(),MAX_MANIFEST)['latest']['version'])
                    except (OSError,ValueError,KeyError,TypeError,AttributeError): pass
            except (OSError,ValueError,TypeError,AttributeError): pass
        self.cache[url]=result
        return result


def compare(local,size,digest):
    if local['state']=='not_indexed': return 'new_candidate'
    if local['state']!='verified': return 'local_integrity_unverified'
    if local['bytes']!=size or (digest and local['sha256']!=digest): return 'changed_candidate'
    return 'digest_match' if digest else 'size_match_only'


def head_compare(local,h):
    if local['state']!='verified': return local['state']
    size=h.get('Content-Length'); digest=h.get('x-amz-meta-sha256')
    if size is not None and size!=local['bytes']: return 'changed_metadata'
    if digest: return 'vendor_digest_match' if digest.lower()==local['sha256'] else 'changed_metadata'
    etag=h.get('ETag'); previous=local.get('etag')
    if etag and previous and etag!=previous: return 'changed_metadata'
    if h.get('Last-Modified') and local.get('last_modified') and h['Last-Modified']!=local['last_modified']: return 'changed_metadata'
    if etag and etag==previous and not etag.startswith('W/'): return 'strong_etag_match_only'
    return 'inconclusive_metadata'


def observation_headers(h):
    # No raw header strings retained except standardized dates and digest-shaped values.
    # Hash ETags rather than persist arbitrary origin-provided opaque strings.
    out={k:h[k] for k in ('Content-Length','x-amz-meta-sha256') if k in h}
    if 'ETag' in h: out['etag_sha256']=sha(h['ETag'].encode()); out['etag_weak']=h['ETag'].startswith('W/')
    if 'Last-Modified' in h:
        from email.utils import parsedate_to_datetime
        try: out['last_modified']=parsedate_to_datetime(h['Last-Modified']).isoformat()
        except (ValueError,TypeError,OverflowError): pass
    return out


def inspect(inv,transport=fetch,deadline=None,roots=ROOTS,catalogs=(CATALOG,)):
    deadline=deadline if deadline is not None else time.monotonic()+MAX_SECONDS
    queue=[*catalogs,*roots]; seen=set(); docs=[]; deps={}; conflicts=set(); excluded=0; truncated=False
    while queue and len(seen)<MAX_DOCUMENTS:
        if time.monotonic()>=deadline: truncated=True; break
        url=queue.pop(0)
        if url in seen: continue
        seen.add(url); row={'url':url}
        try:
            status,h,body=transport(url,'GET',deadline); row['http_status']=status
            if status!=200: row['status']='upstream_unavailable'
            else:
                children,entries,rejected=catalog_entries(body) if url in CATALOGS else manifest_entries(url,body)
                excluded+=rejected
                local=inv.get(url); digest=sha(body)
                row.update(status=compare(local,len(body),digest),bytes=len(body),sha256=digest,local_state=local['state'],metadata=observation_headers(h),children=children,declared_dependencies=len(entries),excluded_dependencies=rejected)
                if url in roots and children: row['latest_version']=children[0].rsplit('/manifest-',1)[1].removesuffix('.json')
                if local['state']=='verified':
                    row.update(local_sha256=local['sha256'],local_bytes=local['bytes'],metadata_comparison=head_compare(local,h))
                    if local.get('latest_version'):
                        row['local_latest_version']=local['latest_version']
                        row['latest_version_changed']=row.get('latest_version')!=local['latest_version']
                queue.extend(c for c in children if c not in seen and c not in queue)
                for d in entries:
                    u=d['url']
                    if u not in deps:
                        if len(deps)>=MAX_DEPENDENCIES: truncated=True; continue
                        deps[u]=dict(d,sources=[url],versions=[d['version']] if d['version'] else [])
                    else:
                        old=deps[u]
                        if old['bytes']!=d['bytes'] or (old['sha256'] and d['sha256'] and old['sha256']!=d['sha256']): conflicts.add(u)
                        if not old['sha256']: old['sha256']=d['sha256']
                        if url not in old['sources']:
                            if len(old['sources'])<16: old['sources'].append(url)
                            else: truncated=True
                        if d['version'] and d['version'] not in old['versions']:
                            if len(old['versions'])<16: old['versions'].append(d['version'])
                            else: truncated=True
        except (OSError,ValueError,KeyError,TypeError,AttributeError,RecursionError,http.client.HTTPException) as exc:
            row['status']='inspection_failed'; row['error_type']=type(exc).__name__
        docs.append(row)
    if queue: truncated=True
    rows=[]
    for u,d in sorted(deps.items()):
        # A changed known immutable URL is explicitly surfaced, never accepted as replacement.
        pinned=a.MODULES.get(u)
        if pinned and (pinned[0]!=d['bytes'] or (d['sha256'] and pinned[1]!=d['sha256'])): conflicts.add(u)
        if time.monotonic()>=deadline:
            truncated=True; local={'state':'not_checked'}
        else: local=inv.get(u)
        result='conflicting_declaration' if u in conflicts else 'not_checked' if local['state']=='not_checked' else compare(local,d['bytes'],d['sha256'])
        d.update(status=result,local_state=local['state'])
        if local['state']=='verified': d.update(local_sha256=local['sha256'],local_bytes=local['bytes'])
        rows.append(d)
    # New and changed candidates first, then remaining metadata-only checks.
    head_count=0
    for d in sorted(rows,key=lambda r:(r['status'] not in {'new_candidate','changed_candidate'},r['url'])):
        if d['status']=='conflicting_declaration': d['head_status']='conflict_not_probed'; continue
        if head_count>=MAX_HEAD or time.monotonic()>=deadline: d['head_status']='not_probed_budget'; continue
        head_count+=1
        try:
            status,h,_=transport(d['url'],'HEAD',deadline); d['head_http_status']=status
            d['head_status']='upstream_unavailable' if status!=200 else head_compare(inv.get(d['url']),h)
            if status==200:
                d['head_metadata']=observation_headers(h)
                vendor=h.get('x-amz-meta-sha256')
                if ('Content-Length' in h and h['Content-Length']!=d['bytes']) or (vendor and d['sha256'] and vendor.lower()!=d['sha256']):
                    d['head_declaration_comparison']='metadata_conflict'
                elif vendor and d['sha256']: d['head_declaration_comparison']='declared_vendor_digest_match'
                elif 'Content-Length' in h: d['head_declaration_comparison']='declared_size_match_only'
                else: d['head_declaration_comparison']='inconclusive'
        except (OSError,ValueError,TypeError,http.client.HTTPException) as exc:
            d['head_status']='inspection_failed'; d['head_error_type']=type(exc).__name__
    stable=inv.stable()
    complete=not truncated and stable and all(r['status'] not in {'upstream_unavailable','inspection_failed'} for r in docs) and excluded==0 and not conflicts
    return {'schema':1,'mode':'read_only_observation','finished_utc':utc(),'inventory_stable':stable,'document_scope_complete':complete,'budget_truncated':truncated,'excluded_declarations':excluded,'documents':docs,'dependencies':rows,'counts':{'documents':dict(Counter(r['status'] for r in docs)),'dependencies':dict(Counter(r['status'] for r in rows)),'head':dict(Counter(r['head_status'] for r in rows))},'limits':{'documents':MAX_DOCUMENTS,'dependencies':MAX_DEPENDENCIES,'head':MAX_HEAD,'seconds_soft':MAX_SECONDS},'head_attempts':head_count,'resources_written':0}


def atomic(path,body):
    fd,tmp=tempfile.mkstemp(prefix='.report-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f: f.write(body); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally: Path(tmp).unlink(missing_ok=True)


def publish(root,report):
    body=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
    if len(body)>MAX_REPORT: raise ValueError('report size limit')
    reserve(root,len(body)*2)
    history=root/'history'; history.mkdir(mode=0o700,exist_ok=True)
    if history.is_symlink(): raise ValueError('history symlink')
    stamp=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    atomic(history/(stamp+'.json'),body); atomic(root/'latest.json',body)
    for p in sorted(history.glob('*.json'))[:-HISTORY]:
        if re.fullmatch(r'\d{8}T\d{12}Z\.json',p.name) and p.is_file() and not p.is_symlink(): p.unlink()


def main():
    root=Path(os.environ.get('MIRROR_DISCOVERY_DIR','/discovery')).resolve()
    if root==a.ROOT or root.is_relative_to(a.ROOT) or a.ROOT.is_relative_to(root): raise ValueError('discovery storage must be separate')
    with exclusive(root/'.discovery.lock'):
        reserve(root); report=inspect(Inventory(),catalogs=CATALOGS); publish(root,report)
    print(json.dumps({k:report[k] for k in ('mode','inventory_stable','document_scope_complete','budget_truncated','excluded_declarations','counts','head_attempts','resources_written')},indent=2))
    return 0 if report['inventory_stable'] else 1

if __name__=='__main__': raise SystemExit(main())
