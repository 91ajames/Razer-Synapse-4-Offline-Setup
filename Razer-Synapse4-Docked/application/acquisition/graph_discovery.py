"""Public resource dependency observation and verification. Never executes downloaded code."""
from tools import resolvers
import data_farm
import farm_maintenance
import collections
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, urljoin
import acquisition as a
import discovery as d
import device_catalog as devices
import usage
from operation import exclusive, reserve

MAX_BODY=2*1024**2
MAX_LOCAL=256
MAX_LIVE=128
MAX_EDGES=24000
MAX_NODES=12000
MAX_DEPTH=5
MAX_SECONDS=300
MAX_REPORT=16*1024**2
HISTORY=10
TEXT={'.html','.js','.mjs','.css','.json','.webmanifest'}
ASSETS=TEXT|{'.gif','.png','.jpg','.jpeg','.webp','.avif','.svg','.ico','.woff','.woff2','.ttf','.wasm','.mp4','.webm','.wav','.map','.txt'}
PRIVATE=re.compile(r'(?i)(?:^|/)(?:api|auth|oauth|account|login|logout|session|token|user|identity|callback|sso|credential|password|secret|deviceid|serial)(?:/|[._-]|$)')
# Fixed public namespaces, not arbitrary new app directories. Existing verified public
# launcher/device routes can also be inspected; never infer opaque launcher IDs.
PREFIXES=tuple(sorted(set(a.STATIC_ROOTS)|set(a.OPTIONAL_ROOTS)|{'/alisha/','/sophie-lite/','/sophie/','/rz-user-profile-menu/','/release-patch-note/','/synapse/introduction-tour/','/synapse/profiles/','/synapse/products/170/','/synapse/products/678/','/synapse/products/769/','/razer-app-resources/synapse/'}))

def allowed(url,known):
    if not isinstance(url,str) or len(url)>1024 or not url.isascii(): return False
    try:
        p=urlsplit(url)
        if p.scheme!='https' or p.query or p.fragment or not re.fullmatch(r'/[A-Za-z0-9_./@+\-]+',p.path): return False
        if any(x in ('','.','..') for x in p.path.strip('/').split('/')) or a.private_device_url(url): return False
        # Narrow independently audited public static filenames only. Retain all
        # other privacy and suffix restrictions (including other EOT and user paths).
        if url in a.THX_MEDIA_PINS: return True
        if PRIVATE.search(p.path): return False
        if d.package_allowed(url): return True
        if p.netloc=='app-assets.razer.com': return bool(a.optional_metadata(url))
        if p.netloc!='apps.razer.com': return False
        if a.observed_ui_scope(p.path) and not a.observed_ui_path_allowed(p.path): return False
        if p.path.startswith('/hapticfolders/') and p.path.endswith('.zip'):
            return url in known and bool(re.fullmatch(r'/hapticfolders/hapticFolders-v[0-9.]+\.zip',p.path))
        if p.path.startswith(('/guest/','/app-launcher/')): return url in known
        return (url in known or p.path.startswith(PREFIXES) or (p.path.startswith(('/synapse/products/','/synapse/lighting-engine/manifest/DeviceManifest_')) and devices.path_allowed(p.path))) and (p.path.endswith('/') or Path(p.path).suffix.lower() in ASSETS)
    except (ValueError,TypeError): return False

def resolve(source,ref,known):
    if not isinstance(ref,str) or not ref or len(ref)>1024 or not ref.isascii() or any(c in ref for c in ('\\','%','?','#','\n','\r','\t')) or ref.startswith('//'): return None
    try:
        p=urlsplit(ref)
        if p.scheme and p.scheme!='https': return None
        if any(x=='..' for x in p.path.split('/')): return None
        u=urljoin(source,ref)
        return u if allowed(u,known) else None
    except ValueError: return None

def text_url(url):
    p=urlsplit(url); return p.path.endswith('/') or Path(p.path).suffix.lower() in TEXT

def seed_urls(known):
    def rank(u):
        p=urlsplit(u).path
        if p.endswith('/installer-manifest.json') or a.optional_metadata(u) or u==a.SHARED_INDEX: return 0
        if p.endswith(('/sw.js','/service-worker.js')) or '/precache-manifest.' in p: return 1
        if p.endswith('/'): return 2
        return 3
    return sorted((u for u in known if allowed(u,known) and (rank(u)<3 or u==a.HAPTIC_INDEX or u.endswith('/synapseAssets.json'))),key=lambda u:(rank(u),u))

class HTMLRefs(HTMLParser):
    def __init__(self): super().__init__(convert_charrefs=True); self.refs=[]; self.base=False
    def handle_starttag(self,tag,attrs):
        x=dict(attrs)
        if tag=='base': self.base=True
        if tag in {'script','img','source','audio','video','track'} and x.get('src'): self.refs.append((x['src'],'html_asset',None,None,None))
        if tag=='link' and set((x.get('rel') or '').lower().split()) & {'stylesheet','icon','manifest','preload','modulepreload','apple-touch-icon'} and x.get('href'): self.refs.append((x['href'],'html_link',None,None,None))
        if tag=='video' and x.get('poster'): self.refs.append((x['poster'],'html_asset',None,None,None))

def extract(url,body):
    """Literal declarations only. Regex-derived JS references remain candidates."""
    text=body.decode('utf-8-sig',errors='strict'); p=urlsplit(url).path; refs=[]
    def add(ref,kind,rev=None,size=None,digest=None):
        if isinstance(ref,str): refs.append((ref,kind,rev if isinstance(rev,str) and re.fullmatch(r'[0-9a-fA-F]{1,128}',rev) else None,size if type(size)is int and 0<size<=8*1024**3 else None,digest.lower() if isinstance(digest,str) and d.HEX.fullmatch(digest.lower()) else None))
    if p.endswith('/') or p.endswith('.html'):
        h=HTMLRefs(); h.feed(text); h.close()
        if h.base: raise ValueError('HTML base requires review')
        refs.extend(h.refs)
    elif p.endswith(('.json','.webmanifest')):
        obj=json.loads(text,object_pairs_hook=d.unique_pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
        # No arbitrary recursive string scraping: only explicit schema fields.
        if isinstance(obj,list):
            for row in obj:
                if isinstance(row,dict):
                    add(row.get('url'),'json_resource',row.get('revision'),row.get('size'),row.get('sha256'))
                    if row.get('type')=='module': add(row.get('manifestURL'),'module_manifest')
                elif url.endswith('/synapseAssets.json'): add(row,'shared_asset')
        elif isinstance(obj,dict):
            if p.endswith('/installer-manifest.json'):
                base=obj.get('baseURL'); latest=obj.get('latest'); archive=obj.get('archive',[])
                if not isinstance(base,str) or not isinstance(latest,dict) or not isinstance(archive,list): raise ValueError('parent schema')
                for row in [latest,*archive]:
                    if not isinstance(row,dict) or not d.safe_version(row.get('version')) or row.get('url')!='manifest-'+row['version']+'.json': raise ValueError('version declaration')
                    add('/'+base.strip('/')+'/'+row['url'],'version_manifest')
            for field in ('resources','dependencies','icons'):
                for row in obj.get(field,[]) if isinstance(obj.get(field,[]),list) else []:
                    if isinstance(row,dict): add(row.get('url') or (row.get('src') if field=='icons' else None),'json_'+field,row.get('revision'),row.get('size'),row.get('sha256'))
            if a.optional_metadata(url): add('https://apps.razer.com'+obj['path'],'module_entry') if isinstance(obj.get('path'),str) and obj['path'].startswith('/') else None
            if url==a.HAPTIC_INDEX: add(obj.get('file'),'haptic_archive',digest=obj.get('sha256'))
        else: raise ValueError('JSON shape')
    elif p.endswith('.css'):
        for m in re.finditer(r'''url\(\s*(?:"([^"]+)"|'([^']+)'|([^\s)]+))\s*\)''',text,re.I): add(next(x for x in m.groups() if x is not None),'css_url')
        for m in re.finditer(r'''@import\s+['"]([^'"]+)['"]''',text): add(m[1],'css_import')
    elif p.endswith(('.js','.mjs')):
        for m in re.finditer(r'\{[^{}]{1,2048}\}',text):
            item=m[0]; u=re.search(r'''(?:^|[,\{])\s*['"]?url['"]?\s*:\s*(['"])([^'"\\]+)\1''',item); r=re.search(r'''(?:^|[,\{])\s*['"]?revision['"]?\s*:\s*(?:(['"])([^'"\\]+)\1|null)''',item)
            if u and r: add(u[2],'js_precache_literal',r[2])
        for m in re.finditer(r'\bimportScripts\s*\(([^()]{1,4096})\)',text):
            if re.fullmatch(r'''\s*['"][^'"\\]+['"](?:\s*,\s*['"][^'"\\]+['"])*\s*''',m[1]):
                for s in re.finditer(r'''['"]([^'"\\]+)['"]''',m[1]): add(s[1],'js_worker_import_literal')
        for m in re.finditer(r'''\b(?:import\s*(?:\(\s*|(?=["']))|from\s+)['"]([^'"\\]+)['"]''',text):
            if m[1].startswith(('./','/','https://')): add(m[1],'js_import_literal')
    return refs

class Inventory:
    def __init__(self):
        self.path=a.PACKAGE_INDEX; self.raw=self.path.read_bytes(); self.index=d.document(self.raw,32*1024**2)
    def stable(self): return self.path.read_bytes()==self.raw
    def body(self,url):
        r=self.index.get(url)
        if r is None: return 'not_indexed',None
        try:
            if r.get('source')!=url or type(r.get('bytes')) is not int or not d.HEX.fullmatch(r.get('sha256','')): raise ValueError('record')
            if r['bytes']>MAX_BODY: return 'local_body_limit',None
            if urlsplit(url).netloc==a.APP_HOST:
                # Same storage identity as acquisition.package_path for runtime URLs.
                root=a.RESOURCE_ROOT.resolve()/a.APP_HOST
                p=root/(hashlib.sha256(url.encode()).hexdigest()+'.resource')
                if p.is_symlink() or not p.resolve().is_relative_to(root): raise ValueError('path')
            else: p=a.package_path(url)
            if not p.is_file() or p.stat().st_size!=r['bytes']: raise ValueError('size')
            with p.open('rb') as f: body=f.read(MAX_BODY+1)
            if len(body)!=r['bytes'] or d.sha(body)!=r['sha256']: raise ValueError('digest')
            return 'verified',body
        except (ValueError,OSError,TypeError,AttributeError): return 'local_integrity_unverified',None

def fetch(url,known,deadline,*,if_none_match=None,observation=None):
    if not allowed(url,known) or not text_url(url): raise ValueError('GET scope')
    from recovery import strong_etag
    headers={'Accept-Encoding':'identity','User-Agent':a.USER_AGENT,'Accept':'*/*'}
    if if_none_match is not None:
        if not strong_etag(if_none_match):raise ValueError('conditional graph validator')
        headers['If-None-Match']=if_none_match
    p=urlsplit(url); remaining=deadline-time.monotonic()
    if remaining<=0: raise TimeoutError('budget')
    addresses={ipaddress.ip_address(x[4][0]) for x in resolvers.getaddrinfo(p.hostname,443,type=socket.SOCK_STREAM)}
    if not addresses or not all(x.is_global for x in addresses): raise OSError('nonpublic DNS')
    c=http.client.HTTPSConnection(p.hostname,timeout=min(12,remaining),context=ssl.create_default_context())
    resolvers.pin(c, addresses)
    try:
        c.connect()
        if not ipaddress.ip_address(c.sock.getpeername()[0]).is_global: raise OSError('nonpublic peer')
        c.request('GET',p.path,headers=headers)
        r=farm_maintenance.upstream_response(c)
        if r.status==304 and if_none_match:
            if r.getheader('Set-Cookie') or r.getheader('Content-Encoding','identity').lower()!='identity' or r.getheader('ETag',if_none_match)!=if_none_match:raise ValueError('conditional response')
            return 304,None
        if r.status!=200: return r.status,None
        if r.getheader('Set-Cookie') or r.getheader('Content-Encoding','identity').lower()!='identity': raise ValueError('response privacy/encoding')
        h=d.headers(r); mime=h.get('Content-Type','').split(';')[0].lower().strip(); path=p.path
        allowed_mime=({'text/html'} if path.endswith(('/','.html')) else {'text/css'} if path.endswith('.css') else {'application/json','application/manifest+json'} if path.endswith(('.json','.webmanifest')) else {'text/javascript','application/javascript','application/x-javascript'})
        if mime not in allowed_mime or h.get('Content-Length',0)>MAX_BODY: raise ValueError('response type/size')
        chunks=[]; n=0
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0: raise TimeoutError('budget')
            if c.sock: c.sock.settimeout(min(12,remaining))
            b=data_farm.downloaded(r.read1(min(65536,MAX_BODY+1-n)),'updates','discovery')
            if not b: break
            n+=len(b)
            if n>MAX_BODY: raise ValueError('body limit')
            chunks.append(b)
        body=b''.join(chunks)
        if h.get('Content-Length',n)!=n or not n or ('x-amz-meta-sha256' in h and d.sha(body)!=h['x-amz-meta-sha256'].lower()): raise ValueError('response integrity')
        if observation is not None:observation.update(h)
        return 200,body
    finally: c.close()

def inspect(inv,transport=fetch,live=True,roots=None,max_documents=None,compared=None):
    known=set(inv.index); roots=seed_urls(known) if roots is None else sorted(set(roots)); queue=collections.deque((u,0) for u in roots if allowed(u,known) and text_url(u)); queued={u for u,_ in queue}; nodes={u:{'url':u,'indexed':u in known} for u in queued}; edges={}; documents=[]; rejected=0; truncated=set(); attempts=0; deadline=time.monotonic()+MAX_SECONDS
    def record(source,body,origin,depth):
        nonlocal rejected
        for ref,kind,rev,size,digest in extract(source,body):
            target=resolve(source,ref,known)
            if target is None: rejected+=1; continue
            key=(source,target,kind,rev,size,digest)
            if key not in edges and len(edges)>=MAX_EDGES: truncated.add('edges'); break
            if target not in nodes and len(nodes)>=MAX_NODES: truncated.add('nodes'); continue
            nodes.setdefault(target,{'url':target,'indexed':target in known})
            row=edges.setdefault(key,{'source':source,'target':target,'kind':kind,'revision':rev,'declared_bytes':size,'declared_sha256':digest,'origins':[]})
            if origin not in row['origins']: row['origins'].append(origin)
            if text_url(target) and target not in queued:
                if depth>=MAX_DEPTH: truncated.add('depth')
                else: queue.append((target,depth+1)); queued.add(target)
    while queue and len(documents)<(MAX_LOCAL if max_documents is None else max_documents):
        if time.monotonic()>=deadline: truncated.add('time'); break
        url,depth=queue.popleft(); state,body=inv.body(url); row={'url':url,'depth':depth,'local_status':state,'upstream_status':'not_requested'}
        if body is not None:
            row['local_sha256']=d.sha(body)
            try: record(url,body,'verified_local',depth)
            except (ValueError,TypeError,AttributeError,RecursionError): row['local_parse_failed']=True
        # Only established indexed URLs are fetched. New targets are observations,
        # not automatic network or staging authorization.
        if live and url in known and usage.wanted(url):
            if (body is not None and state=='verified' and compared and
                    compared.get(url)=={'sha256':row['local_sha256'],'bytes':len(body)}):
                row.update(upstream_sha256=row['local_sha256'],upstream_bytes=len(body),upstream_status='digest_match',verified_this_cycle=True)
                try:record(url,body,'upstream_observed',depth)
                except (ValueError,TypeError,AttributeError,RecursionError):row['upstream_status']='inspection_failed'
            elif attempts>=MAX_LIVE: truncated.add('live_requests'); row['upstream_status']='not_probed_budget'
            else:
                attempts+=1
                try:
                    status,remote=transport(url,known,deadline); row['http_status']=status
                    if status==304 and body is not None and remote==body:
                        row.update(upstream_sha256=d.sha(body),upstream_bytes=len(body),upstream_status='digest_match',conditional_reuse=True)
                        record(url,body,'upstream_observed',depth)
                    elif status!=200: row['upstream_status']='upstream_unavailable'
                    else:
                        row['upstream_sha256']=d.sha(remote); row['upstream_bytes']=len(remote)
                        row['upstream_status']='digest_match' if body is not None and remote==body else 'changed_candidate' if body is not None else 'local_unverified'
                        record(url,remote,'upstream_observed',depth)
                except (OSError,ValueError,TypeError,AttributeError,RecursionError,http.client.HTTPException): row['upstream_status']='inspection_failed'
        documents.append(row)
    if queue: truncated.add('document_limit')
    # Assess declared conflicts without assuming that an indexed binary was rehashed.
    by_target=collections.defaultdict(list)
    for e in edges.values(): by_target[e['target']].append(e)
    for u,node in nodes.items():
        es=by_target[u]; sizes={e['declared_bytes'] for e in es if e['declared_bytes'] is not None}; digests={e['declared_sha256'] for e in es if e['declared_sha256']}; revs={e['revision'] for e in es if e['revision']}; local=inv.index.get(u,{})
        node.update(revisions=sorted(revs),status='conflicting_declaration' if len(sizes)>1 or len(digests)>1 else 'new_candidate' if u not in known else 'declared_change_candidate' if (sizes and local.get('bytes') not in sizes) or (digests and local.get('sha256') not in digests) else 'indexed_reference')
    stable=inv.stable()
    return {'schema':1,'mode':'dependency_graph_observation','finished_utc':d.utc(),'inventory_stable':stable,'resources_written':0,'production_activation':False,'seed_count':len(roots),'live_attempts':attempts,'excluded_references':rejected,'limits_reached':sorted(truncated),'documents':documents,'nodes':sorted(nodes.values(),key=lambda n:n['url']),'edges':sorted(edges.values(),key=lambda e:(e['source'],e['target'],e['kind'],e['revision'] or '',e['declared_bytes'] or 0,e['declared_sha256'] or '')),'counts':{'local':dict(collections.Counter(x['local_status'] for x in documents)),'upstream':dict(collections.Counter(x['upstream_status'] for x in documents)),'nodes':dict(collections.Counter(x['status'] for x in nodes.values())),'edges':dict(collections.Counter(x['kind'] for x in edges.values()))}}

def main():
    import argparse
    p=argparse.ArgumentParser(); p.add_argument('--local-only',action='store_true'); p.add_argument('--console-report',action='store_true'); args=p.parse_args()
    root=Path('/graph');
    with exclusive(root/'.graph.lock'):
        reserve(root)
        if args.local_only:report=inspect(Inventory(),live=False)
        else:
            import os,orchestrator
            inv=Inventory()
            report=orchestrator.conditional_graph(inv,root/'validators.json',inv.index)
            stamp=os.getenv(farm_maintenance.ENV)
            if stamp:report['maintenance_pass']=stamp
        if not report['inventory_stable']: raise SystemExit('inventory changed; no publication')
        body=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
        if len(body)>MAX_REPORT: raise ValueError('graph report size')
        reserve(root,len(body)*2); history=root/'history'; history.mkdir(mode=0o700,exist_ok=True)
        if history.is_symlink(): raise ValueError('history symlink')
        stamp=d.dt.datetime.now(d.dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'); d.atomic(history/(stamp+'.json'),body); d.atomic(root/'latest.json',body)
        for old in sorted(history.glob('*.json'))[:-HISTORY]:
            if re.fullmatch(r'\d{8}T\d{12}Z\.json',old.name) and old.is_file() and not old.is_symlink(): old.unlink()
    summary={k:v for k,v in report.items() if k not in ('documents','nodes','edges')}
    if args.console_report:
        from log_display import report_record
        report_record('DISCOVERY',summary)
    else: print(json.dumps(summary,indent=2))
if __name__=='__main__': main()
