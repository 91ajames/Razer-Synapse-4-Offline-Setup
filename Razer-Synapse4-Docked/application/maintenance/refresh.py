"""Isolated verified generations; never writes the production mirror."""
from tools import resolvers
import data_farm
import farm_maintenance
import argparse
import hashlib
import http.client
import ipaddress
import json
import os
import socket
import ssl
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit
import acquisition as a
import discovery as d
from operation import exclusive, reserve, graceful_signals, sync_directory as syncdir

MAX_OBJECT=1024**3
MAX_STORE=4*1024**3
MAX_TRANSFER=2*1024**3
MAX_GENERATIONS=1000
MAX_SECONDS=600
MAX_CATALOG=8*1024**2


def encode(obj): return (json.dumps(obj,sort_keys=True,indent=2)+'\n').encode()
def digest_file(path):
    h=hashlib.sha256(); n=0
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): h.update(block); n+=len(block)
    return {'bytes':n,'sha256':h.hexdigest()}
def regular(path): return path.is_file() and not path.is_symlink()
def ensure_dir(p):
    p.mkdir(mode=0o700,exist_ok=True)
    if p.is_symlink() or not p.is_dir(): raise ValueError('unsafe directory')

def read_json(p,limit=MAX_CATALOG):
    if not regular(p) or p.stat().st_size>limit: raise ValueError('unsafe metadata')
    return d.document(p.read_bytes(),limit)

def atomic(p,body):
    d.atomic(p,body); syncdir(p.parent)


def stream_package(url,size,digest,deadline):
    """Bounded HTTPS GET, no redirects, credentials or private destinations."""
    if not d.package_allowed(url) or not 0<size<=MAX_OBJECT or not d.HEX.fullmatch(digest): raise ValueError('package scope')
    p=urlsplit(url); remaining=deadline-time.monotonic()
    if remaining<=0: raise TimeoutError('transfer budget')
    addresses={ipaddress.ip_address(x[4][0]) for x in resolvers.getaddrinfo(p.hostname,443,type=socket.SOCK_STREAM)}
    if not addresses or not all(x.is_global for x in addresses): raise OSError('nonpublic DNS')
    c=http.client.HTTPSConnection(p.hostname,timeout=min(15,remaining),context=ssl.create_default_context())
    resolvers.pin(c, addresses)
    try:
        c.connect()
        if not ipaddress.ip_address(c.sock.getpeername()[0]).is_global: raise OSError('nonpublic peer')
        c.request('GET',p.path,headers={'Accept-Encoding':'identity','User-Agent':a.USER_AGENT,'Accept':'*/*'})
        r=farm_maintenance.upstream_response(c)
        if r.status!=200 or r.getheader('Set-Cookie') or r.getheader('Content-Encoding','identity').lower()!='identity': raise ValueError('package response')
        h=d.headers(r)
        if h.get('Content-Length',size)!=size or h.get('x-amz-meta-sha256',digest).lower()!=digest: raise ValueError('package metadata conflict')
        n=0
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0: raise TimeoutError('transfer budget')
            if c.sock: c.sock.settimeout(min(15,remaining))
            b=data_farm.downloaded(r.read1(min(1024*1024,size+1-n)),'updates','packages')
            if not b: break
            n+=len(b)
            if n>size: raise ValueError('oversized package')
            yield b
    finally: c.close()


class Store:
    def __init__(self,root):
        self.root=root
        if root.is_symlink() or not root.is_dir(): raise ValueError('unsafe store')
        self.objects=root/'objects'; self.generations=root/'generations'; self.tmp=root/'staging'
        for p in (self.objects,self.generations,self.tmp): ensure_dir(p)
        # Only abandoned, unpublished temporary files are removed, under exclusive lock.
        for p in self.tmp.iterdir():
            if regular(p) and p.name.startswith('incoming-'): p.unlink()
            else: raise ValueError('unexpected staging entry')
        self.added=0; self.reused=0
    def capacity(self,extra):
        used=0
        for p in self.root.rglob('*'):
            if p.is_symlink(): raise ValueError('store symlink')
            if p.is_file(): used+=p.stat().st_size
            elif not p.is_dir(): raise ValueError('unexpected store entry')
        if used+extra>MAX_STORE: raise ValueError('store capacity')
        reserve(self.root,extra)
    def check(self,ref):
        if type(ref.get('bytes')) is not int or not 0<ref['bytes']<=MAX_OBJECT or not d.HEX.fullmatch(ref.get('sha256','')): raise ValueError('object reference')
        p=self.objects/ref['sha256']
        if not regular(p) or p.stat().st_size!=ref['bytes'] or digest_file(p)!=ref: raise ValueError('object integrity')
        return p
    def put(self,ref,blocks):
        if type(ref.get('bytes')) is not int or not 0<ref['bytes']<=MAX_OBJECT or not d.HEX.fullmatch(ref.get('sha256','')): raise ValueError('object declaration')
        p=self.objects/ref['sha256']
        if p.exists() or p.is_symlink(): self.check(ref); self.reused+=1; return ref
        self.capacity(ref['bytes'])
        fd,name=tempfile.mkstemp(prefix='incoming-',dir=self.tmp); tmp=Path(name)
        h=hashlib.sha256(); n=0
        try:
            with os.fdopen(fd,'wb') as f:
                for b in blocks:
                    n+=len(b)
                    if n>ref['bytes']: raise ValueError('object size')
                    h.update(b); f.write(b)
                if n!=ref['bytes'] or h.hexdigest()!=ref['sha256']: raise ValueError('object verification')
                f.flush(); os.fsync(f.fileno())
            os.replace(tmp,p); syncdir(self.objects); syncdir(self.tmp); self.added+=1
        finally: tmp.unlink(missing_ok=True)
        return ref
    def generation(self,gid):
        if not isinstance(gid,str) or not d.HEX.fullmatch(gid): raise ValueError('generation id')
        p=self.generations/(gid+'.json'); obj=read_json(p)
        if d.sha(p.read_bytes())!=gid or obj.get('schema')!=1 or obj.get('mode')!='isolated_staging': raise ValueError('generation digest')
        for row in obj['entries']:
            for field in ('object','previous_object'):
                if row.get(field): self.check(row[field])
        return obj
    def current(self):
        p=self.root/'current.json'
        if not p.exists() and not p.is_symlink(): return None
        obj=read_json(p,4096); gid=obj['generation']; self.generation(gid); return gid
    def activate(self,gid,stable=lambda:True):
        obj=self.generation(gid)
        for e in obj['entries']:
            if 'local_reference' in e and digest_file(local_path(e['url']))!=e['local_reference']:
                raise ValueError('local reference no longer matches')
        self.capacity(4096)
        if not stable(): raise ValueError('inventory changed')
        atomic(self.root/'current.json',encode({'generation':gid}))
    def publish(self,obj,stable=lambda:True):
        body=encode(obj)
        if len(body)>MAX_CATALOG: raise ValueError('generation size')
        gid=d.sha(body); p=self.generations/(gid+'.json')
        if p.exists() or p.is_symlink(): self.generation(gid)
        else:
            if len(list(self.generations.glob('*.json')))>=MAX_GENERATIONS: raise ValueError('generation capacity')
            self.capacity(len(body)+4096); atomic(p,body)
        self.activate(gid,stable); return gid


def reference(row,prefix=''):
    return {'bytes':row[prefix+'bytes'],'sha256':row[prefix+'sha256']}
def local_path(url): return a.api_path(url) if url in d.CATALOGS else a.package_path(url)
def file_blocks(p):
    if not regular(p): raise ValueError('local source')
    with p.open('rb') as f:
        yield from iter(lambda:f.read(1024*1024),b'')

def reconcile(report,fresh):
    # Freshly parsed declaration graph and HEAD evidence must reproduce the approved observation.
    if {k:v for k,v in report.items() if k!='finished_utc'}!={k:v for k,v in fresh.items() if k!='finished_utc'}: raise ValueError('stale discovery report')
    if report.get('schema')!=1 or report.get('mode')!='read_only_observation' or not report['inventory_stable'] or not report['document_scope_complete'] or report['budget_truncated'] or report['excluded_declarations'] or report['resources_written']!=0: raise ValueError('incomplete discovery')
    if any(r['status'] not in ('digest_match','new_candidate','changed_candidate') for r in report['documents']): raise ValueError('unverified document')
    if any(r['status'] not in ('digest_match','size_match_only','new_candidate','changed_candidate') or r.get('head_http_status')!=200 or r.get('head_declaration_comparison')=='metadata_conflict' or r['head_status'] in ('inspection_failed','upstream_unavailable','not_probed_budget') for r in report['dependencies']): raise ValueError('unverified dependency')


def stage(store,report,inv,transport=d.fetch,download=stream_package,roots=d.ROOTS,catalogs=(d.CATALOG,)):
    previous=store.current(); bodies={}; retained=0; deadline=time.monotonic()+MAX_SECONDS
    # current() already verifies the prior generation and all its archived objects.
    prior_entries={}
    if previous:
        path=store.generations/(previous+'.json')
        if not regular(path) or path.stat().st_size>MAX_CATALOG:raise ValueError('prior generation metadata')
        raw=path.read_bytes()
        if d.sha(raw)!=previous:raise ValueError('prior generation digest')
        prior_entries={e['url']:e.get('object',e.get('local_reference')) for e in d.document(raw,MAX_CATALOG)['entries']}
    def capture(url,method,until):
        nonlocal retained
        status,h,b=transport(url,method,until)
        if method=='GET' and status==200:
            retained+=len(b)
            if retained>64*1024**2: raise ValueError('document memory budget')
            bodies[url]=b
        return status,h,b
    fresh=d.inspect(inv,capture,deadline=min(deadline,time.monotonic()+d.MAX_SECONDS),roots=roots,catalogs=catalogs)
    reconcile(report,fresh)
    plans=[]; total=0
    for r in fresh['dependencies']:
        changed=r['status'] in ('new_candidate','changed_candidate') or r['head_status']=='changed_metadata'
        if not changed: continue
        vendor=r.get('head_metadata',{}).get('x-amz-meta-sha256')
        expected=r['sha256'] or (vendor.lower() if vendor else None)
        if not expected: raise ValueError('changed dependency lacks digest')
        if r['bytes']>MAX_OBJECT: raise ValueError('package size limit')
        if vendor and vendor.lower()!=expected: raise ValueError('conflicting vendor digest')
        total+=r['bytes']; plans.append((r,{'bytes':r['bytes'],'sha256':expected}))
    if total>MAX_TRANSFER: raise ValueError('transfer byte budget')
    entries=[]
    def archive_previous(r,entry):
        if r['local_state']=='verified' and r['local_sha256']!=entry['object']['sha256']:
            ref=reference(r,'local_'); store.put(ref,file_blocks(local_path(r['url']))); entry['previous_object']=ref
    for r in fresh['documents']:
        ref=reference(r); entry={'url':r['url'],'kind':'document','status':r['status'],'object':store.put(ref,(bodies[r['url']],))}
        archive_previous(r,entry); entries.append(entry)
    planned={r['url'] for r,_ in plans}
    for r,ref in plans:
        # Reuse a verified local copy when it has precisely the expected content.
        if r['local_state']=='verified' and r['local_sha256']==ref['sha256']:
            source=file_blocks(local_path(r['url']))
        else: source=download(r['url'],ref['bytes'],ref['sha256'],deadline)
        entry={'url':r['url'],'kind':'package','status':r['status'],'object':store.put(ref,source),'digest_basis':'manifest' if r['sha256'] else 'vendor_metadata'}
        archive_previous(r,entry); entries.append(entry)
    for r in fresh['dependencies']:
        if r['url'] not in planned:
            entries.append({'url':r['url'],'kind':'package','status':r['status'],'local_reference':reference(r,'local_')})
    # Recheck indexes before commit; activate() rehashes external local references.
    if not inv.stable(): raise ValueError('inventory changed')
    obj={'schema':1,'mode':'isolated_staging','entries':sorted(entries,key=lambda e:e['url']),'observation':{k:v for k,v in fresh.items() if k!='finished_utc'}}
    gid=store.publish(obj,inv.stable)
    source_rows={row['url']:row for row in fresh['documents']+fresh['dependencies']}
    changed_urls=[]
    for entry in entries:
        url=entry['url']; current=entry.get('object',entry.get('local_reference'))
        source=source_rows[url]
        baseline=reference(source,'local_') if source.get('local_state')=='verified' else None
        if current!=prior_entries.get(url,baseline):changed_urls.append(url)
    return {'mode':'isolated_staging','generation':gid,'previous_generation':previous,'generation_changed':gid!=previous,'attempted':len(entries),'changed_resources':len(changed_urls),'changed_urls':sorted(changed_urls),'documents_archived':len(fresh['documents']),'package_candidates':len(plans),'unchanged_package_references':len(fresh['dependencies'])-len(plans),'objects_added':store.added,'objects_reused':store.reused,'production_resources_written':0,'production_activation':False}


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('action',choices=('stage','status','rollback'),nargs='?',default='stage'); parser.add_argument('generation',nargs='?'); args=parser.parse_args()
    root=Path(os.environ.get('MIRROR_REFRESH_DIR','/refresh'))
    if root.is_symlink() or not root.is_dir(): raise ValueError('unsafe store root')
    obs=Path(os.environ.get('MIRROR_DISCOVERY_DIR','/discovery'))
    if any(root.resolve()==p or root.resolve().is_relative_to(p) or p.is_relative_to(root.resolve()) for p in (a.ROOT,obs.resolve())): raise ValueError('store separation')
    graceful_signals()
    with exclusive(root/'.refresh.lock'):
        store=Store(root)
        if args.action=='stage': report=read_json(obs/'latest.json',d.MAX_REPORT);result=stage(store,report,d.Inventory(),catalogs=tuple(u for u in d.CATALOGS if any(row['url']==u for row in report['documents'])))
        elif args.action=='rollback':
            if not args.generation: parser.error('generation required')
            store.activate(args.generation); result={'generation':args.generation,'production_activation':False}
        else:
            gid=store.current(); result={'generation':gid,'generations':sorted(p.stem for p in store.generations.glob('*.json')),'objects':len(list(store.objects.iterdir())),'production_activation':False}
        print(json.dumps(result,indent=2))
if __name__=='__main__': main()
