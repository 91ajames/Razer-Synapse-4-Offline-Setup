"""Coordinated inspection, staged refresh and explicit generation activation."""
from tools import resolvers
import argparse,contextlib,fcntl,hashlib,http.client,ipaddress,json,os,re,signal,socket,ssl,sys,time,tempfile
from pathlib import Path
from urllib.parse import urlsplit
import acquisition as a
import discovery as d
import graph_discovery as g
import refresh as r
import activation as act
import dynamic_compatibility as dyn
import scheduler
import usage
import farm_maintenance
from operation import exclusive,reserve,graceful_signals,Busy

CONTROL=act.CONTROL; REFRESH=act.REFRESH
DISCOVERY=Path('/discovery'); GRAPH=Path('/graph')
BATCH=128
CANDIDATES={
 'https://apps.razer.com/alisha/workers/compiled-background-worker.js.map':'historical_source_map',
 'https://apps.razer.com/sophie/precache-manifest.fd1b5258bad2c72fbcd91bee6255bb8a.js':'precache',
 'https://apps.razer.com/synapse/alexa/':'navigation',
 'https://apps.razer.com/synapse/macro/':'navigation',
 'https://apps.razer.com/synapse/audio-visualizer/manifests/manifest-1.0.0.json':'optional_manifest',
 'https://apps.razer.com/synapse/chroma-connect/manifests/manifest-1.0.0.json':'optional_manifest'}

def saved(path,default,limit=r.MAX_CATALOG):
    if not path.exists() and not path.is_symlink(): return default
    return r.read_json(path,limit)

def queue(inv,control):
    known=set(inv.index); seeds=g.seed_urls(known)
    universe=usage.select(seeds+sorted(u for u in known-set(seeds) if g.allowed(u,known) and g.text_url(u)))
    state=saved(control/'coverage.json',{'schema':1,'sweep':1,'attempted':[]})
    if state['schema']!=1 or type(state['sweep']) is not int or not isinstance(state['attempted'],list) or not all(isinstance(x,str) for x in state['attempted']): raise ValueError('coverage schema')
    done=set(state['attempted']) & set(universe)
    if universe and len(done)==len(universe): state['sweep']+=1; done=set()
    return universe,done,state['sweep']

def matches(report):
    return {row['url']:{'bytes':row['upstream_bytes'],'sha256':row['upstream_sha256']}
            for row in report.get('documents',()) if row.get('upstream_status')=='digest_match'}


def current_matches(report):
    stamp=os.getenv(farm_maintenance.ENV)
    return matches(report) if stamp and report.get('maintenance_pass')==stamp and report.get('inventory_stable') else {}


def conditional_graph(inv,path,universe,**options):
    from recovery import strong_etag
    validators=review_validators(path,universe)
    def transport(url,known,deadline):
        _,body=inv.body(url)
        reference={'bytes':len(body),'sha256':d.sha(body)} if body is not None else None
        prior=validators.get(url,{});tag=prior.get('etag') if reference is not None and prior.get('object')==reference else None
        observation={};status,remote=g.fetch(url,known,deadline,if_none_match=tag,observation=observation)
        if status==304 and tag is not None:return status,body
        validators.pop(url,None)
        if status==200 and reference is not None and remote==body:
            farm_maintenance.add('unchanged_bytes',len(body))
            remember_validator(validators,url,strong_etag(observation.get('ETag')),reference)
        return status,remote
    report=g.inspect(inv,transport=transport,**options)
    if report['inventory_stable']:r.atomic(path,r.encode({'validators':validators}))
    return report


def rotate(inv,control,transport=None):
    universe,done,sweep=queue(inv,control)
    batch=[u for u in universe if u not in done][:BATCH]
    if transport is None:
        prior=current_matches(saved(GRAPH/'latest.json',{},g.MAX_REPORT)) if os.getenv(farm_maintenance.ENV) else {}
        report=conditional_graph(inv,control/'graph_validators.json',universe,roots=batch,max_documents=BATCH,compared=prior)
    else:report=g.inspect(inv,transport=transport,roots=batch,max_documents=BATCH)
    if not report['inventory_stable']: raise ValueError('inventory changed')
    attempted={x['url'] for x in report['documents'] if x['upstream_status'] not in ('not_requested','not_probed_budget')}
    done.update(attempted & set(universe))
    state={'schema':1,'sweep':sweep,'attempted':sorted(done),'universe_count':len(universe),'remaining':len(universe)-len(done),'batch_attempts':report['live_attempts'],'review_scope':'requested' if usage.restricted() else 'full','initial_review':usage.initial_review()}
    body=r.encode(report)
    if len(body)>g.MAX_REPORT: raise ValueError('graph size')
    reserve(control,len(body)*2+2*1024**2)
    history=control/'graph_history'; r.ensure_dir(history)
    stamp=d.dt.datetime.now(d.dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    r.atomic(history/(stamp+'.json'),body); r.atomic(control/'graph_batch.json',body); r.atomic(control/'coverage.json',r.encode(state))
    for old in sorted(history.glob('*.json'))[:-g.HISTORY]:
        if r.regular(old): old.unlink()
    return report,state

def probe(url,deadline):
    # Exactly the six public graph-derived URLs; HEAD only, no redirect following.
    if url not in CANDIDATES: raise ValueError('candidate scope')
    p=urlsplit(url); left=deadline-time.monotonic()
    if left<=0: raise TimeoutError('candidate budget')
    addresses={ipaddress.ip_address(x[4][0]) for x in resolvers.getaddrinfo(p.hostname,443,type=socket.SOCK_STREAM)}
    if not addresses or not all(x.is_global for x in addresses): raise OSError('nonpublic DNS')
    c=http.client.HTTPSConnection(p.hostname,timeout=min(12,left),context=ssl.create_default_context())
    resolvers.pin(c, addresses)
    try:
        c.connect()
        if not ipaddress.ip_address(c.sock.getpeername()[0]).is_global: raise OSError('nonpublic peer')
        c.request('HEAD',p.path,headers={'Accept-Encoding':'identity','User-Agent':a.USER_AGENT})
        response=farm_maintenance.upstream_response(c)
        if response.getheader('Set-Cookie'): raise ValueError('nonpublic response')
        return response.status,d.observation_headers(d.headers(response))
    finally: c.close()

def candidates(inv,report,transport=probe):
    known=set(inv.index); results=[]; deadline=time.monotonic()+90
    for u,kind in sorted(CANDIDATES.items()):
        edges=[e for e in report['edges'] if e['target']==u and 'verified_local' in e['origins']]
        sources=[]
        for e in edges:
            state,body=inv.body(e['source'])
            if state=='verified' and any(g.resolve(e['source'],ref,known)==u and k==e['kind'] for ref,k,*_ in g.extract(e['source'],body)):
                sources.append(e['source'])
        row={'url':u,'kind':kind,'sources':sorted(set(sources)),'authorized_for_publication':False}
        if not sources or not g.allowed(u,known): row['status']='no_verified_provenance'
        elif not usage.wanted(u):row['status']='not_requested'
        else:
            try:
                code,meta=transport(u,deadline); row.update(http_status=code,metadata=meta,status='available_metadata_only' if code==200 else 'redirect_not_followed' if 300<=code<400 else 'unavailable')
            except (OSError,ValueError,http.client.HTTPException): row['status']='inspection_failed'
        results.append(row)
    return results

def save_dynamic(control,root=None):
    root=a.ROOT if root is None else root
    # Only structural validation here; server still checks SHA256 and MD5 on every delivery.
    p=root/dyn.FILENAME
    if not r.regular(p) or p.stat().st_size>dyn.MAX_BYTES: return False
    raw=p.read_bytes()
    try: dyn.decode(raw)
    except (ValueError,TypeError,RecursionError): return False
    reserve(control,len(raw)); r.atomic(control/'dynamic_good.json',raw); return True

def graph_aliases(control,inv,report):
    rules=json.loads(Path(__file__).with_name('compatibility_rules.json').read_bytes())
    path=control/'graph_aliases.json'
    aliases=dyn.decode(path.read_bytes()) if path.exists() else {}
    base_aliases=dyn.decode((a.ROOT/dyn.FILENAME).read_bytes()) if (a.ROOT/dyn.FILENAME).is_file() else {}
    checked={}; known=set(inv.index)
    for e in report['edges']:
        if 'verified_local' not in e['origins'] or not e['revision']: continue
        base=e['target']; url=base+'?__WB_REVISION__='+e['revision']
        if not dyn.split_revision(url) or dyn.is_bundled(url,rules) or url in base_aliases or url in aliases or url in inv.index: continue
        source=e['source']
        if source not in checked:
            source_state,source_body=inv.body(source)
            checked[source]={(g.resolve(source,ref,known),kind,rev) for ref,kind,rev,*_ in g.extract(source,source_body)} if source_state=='verified' else set()
        if (base,e['kind'],e['revision']) not in checked[source]: continue
        state,body=inv.body(base)
        if state=='verified' and hashlib.md5(body,usedforsecurity=False).hexdigest()==e['revision'].lower(): aliases[url]=d.sha(body)
        if len(aliases)>=dyn.MAX_ROWS: break
    raw=r.encode({'schema':1,'aliases':aliases}); dyn.decode(raw); reserve(control,len(raw)); r.atomic(path,raw)
    return len(aliases)

@contextlib.contextmanager
def freeze_acquisition():
    # Linux flock on an existing read-only descriptor coordinates with download.py's writer lock.
    fd=os.open(a.ROOT/'.acquisition.lock',os.O_RDONLY|os.O_NOFOLLOW)
    try:
        try: fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        except BlockingIOError: raise Busy()
        yield
    finally: os.close(fd)

# Static documents use a separate candidate ledger. Existing package generations and
# the live overlay pointer are not changed by a historical revision mismatch.
STATIC_REVIEW_BATCH=8
STATIC_REVIEW_SECONDS=120
STATIC_REVIEW_LIMIT=1000


def static_deferred(root):
    path=root/'static_candidate_report.json'
    if not path.exists() and not path.is_symlink(): return []
    report=r.read_json(path,16*1024**2)
    rows=report.get('deferred_revisions',[])
    if not isinstance(rows,list): raise ValueError('deferred revision schema')
    result=[]
    for row in rows:
        if not isinstance(row,dict) or row.get('reason')!='historical_digest_mismatch': continue
        base=row.get('base'); rev=row.get('revision')
        if not isinstance(base,str) or not isinstance(rev,str) or not re.fullmatch(r'[a-fA-F0-9]{32}',rev): continue
        p=urlsplit(base)
        if p.netloc==a.APP_HOST and g.allowed(base,{base}) and p.path.endswith(('.html','/manifest.json')):
            result.append((base,rev.lower()))
    return sorted(set(result))


def revision_edges(source,body,known):
    return [(target,kind,rev.lower() if rev else None,size,sha)
            for ref,kind,rev,size,sha in g.extract(source,body)
            if (target:=g.resolve(source,ref,known)) is not None]


def review_static(store,inv,control,deferred,transport=g.fetch):
    """Preserve current candidates only when a current known worker declares the new digest.

    The old Workbox selector retains its original meaning. A bounded static candidate
    ledger is not a production generation: dynamic dependencies and coordinated
    application activation still require validation before any live replacement.
    """
    deferred=[(u,rev) for u,rev in deferred if usage.wanted(u)]
    if not deferred: return {'reviewed':0,'staged':0,'outcomes':{}}
    known=set(inv.index); targets={u for u,_ in deferred}
    # Restrict provenance to verified local workers and their literal precache imports.
    workers={}; local_manifests={}; parent={}
    for u in g.seed_urls(known):
        if not u.startswith('https://'+a.APP_HOST+'/'): continue
        p=urlsplit(u).path
        if not (p.endswith(('/sw.js','/service-worker.js')) or re.fullmatch(r'precache-manifest\.[a-fA-F0-9]{8,128}\.js',Path(p).name)): continue
        state,body=inv.body(u)
        if state!='verified': continue
        try: edges=revision_edges(u,body,known)
        except (ValueError,TypeError,AttributeError,RecursionError): continue
        if p.endswith(('/sw.js','/service-worker.js')):
            workers[u]=edges
            for target,kind,*_ in edges:
                if kind=='js_worker_import_literal' and target.startswith(u.rsplit('/',1)[0]+'/'):
                    parent.setdefault(target,set()).add(u)
        else: local_manifests[u]=edges
    origins={u:set() for u in targets}
    for source,edges in {**workers,**local_manifests}.items():
        for target,kind,rev,_,_ in edges:
            if (target,rev) in deferred:
                origins[target].update({source} if source in workers else parent.get(source,set()))
    ledger=store.root/'static_candidates'; r.ensure_dir(ledger)
    state_path=control/'static_review.json'; previous=saved(state_path,{'cursor':''})
    cursor=previous.get('cursor',''); cursor=cursor if isinstance(cursor,str) else ''
    ordered=sorted(targets); ordered=[u for u in ordered if u>cursor]+[u for u in ordered if u<=cursor]
    results={}; deadline=time.monotonic()+STATIC_REVIEW_SECONDS; fresh={};preflight_candidates={}
    def current(u):
        if u not in fresh:
            if time.monotonic()>=deadline: raise TimeoutError('static review budget')
            code,body=transport(u,known,deadline)
            if code!=200 or not body or len(body)>g.MAX_BODY: raise ValueError('current document unavailable')
            fresh[u]=(body,revision_edges(u,body,known))
        return fresh[u]
    for base in ordered[:STATIC_REVIEW_BATCH]:
        if time.monotonic()>=deadline: break
        cursor=base; outcome='no_current_declaration'
        try:
            if not origins[base]: results[base]=outcome; continue
            declarations=[]; source_docs={}; complete=True
            # Every locally evidenced declaring worker must agree; do not resolve a conflict by picking one.
            for worker in sorted(origins[base]):
                if len(source_docs)>=16: raise ValueError('source document limit')
                body,edges=current(worker); source_docs[worker]=body
                documents=[(worker,edges)]
                for target,kind,*_ in edges:
                    if kind=='js_worker_import_literal' and target.startswith(worker.rsplit('/',1)[0]+'/') and re.fullmatch(r'precache-manifest\.[a-fA-F0-9]{8,128}\.js',Path(urlsplit(target).path).name):
                        if len(source_docs)>=16: raise ValueError('source document limit')
                        raw,refs=current(target); source_docs[target]=raw; documents.append((target,refs))
                rows=[(rev,size,sha) for _,refs in documents for target,kind,rev,size,sha in refs
                      if target==base and kind=='js_precache_literal' and rev and re.fullmatch(r'[a-f0-9]{32}',rev)]
                if not rows: complete=False
                declarations.extend(rows)
            if not complete or not declarations: results[base]=outcome; continue
            revisions={row[0] for row in declarations}; sizes={row[1] for row in declarations if row[1] is not None}; hashes={row[2] for row in declarations if row[2] is not None}
            if len(revisions)!=1 or len(sizes)>1 or len(hashes)>1: results[base]='conflicting_current_declarations'; continue
            revision=next(iter(revisions))
            if (base,revision) in deferred: results[base]='historical_declaration_unchanged'; continue
            body,edges=current(base); ref={'bytes':len(body),'sha256':d.sha(body)}
            if hashlib.md5(body,usedforsecurity=False).hexdigest()!=revision or sizes and len(body) not in sizes or hashes and ref['sha256'] not in hashes:
                results[base]='current_digest_mismatch'; continue
            # The same static format/pin rules still apply, even to current candidates.
            a.validate_static_bytes(base,body)
            if base in a.STATIC_KNOWN and a.STATIC_KNOWN[base][0]!=ref['sha256']:
                results[base]='immutable_source_pin'; continue
            old_state,old=inv.body(base)
            if base in known and old_state!='verified': results[base]='local_integrity_unverified'; continue
            if old==body: results[base]='current_bytes_already_preserved'; continue
            dependencies=[]
            for target,kind,rev,size,sha in edges:
                dep_state,dep=inv.body(target)
                ok=dep_state=='verified' and dep is not None and (size is None or len(dep)==size) and (sha is None or d.sha(dep)==sha) and (rev is None or len(rev)==32 and hashlib.md5(dep,usedforsecurity=False).hexdigest()==rev)
                dependencies.append({'url':target,'state':'verified_local' if ok else 'unresolved'})
            excluded=len(g.extract(base,body))-len(edges)
            if not inv.stable(): raise ValueError('inventory changed')
            row={'schema':1,'mode':'static_revision_candidate','base':base,'revision':revision,'object':ref,
                 'historical_revisions':sorted(rev for u,rev in deferred if u==base),
                 'source_documents':[{'url':u,'object':{'bytes':len(raw),'sha256':d.sha(raw)}} for u,raw in sorted(source_docs.items())],
                 'previous_object':{'bytes':len(old),'sha256':d.sha(old)} if old is not None else None,
                 'dependencies':dependencies,'excluded_references':excluded,'production_activation':False}
            encoded=r.encode(row); file=ledger/(d.sha(encoded)+'.json')
            if len(encoded)>r.MAX_CATALOG: raise ValueError('candidate size')
            if not file.exists() and len(list(ledger.glob('*.json')))>=STATIC_REVIEW_LIMIT: results[base]='candidate_capacity'; continue
            reused=file.exists() or file.is_symlink()
            if reused:
                if not r.regular(file) or file.read_bytes()!=encoded: raise ValueError('candidate integrity')
            store.put(ref,(body,))
            for source in row['source_documents']: store.put(source['object'],(source_docs[source['url']],))
            if old is not None: store.put(row['previous_object'],(old,))
            if not inv.stable(): raise ValueError('inventory changed')
            if not reused: store.capacity(len(encoded)); r.atomic(file,encoded)
            outcome='candidate_reused' if reused else 'staged_for_dependency_review'
            preflight_candidates[base]=ref
            preflight_candidates.update({source['url']:source['object'] for source in row['source_documents']})
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,http.client.HTTPException): outcome='validation_deferred'
        results[base]=outcome
    result={'reviewed':len(results),'staged':sum(v=='staged_for_dependency_review' for v in results.values()),'outcomes':results,'cursor':cursor}
    if preflight_candidates and transport is g.fetch:
        result['declared_dependency_review'],refs=stage_declared_dependencies(store,inv,preflight_candidates)
        result['dependency_preflight']=dependency_preflight(store,inv,refs,time.monotonic()+DEPENDENCY_AUDIT_SECONDS,root_urls=preflight_candidates)
    r.atomic(state_path,r.encode(result)); return result


# Independent visual updates rotate separately from the text dependency graph.
VISUAL_BATCH=8
VISUAL_SECONDS=90


def fetch_update(url,deadline,*,catalog=False,etag=None,observation=None,reference=None):
    from recovery import fetch
    mode='visual_png' if catalog else 'api_review' if act.api_candidate_scope(url) else 'asset_review'
    with tempfile.TemporaryDirectory(prefix='resource-review-') as td:
        path=Path(td)/'resource'
        status,record=fetch(url,{'bytes':None,'sha256':None,'md5':None},path,deadline,act.VISUAL_LIMIT,if_none_match=etag,verified_reference=reference,**{mode:True})
        if status!='recovered':return status,None
        body=path.read_bytes()
        if {'bytes':len(body),'sha256':d.sha(body)}!={k:record[k] for k in ('bytes','sha256')}:raise ValueError('resource transport integrity')
        if observation is not None:observation.update(record)
        return status,body


def fetch_visual_update(url,deadline):return fetch_update(url,deadline,catalog=True)


# A strong ETag is an optimization, not a replacement for SHA-256. Only
# full responses matching a locally verified reference teach the cache.
# Allow a normal multi-week indexed rotation to reuse validators; force a
# full body after 90 days even if the server claims no change.
REVALIDATE_SECONDS=90*86400


def review_validators(state,urls):
    from recovery import strong_etag
    previous=saved(state,{}).get('validators',{})
    if not isinstance(previous,dict):return {}
    now=time.time();known=set(urls)
    return {u:row for u,row in previous.items() if u in known and isinstance(row,dict)
            and strong_etag(row.get('etag')) and type(row.get('checked')) in (int,float)
            and 0<=now-row['checked']<REVALIDATE_SECONDS}


def observed_update(transport,url,deadline,cache,reference,*,conditional=True):
    from recovery import strong_etag
    if transport not in (fetch_visual_update,fetch_indexed_update):return transport(url,deadline),None
    prior=cache.get(url,{});etag=prior.get('etag') if conditional and prior.get('object')==reference else None
    observation={}
    status,body=fetch_update(url,deadline,catalog=transport is fetch_visual_update,etag=etag,observation=observation,reference=reference)
    if status=='not_modified':
        if etag is None:raise ValueError('unsolicited not modified')
        return (status,body),None
    # Any new full response invalidates the previous validator until its bytes
    # are accepted by the caller. No ETag is persisted for rejected candidates.
    cache.pop(url,None)
    value=strong_etag(observation.get('original_headers',{}).get('ETag'))
    return (status,body),value


def remember_validator(cache,url,etag,ref):
    if etag:cache[url]={'etag':etag,'object':ref,'checked':time.time()}


def overlay_rows(store,control,prefix,loader,kind,state):
    path=control/(prefix+state+'.json')
    gid=act.pointer(path) if path.exists() or path.is_symlink() else None
    loader(gid,store.root)
    if gid is None:return {}
    gen=r.read_json(store.root/(kind+'_generations')/(gid+'.json'))
    return {row['url']:row for row in gen['entries']}


def publish_generation(store,kind,loader,rows):
    directory=store.root/(kind+'_generations');r.ensure_dir(directory)
    body=r.encode({'schema':1,'mode':kind+'_overlay','entries':rows});gid=d.sha(body)
    if len(body)>act.LIMIT:raise ValueError('overlay generation size')
    dest=directory/(gid+'.json');created=not dest.exists() and not dest.is_symlink()
    if created:
        if len(list(directory.glob('*.json')))>=r.MAX_GENERATIONS:raise ValueError('overlay generation capacity')
        store.capacity(len(body)+4096);r.atomic(dest,body)
    try:loader(gid,store.root)
    except Exception:
        if created:dest.unlink();r.syncdir(directory)
        raise
    return gid


def publish_overlay(store,kind,loader,rows):
    return publish_generation(store,kind,loader,sorted(rows.values(),key=lambda row:row['url']))


def mime_warning(url,exc):
    from log_display import message,update_resource_suffix
    x=exc.diagnostic
    message('UPDATE','MIME mismatch | expected MIME='+','.join(x['expected'])+' | received MIME='+x['received']+' | payload hint='+x['payload']+update_resource_suffix([url]),'WARNING')


def review_rejection(exc,phase):
    """Stable, privacy-safe reason codes; no upstream strings in evidence."""
    from recovery import error_kind
    kind=error_kind(exc)
    if kind!='validation_failed':return phase+'_'+kind
    if isinstance(exc,KeyError):return phase+'_missing_field'
    if isinstance(exc,UnicodeError):return phase+'_encoding'
    if isinstance(exc,RecursionError):return phase+'_complexity'
    if isinstance(exc,ValueError):
        text=str(exc).lower()
        if any(x in text for x in ('baseline','local integrity','object integrity')):return phase+'_local_integrity'
        if 'worker runtime changed' in text:return phase+'_worker_runtime_changed'
        if 'precache changed code requires sha256' in text:return phase+'_code_digest_missing'
        if 'precache literal dependency' in text:return phase+'_dependency_incomplete'
        if 'precache independent overlay conflict' in text:return phase+'_overlay_conflict'
        if 'precache declaration' in text or 'precache member digest' in text:return phase+'_precache_schema'
        if any(x in text for x in ('revision','immutable','verified original','pin')):return phase+'_historical_pin'
        if any(x in text for x in ('size','limit','capacity','budget')):return phase+'_limit'
        for prefix,code in (('svg active','svg_active'),('svg external','svg_external'),('png format','png_format'),('png crc','png_crc'),('png','png'),('jpeg','jpeg'),('svg','svg'),('ico','ico'),('wav','wav'),('webm','webm'),('webp','webp'),('woff','font'),('sfnt','font'),('font','font'),('mp4','mp4'),('mp3','mp3'),('gif','gif'),('xml','xml'),('json','json'),('text format','text'),('invalid signed','jws'),('invalid manifest','manifest')):
            if text.startswith(prefix):return phase+'_format_'+code
    return phase+'_validation'


def refresh_independent(store,control,enabled,transport,*,api=False,leaf=False):
    from recovery import MIMEFailure
    kind,prefix,loader,index_path,scope,baseline_for,validate=(
        ('public',act.PUBLIC_PREFIX,act.load_public,a.API_INDEX,act.mutable_api,act.api_baseline,act.validate_api_candidate) if api else
        ('leaf',act.LEAF_PREFIX,act.load_leaf,a.PACKAGE_INDEX,act.mutable_leaf,act.leaf_baseline,act.validate_leaf) if leaf else
        ('visual',act.VISUAL_PREFIX,act.load_visual,a.INDEX,act.visual_scope,act.visual_baseline,act.validate_catalog))
    if not index_path.exists():return {'attempted':0,'changed':0,'activated':0,'outcomes':{},'eligible':0,'changed_urls':[]}
    index=r.read_json(index_path,32*1024**2);index_raw=r.encode(index)
    urls=usage.select(sorted({row['source'] for row in index.values() if isinstance(row,dict) and isinstance(row.get('source'),str) and scope(row['source'])}))
    live=overlay_rows(store,control,prefix,loader,kind,'active')
    pending=overlay_rows(store,control,prefix,loader,kind,'staged')
    # Pending evidence is cumulative, but only freshly observed valid changes can
    # be promoted automatically. Opt-out never loses earlier staged revisions.
    staged={**live,**pending};new_live=dict(live)
    state=control/(kind+'_review.json');cursor=saved(state,{'cursor':''}).get('cursor','')
    if not isinstance(cursor,str):raise ValueError('overlay cursor')
    ordered=[u for u in urls if u>cursor]+[u for u in urls if u<=cursor]
    validators=review_validators(state,urls)
    outcomes={};rejections={};changed_urls=[];active_urls=[];deadline=time.monotonic()+VISUAL_SECONDS
    for url in ordered[:INDEXED_BATCH if leaf else VISUAL_BATCH]:
        if time.monotonic()>=deadline:break
        cursor=url;phase="baseline"
        try:
            baseline_path,baseline=baseline_for(url,index)
            live_ref=live[url]['object'] if url in live else baseline
            pending_ref=staged[url]['object'] if url in staged else baseline
            phase="transport"
            (status,body),etag=observed_update(transport,url,deadline,validators,pending_ref,conditional=not enabled or pending_ref==live_ref)
            if status!='recovered':outcomes[url]=status;continue
            ref={'bytes':len(body),'sha256':d.sha(body)}
            if ref==pending_ref and (not enabled or ref==live_ref):
                remember_validator(validators,url,etag,ref);outcomes[url]='digest_match';continue
            phase="candidate";validate(url,body)
            phase="archive";store.put(baseline,r.file_blocks(baseline_path));store.put(ref,(body,))
            if ref!=pending_ref:
                store.check(pending_ref)
                staged[url]={'url':url,'baseline':baseline,'previous_object':pending_ref,'object':ref}
                changed_urls.append(url)
            if enabled and ref!=live_ref:
                store.check(live_ref)
                new_live[url]={'url':url,'baseline':baseline,'previous_object':live_ref,'object':ref}
                active_urls.append(url)
            outcomes[url]='validated_change'
            remember_validator(validators,url,etag,ref)
        except MIMEFailure as exc:
            outcomes[url]='mime_mismatch';mime_warning(url,exc)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,http.client.HTTPException,RecursionError) as exc:
            outcomes[url]='validation_deferred';rejections[url]=review_rejection(exc,phase)
    if changed_urls or active_urls:
        if r.encode(r.read_json(index_path,32*1024**2))!=index_raw:raise ValueError('overlay index changed')
        if changed_urls:
            gid=publish_overlay(store,kind,loader,staged)
            r.atomic(control/(prefix+'staged.json'),r.encode({'generation':gid}))
        if active_urls:
            gid=publish_overlay(store,kind,loader,new_live)
            act.select(gid,control,store.root,prefix=prefix,loader=loader)
    result={'attempted':len(outcomes),'changed':len(set(changed_urls+active_urls)),'activated':len(active_urls),'outcomes':outcomes,'cursor':cursor,'eligible':len(urls),'changed_urls':sorted(set(changed_urls+active_urls)),'rejections':rejections}
    r.atomic(state,r.encode({**result,'validators':validators}));return result


def refresh_visuals(store,control,enabled,transport=fetch_visual_update):
    return refresh_independent(store,control,enabled,transport)


# A separate, non-activating ledger for application-dependent resources. Exact
# indexed URLs only, no proxy and no inference of an unobserved dependency URL.
INDEXED_BATCH=128
INDEXED_SECONDS=90
INDEXED_LIMIT=1000


def fetch_indexed_update(url,deadline):return fetch_update(url,deadline)


# Generic dependency preflight records literal edges, not runtime readiness.
DEPENDENCY_AUDIT_ROOTS=8
DEPENDENCY_AUDIT_NODES=64
DEPENDENCY_AUDIT_BYTES=16*1024**2
DEPENDENCY_AUDIT_SECONDS=10


def dependency_preflight(store,inv,candidates,deadline,root_urls=None):
    """Compare current-cycle verified candidates and local declared dependencies.

    Candidate records and originals are rehashed. Missing or mismatching edges
    never become implicit aliases; unknown/dynamic dependencies remain unproven.
    The report is evidence, not an activation manifest.
    """
    known=set(inv.index);reports={};body_cache={};used=0
    def body(url):
        nonlocal used
        if url in body_cache:return body_cache[url]
        if time.monotonic()>=deadline:return 'budget',None
        if url in candidates:
            ref=candidates[url]
            if ref['bytes']>DEPENDENCY_AUDIT_BYTES-used:return 'budget',None
            raw=store.check(ref).read_bytes();state='candidate'
        else:
            state,raw=inv.body(url)
            if state=='verified':state='local'
        if raw is not None:
            used+=len(raw)
            if used>DEPENDENCY_AUDIT_BYTES:return 'budget',None
        body_cache[url]=(state,raw);return state,raw
    for root in sorted(candidates if root_urls is None else root_urls)[:DEPENDENCY_AUDIT_ROOTS]:
        if time.monotonic()>=deadline:break
        if not g.text_url(root):continue
        pending=[(root,0)];scheduled={root};seen=set();dependencies={};excluded=0;unresolved=0;limited=False;dynamic=False
        while pending:
            url,depth=pending.pop()
            if url in seen:continue
            if len(seen)>=DEPENDENCY_AUDIT_NODES or depth>g.MAX_DEPTH or time.monotonic()>=deadline:
                limited=True;break
            seen.add(url)
            try:
                state,raw=body(url)
                if raw is None:
                    limited|=state=='budget';unresolved+=1;continue
                if not g.text_url(url):continue
                if act.suffix(url) in ('.js','.mjs','.html'):dynamic=True
                for ref,kind,rev,size,sha in g.extract(url,raw):
                    if time.monotonic()>=deadline:limited=True;break
                    target=g.resolve(url,ref,known)
                    if target is None:excluded+=1;continue
                    if len(dependencies)>=DEPENDENCY_AUDIT_NODES and target not in dependencies:
                        limited=True;break
                    dep_state,dep=body(target)
                    ok=(dep is not None and (size is None or len(dep)==size)
                        and (sha is None or d.sha(dep)==sha)
                        and (rev is None or len(rev)==32 and hashlib.md5(dep,usedforsecurity=False).hexdigest()==rev.lower()))
                    status=dep_state if ok else 'unresolved'
                    if dependencies.get(target)=='unresolved':status='unresolved'
                    dependencies[target]=status
                    if not ok:limited|=dep_state=='budget'
                    elif g.text_url(target) and target not in scheduled:
                        scheduled.add(target);pending.append((target,depth+1))
            except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):unresolved+=1
        unresolved+=sum(v=='unresolved' for v in dependencies.values())
        reports[root]={'candidate':candidates[root],'declared_dependencies':len(dependencies),
            'verified_local':sum(v=='local' for v in dependencies.values()),'verified_candidate':sum(v=='candidate' for v in dependencies.values()),
            'unresolved':unresolved,'excluded_references':excluded,'budget_limited':limited,
            'dynamic_runtime_unproven':dynamic,'declared_graph_complete':not (unresolved or excluded or limited),
            'activation_ready':False}
    return reports


# Acquire only explicit digest-declared dependencies from a freshly verified
# manifest. Publication is atomic and preserves all earlier named members.
BUNDLE_BATCH=8
BUNDLE_FETCH_LIMIT=8
BUNDLE_SECONDS=45


def fetch_declared_member(url,expected,deadline):
    from recovery import fetch
    with tempfile.TemporaryDirectory(prefix='dependency-review-') as td:
        p=Path(td)/'resource'
        if act.haptic_version(url):status,record=fetch(url,expected,p,deadline,act.BUNDLE_BYTES,haptic=True)
        else:status,record=fetch(url,expected,p,deadline,act.VISUAL_LIMIT,asset_review=True)
        if status!='recovered':raise ValueError('declared dependency unavailable')
        body=p.read_bytes()
        if {k:record[k] for k in ('bytes','sha256')}!={'bytes':len(body),'sha256':d.sha(body)}:raise ValueError('declared dependency integrity')
        return body


def fetch_bundle_member(url,ref,deadline):
    return fetch_declared_member(url,{**ref,'md5':None},deadline)


def declared_matches(body,expected):
    return (body is not None and 0<len(body)<=act.VISUAL_LIMIT and (expected['bytes'] is None or len(body)==expected['bytes'])
            and (expected['sha256'] is None or d.sha(body)==expected['sha256'])
            and (expected['md5'] is None or hashlib.md5(body,usedforsecurity=False).hexdigest()==expected['md5']))


def stage_declared_dependencies(store,inv,candidates,transport=fetch_declared_member):
    """Archive missing explicit public SHA-256/Workbox MD5 declarations.

    This is candidate evidence only. It never selects a live code generation or
    converts a missing digest, a dynamic URL, or an arbitrary script string
    into permission to acquire. Newly staged dependency objects can be reused.
    """
    known=set(inv.index);refs=dict(candidates);queue=list(sorted(candidates)[:DEPENDENCY_AUDIT_ROOTS]);seen=set();attempted=0;fetched=0;changed=[];outcomes={};rejections={};deadline=time.monotonic()+BUNDLE_SECONDS
    ledger=store.root/'dependency_candidates';r.ensure_dir(ledger)
    while queue and len(seen)<DEPENDENCY_AUDIT_NODES and time.monotonic()<deadline:
        source=queue.pop(0)
        if source in seen or not g.text_url(source):continue
        seen.add(source)
        try:edges=g.extract(source,store.check(refs[source]).read_bytes())
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):continue
        for literal,kind,rev,size,sha in edges:
            if attempted>=BUNDLE_FETCH_LIMIT or time.monotonic()>=deadline:break
            md5=rev.lower() if kind in ('js_precache_literal','json_resource') and rev and re.fullmatch(r'[a-fA-F0-9]{32}',rev) else None
            if not sha and not md5:continue
            if kind not in ('js_precache_literal','json_resource','json_resources','json_dependencies'):continue
            target=g.resolve(source,literal,known)
            if not target or not act.indexed_candidate_scope(target) or urlsplit(source).netloc!=a.APP_HOST or urlsplit(target).netloc!=a.APP_HOST or urlsplit(source).path.split('/')[1]!=urlsplit(target).path.split('/')[1]:continue
            if not usage.device_wanted(target):continue
            if size is not None and size>act.VISUAL_LIMIT:continue
            expected={'bytes':size,'sha256':sha,'md5':md5}
            if target in refs:
                try:ok=declared_matches(store.check(refs[target]).read_bytes(),expected)
                except (OSError,ValueError,TypeError,KeyError):ok=False
                if not ok:outcomes[target]='dependency_conflict'
                continue
            # Avoid even a candidate transfer when the exact original satisfies
            # the declaration, including files too large for the graph reader.
            local=inv.index.get(target)
            if local is not None:
                try:
                    path=a.package_path(target);record={k:local[k] for k in ('bytes','sha256')}
                    if local.get('source')==target and r.regular(path) and 0<record['bytes']<=act.VISUAL_LIMIT and r.digest_file(path)==record and declared_matches(path.read_bytes(),expected):continue
                except (OSError,ValueError,TypeError,KeyError,AttributeError):pass
            attempted+=1
            try:
                if sha and target in a.STATIC_KNOWN and a.STATIC_KNOWN[target][0]!=sha:raise ValueError('historical pin')
                identity={'url':target,'expected':expected};file=ledger/(d.sha(r.encode(identity))+'.json')
                if file.exists() or file.is_symlink():
                    row=r.read_json(file,16384)
                    if row.get('schema')!=1 or row.get('url')!=target or row.get('expected')!=expected:raise ValueError('dependency record integrity')
                    ref=row['object'];body=store.check(ref).read_bytes();outcome='candidate_reused'
                else:
                    if len(list(ledger.glob('*.json')))>=INDEXED_LIMIT:raise ValueError('dependency candidate capacity')
                    if sha and ((store.objects/sha).exists() or (store.objects/sha).is_symlink()):
                        ref={'bytes':(store.objects/sha).stat().st_size,'sha256':sha};body=store.check(ref).read_bytes()
                    else:
                        fetched+=1;body=transport(target,expected,deadline);ref={'bytes':len(body),'sha256':d.sha(body)}
                    outcome='staged_for_dependency_review'
                if not declared_matches(body,expected):raise ValueError('declared dependency integrity')
                if target in a.STATIC_KNOWN and a.STATIC_KNOWN[target][0]!=ref['sha256']:raise ValueError('historical pin')
                act.validate_candidate(target,body)
                if not inv.stable():raise ValueError('dependency inventory changed')
                if outcome!='candidate_reused':
                    store.put(ref,(body,));raw=r.encode({'schema':1,**identity,'object':ref,'source':source,'source_object':refs[source],'production_activation':False});store.capacity(len(raw));r.atomic(file,raw);changed.append(target)
                refs[target]=ref;outcomes[target]=outcome
                if g.text_url(target) and target not in seen:queue.append(target)
            except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,http.client.HTTPException) as exc:
                outcomes[target]='validation_deferred';rejections[target]=review_rejection(exc,'dependency')
    return {'attempted':attempted,'changed_urls':sorted(set(changed)),'outcomes':outcomes,'rejections':rejections,'dependency_downloads':fetched},refs



def prepare_workbox(store,inv,worker,baseline,body,ref,deadline,transport,transfers):
    """Resume a bounded declared generation without refetching verified members."""
    target,template,imports=act.workbox_import(worker,body)
    old_target,old_template,old_imports=act.workbox_import(worker,baseline)
    if template!=old_template or imports!=old_imports:raise ValueError('worker runtime changed')
    if old_target not in inv.index:raise ValueError('worker original manifest missing')
    directory=store.root/'workbox_candidates';r.ensure_dir(directory)
    identity={'worker':worker,'object':ref,'manifest_url':target};ledger=directory/(d.sha(r.encode(identity))+'.json')
    state=saved(ledger,{'schema':1,**identity,'manifest':None,'members':{}},act.LIMIT)
    if state.get('schema')!=1 or any(state.get(k)!=v for k,v in identity.items()) or not isinstance(state.get('members'),dict):raise ValueError('precache candidate record')
    if not ledger.exists() and len(list(directory.glob('*.json')))>=INDEXED_LIMIT:raise ValueError('precache candidate capacity')
    def persist():
        if not inv.stable():raise ValueError('precache inventory changed')
        raw=r.encode(state);store.capacity(len(raw));r.atomic(ledger,raw)
    def local(u):
        row=inv.index.get(u)
        if row is None:
            from recovery import ROOT as recovery_root,record_path,read_record
            record=record_path(recovery_root,u)
            if not record.exists() and not record.is_symlink():return None
            item=read_record(recovery_root,u)
            if item is None:raise ValueError('precache recovery integrity')
            path,row,_=item
        else:path=a.package_path(u)
        obj={k:row[k] for k in ('bytes','sha256')}
        if row.get('source')!=u or not r.regular(path) or not 0<obj['bytes']<=act.VISUAL_LIMIT or r.digest_file(path)!=obj:raise ValueError('precache local integrity')
        return path.read_bytes()
    def download(u,expected):
        if not usage.device_wanted(u):raise ValueError('unrequested device dependency')
        if transfers[0]>=BUNDLE_FETCH_LIMIT or time.monotonic()>=deadline:raise ValueError('precache transfer budget')
        transfers[0]+=1;return transport(u,expected,deadline)
    def archive(raw):return store.put({'bytes':len(raw),'sha256':d.sha(raw)},(raw,))
    if state['manifest'] is None:
        raw=local(target)
        if raw is None:raw=download(target,{'bytes':None,'sha256':None,'md5':None})
        act.workbox_declarations(worker,target,raw)
        manifest_ref=archive(raw);act.workbox_member(target,manifest_ref,inv.index,store.check(manifest_ref))
        state['manifest']=manifest_ref;persist()
    raw=store.check(state['manifest']).read_bytes()
    declared=act.workbox_declarations(worker,target,raw)
    if set(state['members'])- (set(declared)|set(imports)):raise ValueError('precache candidate member coverage')
    for u in sorted(set(declared)|set(imports)):
        expected=declared.get(u);obj=state['members'].get(u)
        if obj is not None:payload=store.check(obj).read_bytes()
        else:
            payload=local(u)
            if u in imports and payload is None:raise ValueError('worker runtime import not indexed')
            if expected and not declared_matches(payload,expected):
                if u in inv.index and not act.workbox_mutable(u,inv.index):raise ValueError('precache historical member conflict')
                sha=expected['sha256'];path=store.objects/sha if sha else None
                if path is not None and path.exists():payload=store.check({'bytes':path.stat().st_size,'sha256':sha}).read_bytes()
                else:
                    # Reuse the same explicit declaration archive made by the general dependency review.
                    key=d.sha(r.encode({'url':u,'expected':expected}));file=store.root/'dependency_candidates'/(key+'.json')
                    if file.exists():
                        row=r.read_json(file,16384)
                        if row.get('url')!=u or row.get('expected')!=expected:raise ValueError('precache declaration record')
                        payload=store.check(row['object']).read_bytes()
                    else:payload=download(u,expected)
            if expected and not declared_matches(payload,expected):raise ValueError('precache dependency digest')
            obj=archive(payload)
            act.workbox_member(u,obj,inv.index,store.check(obj),mutable=u not in imports)
            state['members'][u]=obj;persist()
        if expected and not declared_matches(payload,expected):raise ValueError('precache dependency digest')
    act.workbox_group(worker,baseline,body,state['manifest'],state['members'],inv.index,store.root)
    return state['manifest'],state['members']

def bundle_history(store,control,state='active'):
    path=control/(act.BUNDLE_PREFIX+state+'.json')
    gid=act.pointer(path) if path.exists() or path.is_symlink() else None
    act.load_bundle(gid,store.root)
    return [] if gid is None else r.read_json(store.root/'bundle_generations'/(gid+'.json'))['entries']



def refresh_bundles(store,control,inv,enabled,candidates,transport=fetch_bundle_member,workbox_transport=fetch_declared_member):
    """Publish complete passive manifests or recognized Workbox cache generations."""
    rows=bundle_history(store,control)
    if not enabled:
        pending=bundle_history(store,control,'staged')
        if pending[:len(rows)]==rows:rows=pending
    latest={row['url']:row['object'] for row in rows}
    attempted=0;changes=[];changed_resources=set();deferred={};transfers=[0];deadline=time.monotonic()+BUNDLE_SECONDS
    for url,ref in sorted(candidates.items()):
        if attempted>=BUNDLE_BATCH or time.monotonic()>=deadline:break
        if not usage.device_wanted(url) or not (act.bundle_scope(url) or act.workbox_scope(url)) or latest.get(url)==ref:continue
        try:
            baseline_path,base=act.bundle_baseline(url,inv.index)
            if ref==base and url not in latest:continue
            # The original and replacement must use the same recognized schema.
            baseline=baseline_path.read_bytes()
            body=baseline if ref==base else store.check(ref).read_bytes()
            worker=act.workbox_scope(url)
            if worker:act.workbox_import(url,baseline);act.workbox_import(url,body)
            else:act.bundle_declarations(url,baseline);declared=act.bundle_declarations(url,body)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
            if url==a.HAPTIC_INDEX or url in latest or act.workbox_scope(url):deferred[url]='bundle_manifest_schema'
            continue
        attempted+=1
        try:
            previous=latest.get(url,base);store.put(base,r.file_blocks(baseline_path));store.put(ref,(body,));store.check(previous)
            manifest_ref=None
            if worker:
                manifest_ref,declared=prepare_workbox(store,inv,url,baseline,body,ref,deadline,workbox_transport,transfers)
            if url==a.HAPTIC_INDEX:
                act.check_haptic_change(store.check(previous).read_bytes(),declared,body)
                target,dep=next(iter(declared.items()))
                if dep['bytes'] is None:
                    cached=store.objects/dep['sha256']
                    if r.regular(cached):dep['bytes']=cached.stat().st_size
                    elif target in inv.index:dep['bytes']=inv.index[target]['bytes']
                    else:
                        if transfers[0]>=BUNDLE_FETCH_LIMIT or time.monotonic()>=deadline:raise ValueError('bundle transfer limit')
                        transfers[0]+=1;data=transport(target,dep,deadline)
                        if d.sha(data)!=dep['sha256']:raise ValueError('haptic integrity')
                        act.validate_haptic(data);dep['bytes']=len(data);store.put(dep,(data,))
                    if not 0<dep['bytes']<=act.BUNDLE_BYTES:raise ValueError('haptic size')
            existing={u:v for row in rows for u,v in row['dependencies'].items()}
            for row in rows:
                if 'manifest' in row:
                    target=act.workbox_import(row['url'],store.check(row['object']).read_bytes())[0]
                    existing[target]=row['manifest']
            for target,dep in (() if worker else sorted(declared.items())):
                if time.monotonic()>=deadline:raise TimeoutError('bundle budget')
                if target in existing and existing[target]!=dep:raise ValueError('bundle dependency revision conflict')
                local=act.bundle_dependency_check(target,dep,inv.index,None)
                obj=store.objects/dep['sha256']
                if not obj.exists() and not obj.is_symlink():
                    if local is not None:store.put(dep,r.file_blocks(local))
                    else:
                        if not usage.device_wanted(target):raise ValueError('unrequested device dependency')
                        if transfers[0]>=BUNDLE_FETCH_LIMIT:raise ValueError('bundle transfer limit')
                        transfers[0]+=1;data=transport(target,dep,deadline)
                        if {'bytes':len(data),'sha256':d.sha(data)}!=dep:raise ValueError('bundle dependency integrity')
                        if act.haptic_version(target):act.validate_haptic(data)
                        else:act.validate_passive(target,data)
                        store.put(dep,(data,))
                act.bundle_dependency_check(target,dep,inv.index,store.check(dep))
            if not inv.stable():raise ValueError('bundle inventory changed')
            new_rows=rows+[{'url':url,'baseline':base,'previous_object':previous,'object':ref,'dependencies':declared}]
            member_refs=dict(declared)
            if manifest_ref is not None:
                new_rows[-1]['manifest']=manifest_ref
                member_refs[act.workbox_import(url,body)[0]]=manifest_ref
            if len(new_rows)>act.BUNDLE_ROWS:raise ValueError('bundle generation capacity')
            gid=publish_generation(store,'bundle',act.load_bundle,new_rows)
            if enabled:act.select(gid,control,store.root,prefix=act.BUNDLE_PREFIX,loader=act.load_bundle)
            r.atomic(control/(act.BUNDLE_PREFIX+'staged.json'),r.encode({'generation':gid}))
            rows=new_rows;latest[url]=ref;changes.append(url);changed_resources.add(url)
            for member,obj in member_refs.items():
                previous_ref=existing.get(member)
                if previous_ref is None and member in inv.index:previous_ref={k:inv.index[member][k] for k in ('bytes','sha256')}
                if previous_ref!=obj:changed_resources.add(member)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,http.client.HTTPException) as exc:deferred[url]=review_rejection(exc,'bundle')
    return {'attempted':attempted,'changed_urls':sorted(changed_resources),'activated':len(changes) if enabled else 0,'deferred':deferred,'dependency_downloads':transfers[0]}


def review_indexed(store,inv,control,transport=fetch_indexed_update, *, api=False, exclude_mutable=False, observed=None, bundle_active=()):
    from recovery import MIMEFailure
    known=set(inv.index);scope=act.api_candidate_scope if api else act.indexed_candidate_scope
    urls=usage.select(sorted(u for u in known if scope(u) and not (exclude_mutable and (act.mutable_api(u) if api else act.mutable_leaf(u)))))
    state=control/('api_review.json' if api else 'indexed_review.json');cursor=saved(state,{'cursor':''}).get('cursor','')
    if not isinstance(cursor,str):raise ValueError('indexed cursor')
    ordered=[u for u in urls if u>cursor]+[u for u in urls if u<=cursor]
    ledger=store.root/('api_candidates' if api else 'indexed_candidates');r.ensure_dir(ledger)
    validators=review_validators(state,urls);observed=observed or {}
    outcomes={};rejections={};preflight_candidates={};bundle_candidates={};deadline=time.monotonic()+INDEXED_SECONDS
    for url in ordered[:INDEXED_BATCH]:
        if time.monotonic()>=deadline:break
        cursor=url;phase="baseline"
        try:
            row=inv.index[url];path=a.api_path(url) if api else a.package_path(url);old={k:row[k] for k in ('bytes','sha256')}
            if row.get('source')!=url or not r.regular(path) or not 0<old['bytes']<=act.VISUAL_LIMIT or r.digest_file(path)!=old:raise ValueError('candidate baseline integrity')
            # The earlier graph pass already downloaded and compared this
            # exact body in this cycle. Do not repeat an identical transfer.
            if observed.get(url)==old:
                if url in bundle_active:bundle_candidates[url]=old
                outcomes[url]='verified_this_cycle';continue
            reference=old
            prior=validators.get(url,{})
            candidate=prior.get('candidate')
            if isinstance(candidate,str) and re.fullmatch(r'[a-f0-9]{64}',candidate):
                # Conditional reuse of staged content must still be tied to a
                # verified immutable record, its baseline, and both objects.
                file=ledger/(candidate+'.json')
                try:
                    if not r.regular(file) or file.stat().st_size>r.MAX_CATALOG:raise ValueError('candidate missing or oversized')
                    raw=file.read_bytes();record=d.document(raw,r.MAX_CATALOG)
                    if d.sha(raw)!=candidate or record['url']!=url or record['previous_object']!=old or record['object']!=prior.get('object') or record['production_activation'] is not False:raise ValueError('candidate validator')
                    store.check(old);store.check(record['object']);reference=record['object']
                except (OSError,ValueError,TypeError,KeyError,AttributeError):validators.pop(url,None)
            phase="transport"
            (status,body),etag=observed_update(transport,url,deadline,validators,reference)
            if status!='recovered':
                if status=='not_modified' and not api and (reference!=old or url in bundle_active):
                    bundle_candidates[url]=reference
                    if reference!=old:preflight_candidates[url]=reference
                outcomes[url]=status;continue
            ref={'bytes':len(body),'sha256':d.sha(body)}
            if ref==old:
                if url in bundle_active:bundle_candidates[url]=old
                remember_validator(validators,url,etag,ref);outcomes[url]='digest_match';continue
            # An immutable historical declaration is not an ordinary update.
            if url in a.STATIC_KNOWN and ref['sha256']!=a.STATIC_KNOWN[url][0]:outcomes[url]='historical_pin_conflict';continue
            phase="candidate"
            if api:act.validate_api_candidate(url,body)
            else:act.validate_candidate(url,body)
            edges=[];excluded=0
            if not api and g.text_url(url):
                for target,kind,rev,size,digest in g.extract(url,body):
                    u=g.resolve(url,target,known)
                    if u is None:excluded+=1;continue
                    # Record dependency declarations only; do not claim runtime closure.
                    edges.append({'url':u,'kind':kind,'revision':rev,'bytes':size,'sha256':digest,'indexed':u in known})
                    if len(edges)>g.MAX_EDGES:raise ValueError('candidate edge limit')
            record={'schema':1,'mode':'api_update_candidate' if api else 'indexed_update_candidate','url':url,'object':ref,'previous_object':old,'dependencies':edges,'excluded_references':excluded,'production_activation':False}
            raw=r.encode(record);file=ledger/(d.sha(raw)+'.json')
            if len(raw)>r.MAX_CATALOG:raise ValueError('candidate record size')
            if file.exists() or file.is_symlink():
                if not r.regular(file) or file.read_bytes()!=raw:raise ValueError('candidate record integrity')
                store.check(ref);store.check(old);outcomes[url]='candidate_reused'
                if not api and len(preflight_candidates)<INDEXED_BATCH:preflight_candidates[url]=ref;bundle_candidates[url]=ref
                if etag:
                    remember_validator(validators,url,etag,ref);validators[url]['candidate']=file.stem
                continue
            if len(list(ledger.glob('*.json')))>=INDEXED_LIMIT:outcomes[url]='candidate_capacity';continue
            phase="archive"
            if not inv.stable():raise ValueError('inventory changed')
            store.put(old,r.file_blocks(path));store.put(ref,(body,))
            if not inv.stable():raise ValueError('inventory changed')
            store.capacity(len(raw));r.atomic(file,raw);outcomes[url]='staged_for_dependency_review'
            if not api and len(preflight_candidates)<INDEXED_BATCH:preflight_candidates[url]=ref;bundle_candidates[url]=ref
            if etag:
                remember_validator(validators,url,etag,ref);validators[url]['candidate']=file.stem
        except MIMEFailure as exc:
            outcomes[url]='mime_mismatch'
            mime_warning(url,exc)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,http.client.HTTPException) as exc:
            outcomes[url]='validation_deferred';rejections[url]=review_rejection(exc,phase)
    result={'attempted':len(outcomes),'staged':sum(v=='staged_for_dependency_review' for v in outcomes.values()),'outcomes':outcomes,'cursor':cursor,'eligible':len(urls),'rejections':rejections,'bundle_candidates':bundle_candidates}
    if preflight_candidates and not api:
        refs=preflight_candidates
        if transport is fetch_indexed_update:
            result['declared_dependency_review'],refs=stage_declared_dependencies(store,inv,preflight_candidates)
        result['dependency_preflight']=dependency_preflight(store,inv,refs,time.monotonic()+DEPENDENCY_AUDIT_SECONDS,root_urls=preflight_candidates)
    r.atomic(state,r.encode({**result,'validators':validators}));return result


class PublicAPIInventory:
    def __init__(self):
        self.path=a.API_INDEX;self.raw=self.path.read_bytes();self.index=d.document(self.raw,32*1024**2)
    def stable(self):return self.path.read_bytes()==self.raw


def review_recovered(store,control,transport=None):
    """Review requested mutable recovery objects without overwriting originals.

    A changed recovered device/UI document may introduce new dependencies.
    Preserve its validated bytes as a candidate, but do not silently replace
    the exact object already verified and served to clients.
    """
    import recovery as rec
    transport=rec.fetch if transport is None else transport
    roots=rec.ROOT
    urls=[]
    for f in (roots/'records').glob('*.json'):
        try:
            if f.is_symlink() or f.stat().st_size>16384:continue
            row=json.loads(f.read_bytes());url=row['source']
            p=urlsplit(url); ext=act.suffix(url)
            if (not usage.wanted(url) or not rec.safe_url(url) or
                p.netloc!=a.APP_HOST or ext not in act.ASSET_MEDIA|act.TEXT_MEDIA or
                re.search(r'(?:^|[./_-])(?:[a-fA-F0-9]{8,}|v?\d+(?:\.\d+)+)(?:[./_-]|$)',p.path)):continue
            if rec.read_record(roots,url):urls.append(url)
        except (OSError,ValueError,TypeError,KeyError):continue
    cursor_file=control/'recovered_review.json';cursor=saved(cursor_file,{'cursor':''}).get('cursor','')
    if not isinstance(cursor,str):raise ValueError('recovered review cursor')
    urls=sorted(set(urls));ordered=[u for u in urls if u>cursor]+[u for u in urls if u<=cursor]
    folder=store.root/'recovered_candidates';r.ensure_dir(folder)
    checked={};changes=[];deadline=time.monotonic()+INDEXED_SECONDS
    for url in ordered[:INDEXED_BATCH]:
        if time.monotonic()>=deadline:break
        cursor=url
        try:
            path,row,_=rec.read_record(roots,url)
            baseline={'bytes':row['bytes'],'sha256':row['sha256']}
            if r.digest_file(path)!=baseline:raise ValueError('recovered baseline integrity')
            ledger=folder/(d.sha(url.encode())+'.json')
            prior=saved(ledger,{'url':url,'versions':[]})
            if prior.get('url')!=url or not isinstance(prior.get('versions'),list) or len(prior['versions'])>3:raise ValueError('candidate ledger')
            for ref in prior['versions']:store.check(ref)
            latest=prior['versions'][0] if prior['versions'] else baseline
            with tempfile.TemporaryDirectory(prefix='recovered-review-') as tmp:
                target=Path(tmp)/'body'
                outcome,observed=transport(url,{'bytes':None,'sha256':None,'md5':None},target,deadline,16*1024**2)
                if outcome!='recovered':checked[url]=outcome;continue
                ref={'bytes':observed['bytes'],'sha256':observed['sha256']}
                if observed.get('source')!=url or observed.get('status')!=200 or r.digest_file(target)!=ref:raise ValueError('candidate integrity')
                if ref==baseline or ref==latest:checked[url]='digest_match';continue
                act.validate_candidate(url,target.read_bytes())
                store.put(ref,r.file_blocks(target))
                versions=([ref]+[v for v in prior['versions'] if v!=ref])[:3]
                r.atomic(ledger,r.encode({'url':url,'baseline':baseline,'versions':versions,'production_activation':False}))
                checked[url]='staged_for_dependency_review';changes.append(url)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,http.client.HTTPException):checked[url]='validation_deferred'
    r.atomic(cursor_file,r.encode({'cursor':cursor,'eligible':len(urls),'outcomes':checked}))
    return {'attempted':len(checked),'eligible':len(urls),'changed_urls':changes,'outcomes':checked}

def review_with_activation(store,control,enabled,inv,*,api=False,observed=None):
    from log_display import message
    label='Public API' if api else 'Indexed resource'
    empty={'attempted':0,'eligible':0,'changed':0,'activated':0,'staged':0,'outcomes':{},'changed_urls':[]}
    errors=0
    try:mutable=refresh_independent(store,control,enabled,fetch_indexed_update,api=api,leaf=not api)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
        message('UPDATE',label+' activation deferred','WARNING');mutable=empty;errors+=1
    bundle_active=()
    if not api:
        bundle_active={row['url'] for row in bundle_history(store,control)}
    try:staged=review_indexed(store,inv,control,api=api,exclude_mutable=True,observed=observed,bundle_active=bundle_active)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
        message('UPDATE',label+' candidate review deferred','WARNING');staged=empty;errors+=1
    bundles={}
    if not api and staged.get('bundle_candidates'):
        bundles=refresh_bundles(store,control,inv,enabled,staged['bundle_candidates'])
    return {**staged,'bundle_review':bundles,'attempted':staged['attempted']+mutable['attempted'],'eligible':staged['eligible']+mutable['eligible'],
            'changed':mutable['changed']+len(bundles.get('changed_urls',[])),'activated':mutable['activated']+bundles.get('activated',0),'outcomes':{**staged['outcomes'],**mutable['outcomes']},'changed_urls':sorted(set(mutable['changed_urls']+bundles.get('changed_urls',[]))),'rejections':{**staged.get('rejections',{}),**mutable.get('rejections',{})},'review_errors':errors}


def review_step(result,key,label,fn):
    from collections import Counter
    from log_display import message,update_resource_suffix
    try:
        summary=fn();result[key]=summary
        counts=Counter(summary['outcomes'].values())
        names=sorted(set(summary.get('changed_urls',[]))|{u for u,v in summary['outcomes'].items() if v in {'staged_for_dependency_review','validated_change'}})
        attempted=summary.get('attempted',summary.get('reviewed',0))
        # Routine matches, conditional reuse and existing candidates are not
        # warnings. Retain all detailed outcomes in the persisted review report.
        routine={'digest_match','validated_change','staged_for_dependency_review','not_modified','verified_this_cycle','candidate_reused','historical_declaration_unchanged','current_bytes_already_preserved'}
        warnings=' | '.join(f'{k}={v}' for k,v in sorted(counts.items()) if k not in routine)
        reasons=Counter(summary.get('rejections',{}).values())
        detail=' | '+warnings if warnings else ''
        dep=summary.get('declared_dependency_review',{});dep_outcomes=Counter(dep.get('outcomes',{}).values())
        dep_warnings=sum(v for k,v in dep_outcomes.items() if k not in routine)
        if dep_warnings:detail+=' | dependency_deferred='+str(dep_warnings);reasons.update(dep.get('rejections',{}).values())
        bundle_deferred=summary.get('bundle_review',{}).get('deferred',{})
        if bundle_deferred:detail+=' | bundle_deferred='+str(len(bundle_deferred));reasons.update(bundle_deferred.values())
        if dep.get('attempted'):
            attempted+=dep['attempted'];names=sorted(set(names)|set(dep.get('changed_urls',[])))
        attempted+=summary.get('bundle_review',{}).get('dependency_downloads',0)
        if reasons:detail+=' | reasons='+','.join(f'{k}:{v}' for k,v in sorted(reasons.items()))
        summary['detected_urls']=sorted(set(names)|set(bundle_deferred))
        line=f'{label} | attempted={attempted} | changed={len(names)}'+update_resource_suffix(names)+detail
        if detail:message('UPDATE',line,'WARNING')
        else:message('UPDATE',line)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
        message('UPDATE',label+' deferred','WARNING');result[key]={'state':'deferred'}


def active_overlays(control,root):
    rows={}
    for name,prefix,loader in (('package','',act.load),('catalog',act.VISUAL_PREFIX,act.load_visual),('indexed',act.LEAF_PREFIX,act.load_leaf),('public_api',act.PUBLIC_PREFIX,act.load_public),('bundle',act.BUNDLE_PREFIX,act.load_bundle)):
        path=control/(prefix+'active.json')
        gid=act.pointer(path) if path.exists() or path.is_symlink() else None
        rows[name]=len(loader(gid,root))
    return rows


def package_review_roots(control, refresh_root):
    """Narrow fixed installer roots without withdrawing an active generation."""
    if not usage.restricted():return d.ROOTS
    models=set(usage.requested_models())
    active=control/'active.json'
    good=control/'last_good.json'
    gid=act.pointer(active) if active.exists() or active.is_symlink() else act.pointer(good) if good.exists() else None
    if gid is not None:
        # Atomic package generations cannot drop an already active overlay URL.
        # Retain only those fixed roots needed by the existing active generation.
        models.update(m for url in act.load(gid,refresh_root) if (m:=usage.model_id(url)) is not None)
    return tuple(url for url in d.ROOTS if usage.device_wanted(url,'requested',models=models))


def cycle(control=CONTROL,refresh_root=REFRESH):
    with exclusive(control/'.cycle.lock'),freeze_acquisition(),exclusive(DISCOVERY/'.discovery.lock'),exclusive(refresh_root/'.refresh.lock'):
        reserve(control)
        act.ACTIVATED.clear()
        package_scope={'roots':package_review_roots(control,refresh_root)} if usage.restricted() else {}
        inv=d.Inventory(); report=d.inspect(inv,catalogs=d.CATALOGS,**package_scope)
        if not report['inventory_stable']: raise ValueError('inventory changed')
        d.publish(DISCOVERY,report)
        # Staging refuses incomplete/stale evidence and retains current pointer on failure.
        stage=r.stage(r.Store(refresh_root),report,d.Inventory(),catalogs=d.CATALOGS,**package_scope)
        gi=g.Inventory(); graph,state=rotate(gi,control)
        original=saved(GRAPH/'latest.json',{'edges':[]},g.MAX_REPORT)
        review=candidates(gi,original)
        if not gi.stable(): raise ValueError('inventory changed during review')
        r.atomic(control/'candidates.json',r.encode(review))
        dynamic_saved=save_dynamic(control)
        alias_count=graph_aliases(control,gi,graph)
        result={'stage':stage,'coverage':{k:v for k,v in state.items() if k!='attempted'},'candidate_count':len(review),'dynamic_backup_saved':dynamic_saved,'graph_aliases':alias_count,'activation':None}
        enabled=os.getenv('MIRROR_AUTO_ACTIVATE','0')=='1'
        result['activation_enabled']=enabled
        if enabled: result['activation']=act.select(stage['generation'],control,refresh_root)
        # Each review retains independent evidence and failure isolation; the
        # console presents one bounded aggregate line per completed review.
        store=r.Store(refresh_root)
        review_step(result,'visual_review','Catalog review',lambda:refresh_visuals(store,control,enabled))
        review_step(result,'static_review','Historical revision review',lambda:review_static(store,gi,control,static_deferred(a.ROOT)))
        matched=current_matches(original)
        matched.update(matches(graph))
        review_step(result,'indexed_review','Indexed resource review',lambda:review_with_activation(store,control,enabled,gi,observed=matched))
        review_step(result,'recovered_review','Recovered resource review',lambda:review_recovered(store,control))
        if a.API_INDEX.exists():
            review_step(result,'api_review','Public API review',lambda:review_with_activation(store,control,enabled,PublicAPIInventory(),api=True))
        try:result['verified_active_overlays']=active_overlays(control,refresh_root)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
            from log_display import message
            result['active_overlay_integrity']='failed';r.atomic(control/'cycle_result.json',r.encode(result))
            message('INTEGRITY','Active overlay verification failed; existing history retained','ERROR');raise
        detected=set(act.ACTIVATED)
        for key,summary in result.items():
            if key.endswith('_review'):detected.update(summary.get('detected_urls',()))
        deferred=len(detected-act.ACTIVATED)
        result['changes']={'detected':len(detected),'activated':len(act.ACTIVATED),'deferred':deferred}
        farm_maintenance.add('detected',len(detected))
        farm_maintenance.add('deferred',deferred)
        from log_display import message
        message('UPDATE',f'Resource changes | detected={len(detected)} | activated={len(act.ACTIVATED)} | deferred={deferred}')
        r.atomic(control/'cycle_result.json',r.encode(result)); return result

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('action',choices=('cycle','schedule','activate','rollback','status'),nargs='?',default='schedule'); parser.add_argument('generation',nargs='?'); parser.add_argument('--console-report',action='store_true'); overlays=parser.add_mutually_exclusive_group(); overlays.add_argument('--visual',action='store_true',help='select a catalog overlay'); overlays.add_argument('--public',action='store_true',help='select a current public API overlay'); overlays.add_argument('--leaf',action='store_true',help='select an independent indexed asset overlay'); overlays.add_argument('--bundle',action='store_true',help='select a verified resource bundle overlay'); args=parser.parse_args()
    if (args.visual or args.public or args.leaf or args.bundle) and args.action not in ('activate','rollback'):parser.error('overlay selection requires activate or rollback')
    if args.action=='schedule':
        interval=int(os.getenv('MIRROR_CONTROL_INTERVAL','86400')); retry=int(os.getenv('MIRROR_RETRY_INTERVAL','300'))
        if min(interval,retry)<1: raise ValueError('interval')
        for sig in (signal.SIGINT,signal.SIGTERM): signal.signal(sig,lambda *_:scheduler.STOP.set())
        return scheduler.schedule('control',CONTROL,interval,retry,command=[sys.executable,'orchestrator.py','cycle'])
    graceful_signals()
    if args.action=='cycle': result=cycle()
    elif args.action in ('activate','rollback'):
        with exclusive(CONTROL/'.cycle.lock'),freeze_acquisition(),exclusive(REFRESH/'.refresh.lock'):
            prefix,loader=(act.VISUAL_PREFIX,act.load_visual) if args.visual else (act.PUBLIC_PREFIX,act.load_public) if args.public else (act.LEAF_PREFIX,act.load_leaf) if args.leaf else (act.BUNDLE_PREFIX,act.load_bundle) if args.bundle else ('',act.load)
            if prefix:
                gid=(act.pointer(CONTROL/(prefix+'staged.json')) if args.generation is None else None if args.generation=='baseline' else args.generation)
            else:gid=(r.Store(REFRESH).current() if args.generation is None else None if args.generation=='baseline' else args.generation)
            if gid is None and args.action!='rollback': raise ValueError('no staging generation')
            if args.action=='rollback' and args.generation is None: parser.error('rollback requires generation or baseline')
            result=act.select(gid,rollback=args.action=='rollback',prefix=prefix,loader=loader)
            if prefix and args.action=='rollback':r.atomic(CONTROL/(prefix+'staged.json'),r.encode({'generation':gid}))
    else:
        result={'active':saved(CONTROL/'active.json',{'generation':None}),'last_good':saved(CONTROL/'last_good.json',{'generation':None}),'previous_good':saved(CONTROL/'previous_good.json',{'generation':None}),'coverage':saved(CONTROL/'coverage.json',{}),'last_cycle':saved(CONTROL/'cycle_result.json',{}),'scheduler':saved(CONTROL/'control_status.json',{})}
    if args.console_report and args.action=='cycle':
        from log_display import report_record
        report_record('STAGING',result)
    else: print(json.dumps(result,indent=2))
    return 0
if __name__=='__main__': raise SystemExit(main())
