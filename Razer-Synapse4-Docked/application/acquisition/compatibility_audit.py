"""Explicit read-only frontend research. No recovery, retry or serving mutations."""
import hashlib
import http.client
import json
import re
import ssl
import time
from urllib.parse import urlsplit

import acquisition as a
import graph_discovery as g
import recovery

ORIGIN='https://apps.razer.com'
THX=tuple(ORIGIN+x for x in ('/sophie/','/sophie/index.html','/sophie/manifest.json','/sophie/service-worker.js'))
COMPARE=(ORIGIN+'/sophie-lite/',ORIGIN+'/sophie-lite/index.html',ORIGIN+'/app-launcher/')
SOURCES=tuple(ORIGIN+x for x in (
    '/alisha/static/js/main.67e15cc7.js',
    '/alisha/service-worker.js',
    '/alisha/workers/compiled-background-worker.js',
    '/alisha/static/js/648.9da018a8.chunk.js',
    '/alisha/static/js/754.02142c6d.chunk.js',
    '/synapse/assets/js/manifest.js',
    '/alisha/synapseAssets.json'))
FIXED=THX+(a.ALISHA_MAP,a.SHARED_INDEX,a.ALISHA_INDEX_ALIAS)
MAX_BODY=4*1024**2
MAX_REQUESTS=8


def local_body(inv,url):
    status,body=inv.body(url)
    if body is None and status=='not_indexed':
        item=recovery.read_record(recovery.ROOT,url)
        if item:
            path,rec,_=item
            if rec['bytes']<=MAX_BODY:
                try:
                    with path.open('rb') as f:body=f.read(MAX_BODY+1)
                    if len(body)==rec['bytes'] and hashlib.sha256(body).hexdigest()==rec['sha256']:
                        return 'verified_recovery',body
                except OSError:pass
            return 'local_integrity_unverified',None
    if body is not None and len(body)>MAX_BODY:return 'local_body_limit',None
    return status,body


def source_filters(body):
    """Find exact public literals, never extract or print arbitrary selectors."""
    if len(body)>MAX_BODY:return set(),0
    # JSON/JS may escape slashes. Match quoted strings, not prefixes of
    # dynamic expressions or extra query fields. This is audit-only evidence.
    plain=body.replace(b'\\/',b'/')
    refs=a.declared_asset_filters(plain)
    matches=re.findall(rb'''(["'`])((?:https://apps\.razer\.com)?/synapse/assets/index\.json\?filter=[^"'\x60\r\n]{1,256})\1''',plain)
    unknown=0
    for _,raw in matches:
        try:
            value=raw.decode('ascii')
            if not value.startswith('https://'):value=ORIGIN+value
            if value not in (a.FILTER_INDEX_URLS | {a.ALISHA_INDEX_ALIAS}):unknown+=1
        except UnicodeError:unknown+=1
    return refs,unknown


def describe(url,body,comparisons):
    result={'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest(),
            'payload':recovery.payload_hint(body[:4096])}
    if url in THX[:2]:
        result['same_as_other_local_frontend']=[u for u,h in comparisons.items() if h==result['sha256']]
        result['mentions_thx']=bool(re.search(rb'(?i)THX(?:\s+|&nbsp;)Spatial(?:\s+|&nbsp;)Audio',body))
        try:
            refs=g.extract(url,body)
            safe_scripts=set()
            other_scripts=0
            for ref,kind,*_ in refs:
                if kind!='html_asset':continue
                u=g.resolve(url,ref,set())
                if u and urlsplit(u).path.endswith(('.js','.mjs')):
                    if u.startswith(ORIGIN+'/sophie/'):safe_scripts.add(u)
                    else:other_scripts+=1
            result['same_scope_scripts']=len(safe_scripts)
            result['other_scope_scripts']=other_scripts
        except (ValueError,TypeError,UnicodeError):result['html_reference_review']='unavailable'
    if url==a.ALISHA_MAP:
        result['historical_sha256_match']=result['sha256']==a.STATIC_KNOWN[url][0]
        result['purpose']='historical_source_map'
    if url==a.ALISHA_INDEX_ALIAS:
        result['same_as_pinned_shared_index']=(len(body)==a.ALISHA_INDEX_BYTES and result['sha256']==a.ALISHA_INDEX_SHA256)
        if result['same_as_pinned_shared_index']:
            try:
                a.validate_static_bytes(a.SHARED_INDEX,body)
                result['shared_index_validation']='accepted'
                result['entries']=len(json.loads(body))
            except (ValueError,TypeError,KeyError,UnicodeError):result['shared_index_validation']='rejected'
    if url in a.FILTER_INDEX_URLS or url==a.SHARED_INDEX:
        try:
            a.validate_static_bytes(url,body)
            result['index_validation']='accepted'
            result['entries']=len(json.loads(body))
        except (ValueError,TypeError,KeyError,UnicodeError):result['index_validation']='rejected'
    return result


def probe(url, declared):
    if url not in FIXED and url not in (a.FILTER_INDEX_URLS & declared):
        raise ValueError('audit target not allowed')
    p=urlsplit(url);deadline=time.monotonic()+15
    c=recovery.PinnedHTTPS(p.hostname,timeout=10,context=ssl.create_default_context())
    try:
        c.request('GET',p.path+('?' + p.query if p.query else ''),
                  headers={'Accept':'*/*','Accept-Encoding':'identity','User-Agent':a.USER_AGENT})
        r=c.getresponse()
        media=r.getheader('Content-Type','').partition(';')[0].strip().lower()
        # Do not expose arbitrary response header values, cookies or locations.
        known_types={'text/html','text/javascript','application/javascript','application/json',
                     'application/manifest+json','text/plain','application/octet-stream'}
        out={'status':r.status,'content_type':media if media in known_types else 'other'}
        if r.status!=200:return out,None
        if r.getheader('Set-Cookie') or r.getheader('Content-Encoding','identity').lower()!='identity':
            out['body']='private_or_encoded_response';return out,None
        body=bytearray()
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0:raise TimeoutError('audit body deadline')
            if c.sock:c.sock.settimeout(min(remaining,10))
            chunk=r.read1(min(65536,MAX_BODY+1-len(body)))
            if not chunk:break
            body.extend(chunk)
            if len(body)>MAX_BODY:out['body']='size_limit';return out,None
        length=r.getheader('Content-Length')
        if length is not None and (not length.isdecimal() or int(length)!=len(body)):
            out['body']='length_mismatch';return out,None
        return out,bytes(body)
    except (OSError,ValueError,TypeError,http.client.HTTPException) as exc:
        return {'error':recovery.error_kind(exc)},None
    finally:c.close()


def run(upstream=False, *, inventory=None, transport=probe, observations=None):
    inv=inventory if inventory is not None else g.Inventory()
    compare={}
    for url in COMPARE:
        _,body=local_body(inv,url)
        if body is not None:compare[url]=hashlib.sha256(body).hexdigest()
    declared=set();sources=[]
    for url in SOURCES:
        status,body=local_body(inv,url)
        row={'source':url,'local':status}
        if body is not None:
            refs,unknown=source_filters(body)
            declared.update(refs)
            row.update(exact_public_filters=sorted(refs),unrecognized_literal_count=unknown,
                       exact_shared_index_alias_declared=bool(re.search(
                           rb'''(["'`])(?:https://apps\.razer\.com)?/synapse/assets/index\.json\?filter=synapseAssets\.json\1''',
                           body.replace(b'\\/',b'/'))))
        sources.append(row)
    # This length was observed in the client log. These are existing approved
    # selector spellings, NOT a reconstruction of the user's actual query.
    hints=sorted(u for u in a.FILTER_INDEX_URLS if len(urlsplit(u).query.removeprefix('filter='))==18)
    # An explicitly invoked audit may check a fixed allowlisted selector
    # that was observed in the new report, even if not independently declared.
    # Such an observation never becomes a serving/recovery authorization.
    if observations is None:
        import unresolved
        try: observations=unresolved.rows()
        except (OSError,ValueError,unresolved.sqlite3.Error): observations=[]
    observed=set()
    for row in observations:
        kind=row.get('query_kind','')
        if row.get('target')==a.SHARED_INDEX and isinstance(kind,str) and kind.startswith('exact:'):
            u=a.SHARED_INDEX+'?'+kind[6:]
            if u in a.FILTER_INDEX_URLS:observed.add(u)
    reviewed=declared|observed
    # Prioritize an actual observed fixed selector over other source literals.
    ordered=sorted(observed)+sorted(declared-observed)
    result={'mode':'read_only_upstream' if upstream else 'read_only_local',
            'maximum_upstream_requests':MAX_REQUESTS if upstream else 0,
            'sources':sources,'known_length_18_candidates_not_proof':hints,
            'exact_filters_from_verified_sources':sorted(declared),'observed_fixed_filters_audit_only':sorted(observed),'resources':[]}
    selected=ordered[:MAX_REQUESTS-len(FIXED)] if upstream else ordered
    targets=list(FIXED)+selected
    result['declared_filters_not_probed']=len(declared-set(selected)) if upstream else len(declared)
    result['reviewed_filters_not_probed']=len(reviewed-set(selected)) if upstream else len(reviewed)
    for url in targets:
        status,body=local_body(inv,url)
        row={'source':url,'local':status}
        if body is not None:row['local_content']=describe(url,body,compare)
        # The root may be served by the independently pinned local navigation
        # alias while remaining absent as a separate acquisition index entry.
        # Report byte evidence only; this audit does not exercise HTTP delivery.
        alias_body=None
        if url==THX[0] and body is None:
            from host_policy import THX_INDEX, THX_PIN, THX_BYTES
            alias_status,candidate=local_body(inv,THX_INDEX)
            if candidate is not None and len(candidate)==THX_BYTES and hashlib.sha256(candidate).hexdigest()==THX_PIN:
                alias_body=candidate
                row['local_navigation_alias']={'source':THX_INDEX,'local':alias_status,'bytes':THX_BYTES,'sha256':THX_PIN}
        shared_alias_body=None
        if url==a.ALISHA_INDEX_ALIAS:
            alias_status,candidate=local_body(inv,a.SHARED_INDEX)
            if candidate is not None and len(candidate)==a.ALISHA_INDEX_BYTES and hashlib.sha256(candidate).hexdigest()==a.ALISHA_INDEX_SHA256:
                shared_alias_body=candidate
                row['local_shared_index_alias']={'source':a.SHARED_INDEX,'local':alias_status,
                    'bytes':len(candidate),'sha256':a.ALISHA_INDEX_SHA256}
        if upstream:
            observation,remote=transport(url,reviewed)
            row['upstream']=observation
            if remote is not None:
                row['upstream_content']=describe(url,remote,compare)
                row['same_as_local']=body is not None and body==remote
                if alias_body is not None:row['same_as_local_navigation_alias']=alias_body==remote
                if shared_alias_body is not None:row['same_as_local_shared_index_alias']=shared_alias_body==remote
        result['resources'].append(row)
    result['index_snapshot_stable']=inv.stable()
    result['storage_modified']=False
    return result
