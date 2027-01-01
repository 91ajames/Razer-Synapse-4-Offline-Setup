"""Independent read-only resource and recovery integrity auditing."""
import hashlib
import json
from collections import Counter, defaultdict
from urllib.parse import urlsplit
import acquisition as a


def digest(p, algorithm='sha256'):
    with p.open('rb') as f:
        return hashlib.file_digest(f, lambda: hashlib.new(algorithm, usedforsecurity=False) if algorithm == 'md5' else hashlib.sha256()).hexdigest()


def audit_resources(root, declarations):
    root = root.resolve()
    files = {}
    for p in sorted(root.rglob('*')):
        if p.is_symlink():
            raise ValueError('Symlink in resource collection: '+str(p))
        if p.is_file():
            files[p.relative_to(root).as_posix()] = {'bytes':p.stat().st_size,'sha256':digest(p)}
    def read(name):
        result=json.loads((root/name).read_text())
        if not isinstance(result,dict): raise ValueError('Invalid index: '+name)
        return result
    indexes = {name:read(name) for name in ('package_integrity.json','api_integrity.json','visual_integrity.json')}
    rows=[]; byurl=defaultdict(list); referenced=set()
    for name, index in indexes.items():
        for key, rec in sorted(index.items()):
            url=rec.get('source','') if isinstance(rec,dict) else ''
            row={'index':name,'url':url,'key':key,'status':'invalid_record'}
            if isinstance(rec,dict) and isinstance(url,str):
                p=urlsplit(url)
                if p.scheme in ('https','http') and p.netloc in declarations.TLS_HOSTS and not p.fragment and p.path.startswith('/') and (key==url if name!='visual_integrity.json' else key==p.path and p.netloc==declarations.CDN):
                    h=hashlib.sha256(url.encode()).hexdigest()
                    if name=='api_integrity.json': rel=f'{p.netloc}/{h}.json'
                    elif name=='package_integrity.json' and p.netloc==declarations.APP_HOST: rel=f'{p.netloc}/{h}.resource'
                    else: rel=('http/' if p.scheme=='http' else '')+p.netloc+p.path
                    if all(part not in ('','.','..') for part in rel.split('/')):
                        row['path']=rel; referenced.add(rel); actual=files.get(rel)
                        row['status']='missing_file' if actual is None else 'verified' if actual['bytes']==rec.get('bytes') and actual['sha256']==rec.get('sha256') else 'integrity_mismatch'
                        if actual: row.update(actual)
            rows.append(row); byurl[url].append(row)
    def coverage(url, expected=None, size=None):
        matches=[r for r in byurl[url] if r['status']=='verified']
        if not matches: return 'not_verified'
        return 'verified' if any((expected is None or r['sha256']==expected) and (size is None or r['bytes']==size) for r in matches) else 'different_revision_or_size'
    archives=[]; archived=defaultdict(set)
    for dirname, payload in [('manifest_snapshots','original.json'),('application_snapshots','original.resource')]:
        for rel in sorted(files):
            if not rel.startswith(dirname+'/') or not rel.endswith('/'+payload): continue
            parts=rel.split('/'); row={'path':rel,'status':'invalid_archive'}
            try:
                if len(parts)!=4: raise ValueError('layout')
                meta=read('/'.join(parts[:-1]+['metadata.json'])); url=meta['source']; actual=files[rel]
                if hashlib.sha256(url.encode()).hexdigest()!=parts[1] or parts[2]!=actual['sha256'] or meta.get('sha256')!=actual['sha256'] or meta.get('bytes')!=actual['bytes']: raise ValueError('identity')
                row.update(url=url,sha256=actual['sha256'],bytes=actual['bytes'],status='verified'); archived[url].add(actual['sha256'])
            except (OSError,ValueError,KeyError,TypeError): pass
            archives.append(row)
    checks=[]
    # Keep the historical research_hashes report key for existing evidence consumers.
    for group, mapping in [('expected_sizes',{u:(None,s) for u,s in declarations.EXPECTED.items()}),('module_hashes',{u:(x[1],x[0]) for u,x in declarations.MODULES.items()}),('known_static',{u:(x[0],x[1]) for u,x in declarations.STATIC_KNOWN.items()}),('manifest_hashes',{'https://'+declarations.APP_HOST+'/'+u:(h,None) for u,h in declarations.MANIFEST_HASHES.items()}),('research_hashes',{u:(h,declarations.HISTORICAL_RESOURCE_SIZES.get(u)) for u,h in declarations.HISTORICAL_RESOURCE_HASHES.items()})]:
        for u,(h,s) in sorted(mapping.items()):
            checks.append({'group':group,'url':u,'expected_sha256':h,'expected_bytes':s,'active':coverage(u,h,s),'archive_hash_match':bool(h and h in archived[u])})
    groups=defaultdict(list)
    for rel,info in files.items(): groups[(info['sha256'],info['bytes'])].append(rel)
    duplicates=[{'sha256':h,'bytes_each':s,'paths':paths} for (h,s),paths in sorted(groups.items()) if len(paths)>1]
    # Audit exact revision-qualified files independently of acquisition's mutable registry.
    revisions=[]; md5_cache={}
    for base, revs in sorted(declarations.STATIC_REVISIONS.items()):
        for rev in sorted(revs):
            u=base+'?__WB_REVISION__='+rev; pin=declarations.ORIGIN_REVISION_ALIASES.get(u); result='not_verified'; matched=None
            candidates=[u,base]
            if pin: candidates.append(base.removesuffix('index.html'))
            if base=='https://apps.razer.com/natalie/index.html': candidates.append('https://apps.razer.com/natalie/')
            for c in dict.fromkeys(candidates):
                for r in byurl[c]:
                    if r['status']!='verified': continue
                    if pin: ok=r['sha256']==pin
                    elif len(rev)==32:
                        rel=r['path']
                        if rel not in md5_cache: md5_cache[rel]=digest(root/rel,'md5')
                        ok=md5_cache[rel]==rev.lower()
                    else: ok=c==u
                    if ok: result='exact_indexed' if c==u else 'verified_base_alias'; matched=c; break
                if matched: break
            revisions.append({'url':u,'status':result,'matched_url':matched})
    return {'schema':1,'files':len(files),'logical_bytes':sum(x['bytes'] for x in files.values()),'index_counts':dict(Counter(r['status'] for r in rows)),'index_records':rows,'unindexed_paths':sorted(set(files)-referenced),'archive_counts':dict(Counter(r['status'] for r in archives)),'archives':archives,'declaration_checks':checks,'historical_revision_counts':dict(Counter(r['status'] for r in revisions)),'historical_revisions':revisions,'duplicate_groups':duplicates,'duplicate_logical_bytes':sum(r['bytes_each']*(len(r['paths'])-1) for r in duplicates),'unique_content_groups':len(groups)}


import recovery as r

def audit_recovery(root):
    with r.commit_guard(root):
        return _audit_recovery(root)


def _audit_recovery(root):
    rows=[]; invalid=0; referenced=set()
    for p in sorted((root/'records').glob('*.json')):
        try:
            if p.is_symlink() or p.stat().st_size>16384: raise ValueError('unsafe metadata')
            rec=json.loads(p.read_bytes());url=rec['source'];item=r.read_record(root,url)
            if not item or r.record_path(root,url)!=p: raise ValueError('invalid record')
            actual=r.digest(item[0]); ok=actual=={'bytes':rec['bytes'],'sha256':rec['sha256']};referenced.add(rec['sha256'])
            rows.append({'source':url,'bytes':rec['bytes'],'sha256':rec['sha256'],'verification':rec.get('verification'),'pass':ok})
        except (OSError,ValueError,KeyError,TypeError,AttributeError):invalid+=1
    objects=[p for p in (root/'objects').glob('*') if p.is_file() and not p.is_symlink()]
    return {'schema':1,'records':rows,'counts':{'verified':sum(x['pass'] for x in rows),'failed':sum(not x['pass'] for x in rows)+invalid,'invalid_metadata':invalid,'objects':len(objects),'orphan_objects':sum(p.name not in referenced for p in objects),'object_bytes':sum(p.stat().st_size for p in objects)}}

def inventory_summary(root,declarations):
    data=audit_resources(root,declarations)
    counts=data['index_counts']; archives=data['archive_counts']
    invalid=sum(n for k,n in counts.items() if k!='verified')+sum(n for k,n in archives.items() if k!='verified')
    if not sum(counts.values()): invalid+=1
    return {'files':data['files'],'logical_bytes':data['logical_bytes'],'indexes':counts,'archives':archives,'invalid':invalid,'historical_revision_counts':data['historical_revision_counts']}

if __name__ == '__main__':
    import argparse
    parser=argparse.ArgumentParser(description='Read-only integrity audit')
    parser.add_argument('scope',choices=('resources','recovery'))
    args=parser.parse_args()
    if args.scope=='resources':
        print(json.dumps(audit_resources(a.RESOURCE_ROOT,a),indent=2,sort_keys=True))
    else:
        result=audit_recovery(r.ROOT);print(json.dumps(result,indent=2));raise SystemExit(bool(result['counts']['failed']))
