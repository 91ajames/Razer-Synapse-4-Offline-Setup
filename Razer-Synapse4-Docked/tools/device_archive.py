"""Local archive evidence. Never import objects, launch installers or change recovery state."""
from collections import Counter, defaultdict
from pathlib import Path
import hashlib
import json
import os
import re
import sqlite3
import stat

KINDS = ('driver','firmware','middleware','manifest','application','other')
ROLES = ('data','discovery','graph','recovery','refresh')


def family(record):
    if record['kind'] in ('manifest','application'):
        return record['kind']
    names = ' '.join(record['names']).lower()
    if 'firmware' in names or 'fwupdater' in names:
        return 'firmware'
    if re.search('pid[0-9a-f]{4}drv',names):
        return 'driver'
    if any(s in names for s in ('.dll','thx','preset','middleware')):
        return 'middleware'
    return 'other'


def evidence(item, digest, index, recovered, failures):
    """Keep every URL and revision distinct. An index entry is never a byte check."""
    paths=[]
    for url in item['urls']:
        found=[]
        for role, row in (('Original',index.get(url)),('Recovery',recovered.get(url))):
            if not isinstance(row,dict) or row.get('source')!=url or row.get('status',200)!=200:
                continue
            h=row.get('sha256')
            if not isinstance(h,str) or not re.fullmatch('[a-f0-9]{64}',h):
                continue
            if type(row.get('bytes')) is not int or row['bytes']<=0:
                continue
            found.append({'store':role,'match':h==digest and row['bytes']==item['bytes'],
                          'sha256':h,'bytes':row['bytes']})
        source={'url':url,'entries':found}
        old=failures.get(url)
        if old and not any(x['match'] for x in found):
            n=old[1]
            if type(n) is int and 0<=n<=1000000:
                source['failures']=n
                source['retry_history']='Review' if n==0 else 'Retry limit reached' if n>=3 else 'Attempt recorded'
                source['reason']=reason(old[3],old[4])
        paths.append(source)
    return paths


def reason(outcome, detail):
    # Keep stored errors, URLs and any arbitrary strings out of the response.
    labels={'upstream_403':'Upstream 403','upstream_404':'Upstream 404',
            'dns_failure':'DNS failure','dns':'DNS failure','dns_error':'DNS failure',
            'svg_external_content':'External SVG content','svg_policy_recheck':'SVG review',
            'validation_failed':'Validation failed','timeout':'Timeout',
            'network_error':'Network error','integrity_failed':'Integrity check failed'}
    from tools.recovery_review import REASONS
    return labels.get(detail) or labels.get(outcome) or REASONS.get(detail) or 'Recovery attempt recorded'


def attach(data):
    """Cheap, read-only metadata lookup, restricted to catalog URLs."""
    import graph_discovery as g, recovery, retry_state
    items=data['files']
    for record in items.values():
        record['family']=family(record)
    from tools import device_preserve
    try:
        saved=device_preserve.inventory(device_preserve.BASE,items)
        data['preserved_count']=len(saved)
        for h,r in items.items():
            r['preserved']=h in saved
    except (OSError,ValueError,KeyError,TypeError):
        data['preserved_count']=None
        for r in items.values():
            r.pop('preserved',None)
    data['archive_summary']=None
    try:
        path=g.a.PACKAGE_INDEX
        if path.is_symlink() or not 0<path.stat().st_size<=32*1024**2:
            return
        inv=g.Inventory()
        if not isinstance(inv.index,dict):
            return
        urls={u for r in items.values() for u in r['urls']}
        recovered={}
        for url in sorted(urls):
            row=recovery.read_record(recovery.ROOT,url)
            if row:
                recovered[url]=row[1]
        try:
            failures=retry_state.rows(recovery.ROOT)
        except (OSError,sqlite3.Error,ValueError):
            failures={}
        if not inv.stable():
            return
        summary=Counter()
        for digest,record in items.items():
            locations=evidence(record,digest,inv.index,recovered,failures)
            entries=[e for u in locations for e in u['entries']]
            state=('indexed' if any(e['match'] for e in entries) else 'different' if entries
                   else 'unlisted' if locations else 'no_url')
            record.update(locations=locations,local_state=state)
            summary[state]+=1
        data['archive_summary']=dict(summary)
    except (OSError,ValueError,TypeError,AttributeError,OverflowError,RecursionError,sqlite3.Error):
        # A temporarily unavailable index leaves the static catalog usable.
        for record in items.values():
            record.pop('locations',None)
            record.pop('local_state',None)


def stamp(info):
    return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def candidates(roots, sizes):
    """Never follow a symbolic link. Scan only regular files of possible lengths."""
    result={}
    def failed(error):
        raise error
    count=0
    for role,base in roots.items():
        if (not base.is_dir() or any(is_link(p.lstat()) for p in (base,*base.parents))):
            raise ValueError('Archive folder unavailable')
        for parent,dirs,files in os.walk(base,followlinks=False,onerror=failed):
            if role=='discovery' and Path(parent)==base/'device-archive':
                # A pending batch is never a published object, even during the final recheck.
                dirs[:]=[n for n in dirs if not n.startswith('.incoming-') or (Path(parent)/n).is_symlink()]
            for name in dirs+files:
                count+=1
                if count>500000:
                    raise ValueError('Folder exceeds review limit')
                path=Path(parent)/name
                info=path.lstat()
                if is_link(info):
                    raise ValueError('Link in review folder')
                if stat.S_ISREG(info.st_mode) and info.st_size in sizes:
                    result[(role,path)]=stamp(info)
    return result


def is_link(info):
    return (stat.S_ISLNK(info.st_mode) or
            bool(getattr(info,'st_file_attributes',0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))


def file_hash(stream):
    stream.seek(0)
    h=hashlib.sha256()
    for block in iter(lambda:stream.read(1024**2), b''):
        h.update(block)
    return h.hexdigest()


def checked_file(path, expected):
    if is_link(path.lstat()):
        raise ValueError('Unsafe input')
    flags=(os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_BINARY',0))
    f=os.fdopen(os.open(path,flags),'rb')
    info=os.fstat(f.fileno())
    if not stat.S_ISREG(info.st_mode) or stamp(info)!=expected:
        f.close()
        raise ValueError('Archive changed')
    return f


def scan(items, roots, inspect=False, locations=None):
    """Compute a content match once per identity, even when several names share it."""
    sizes={r['bytes'] for r in items.values() if type(r['bytes']) is int and r['bytes']>0}
    before=candidates(roots,sizes)
    found=defaultdict(set)
    inspections={}
    for (role,path),previous in before.items():
        with checked_file(path,previous) as f:
            digest=file_hash(f)
            if digest in items and items[digest]['bytes']==previous[2]:
                found[digest].add(role)
                if locations is not None:
                    locations.setdefault(digest,(path,previous))
                if inspect and digest not in inspections:
                    from tools.device_inspect import examine
                    inspections[digest]=examine(f,items[digest])
            if stamp(os.fstat(f.fileno()))!=previous:
                raise ValueError('Content changed during verification')
    if before!=candidates(roots,sizes):
        raise ValueError('Archive changed during verification')
    return {h:sorted(roles) for h,roles in found.items()}, inspections


def idle():
    import usage
    root=usage.control()
    file=root/'maintenance_status.json'
    if file.is_symlink() or file.stat().st_size>1024**2:
        raise ValueError('Maintenance status unavailable')
    raw=file.read_bytes()
    if json.loads(raw).get('state')!='idle' or (root/'maintenance.request').exists():
        raise ValueError('Maintenance in progress')
    return raw


def recovery_status(items):
    import recovery
    catalog=recovery.TypedCatalog()
    snapshot=recovery.scoped_inventory(catalog)
    missing=set(snapshot['missing'])
    scoped=set(snapshot['scoped'])
    failed={x['source']:x for x in snapshot['failed']}
    report={'scope':snapshot['scope'],'missing_in_scope':len(scoped),
            'outside_scope':len(missing-scoped),'states':dict(Counter(x['state'] for x in failed.values()))}
    for h,r in items.items():
        for row in r.get('locations',()):
            url=row['url']
            if url in catalog.conflicts:
                row['scope']='declaration conflict'
            elif url in missing:
                row['scope']='in scope' if url in scoped else 'outside scope'
            if url in failed:
                err=failed[url]
                row.update(state=err['state'],failures=err['failures'],reason=reason(err['outcome'],err['detail']))
            expected=catalog.eligible(url) or {}
            if expected.get('sha256') not in (None,h) or expected.get('bytes') not in (None,r['bytes']):
                row['declaration_mismatch']=True
    return report


def select(data,pid):
    if not pid:
        return data['files']
    d=data['devices'].get(pid)
    if not d:
        raise ValueError('Unknown product')
    return {h:r for h,r in data['files'].items() if h in d['packages'] or
            d['model'] in r['products'] or pid in r['products']}


def audit(data,pid=None,folder=None):
    items=select(data,pid)
    result={'schema':1,'model':pid,'records':{},'counts':{}}
    if folder is None:
        ticket=idle()
        attach(data)
        if data.get('archive_summary') is None:
            raise ValueError('Original index unavailable')
        result['recovery']=recovery_status(items)
        roots={name:Path('/')/name for name in ROLES}
    else:
        roots={'archive':Path(folder)}
    matches,inspections=scan(items,roots,folder is not None)
    if folder is None and idle()!=ticket:
        raise ValueError('Maintenance changed')
    counts=Counter(matched=0,absent=0,unique_bytes=0)
    for h,r in sorted(items.items()):
        found=matches.get(h,[])
        entry={'kind':r['kind'],'family':family(r),'names':r['names'],'bytes':r['bytes'],
               'products':r['products'],'referenced_by':r.get('referenced_by',[]),'versions':r['versions'],'expected':r['expected'],'association':r.get('association',''),
               'urls':r['urls'],'sources':r['sources'],'matching_stores':found}
        if 'locations' in r:
            entry['index']=r['locations']
        if 'preserved' in r:
            entry['preserved']=r['preserved']
        if h in inspections:
            entry['inspection']=inspections[h]
        result['records'][h]=entry
        counts['matched' if found else 'absent']+=1
        if found:
            counts['unique_bytes']+=r['bytes']
    result['counts']=dict(counts,total=len(items))
    return result


def report(result):
    counts=result['counts']
    print('Read-only device archive review')
    print(f"{counts.get('matched',0)} of {counts['total']} hashes matched  |  {counts.get('absent',0)} absent  |  {counts.get('unique_bytes',0):,} unique bytes")
    if 'recovery' in result:
        r=result['recovery']
        print(f"Recovery scope {r['scope']}  |  {r['missing_in_scope']} missing in scope  |  {r['outside_scope']} outside")
        print('  '.join(f'{k} {v}' for k,v in r['states'].items()))
    for h,r in result['records'].items():
        print(h,' | ',r['kind'],' | ',', '.join(r['names']),' | ',', '.join(r['matching_stores']) or 'absent')
        for u in r.get('index',[]):
            if 'state' in u or u.get('declaration_mismatch'):
                print('   ',u['url'],u.get('state',''),u.get('reason',''),u.get('failures',''),
                      'different declaration' if u.get('declaration_mismatch') else '')
        if 'inspection' in r:
            v=r['inspection']
            print('   ',v['format'],v['listing'],v.get('machine',''),v.get('signature',''))


def compare(items, server, source):
    """One decision per known digest. A comparison never imports, repairs or activates."""
    live=server['records']
    if (server.get('schema')!=1 or live.keys()!=items.keys() or not source.keys()<=items.keys()
            or server['counts']['total']!=len(items)):
        raise ValueError('Catalog mismatch')
    counts=Counter()
    decisions={}
    byte_counts=Counter()
    for digest,ref in sorted(items.items()):
        remote=live[digest]
        if (any(ref[k]!=remote.get(k) for k in ('bytes','kind','urls','names'))
                or not set(remote['matching_stores'])<=set(ROLES)):
            raise ValueError('Unexpected server inventory')
        found=bool(remote['matching_stores'])
        local=digest in source
        entries=remote.get('index',[])
        if ref['kind'] in ('historical','quarantine','unresolved'):
            reason=ref['kind']
        elif found:
            reason='already_present'
        elif not local:
            reason='source_absent'
        elif not ref['urls'] or sorted(x.get('url') for x in entries)!=sorted(ref['urls']):
            reason='incomplete_index'
        elif ref['collision']:
            reason='name_collision'
        elif ref.get('role_review'):
            reason='role_review'
        elif any(x.get('scope')=='declaration conflict' or x.get('declaration_mismatch') or
                 x.get('entries') for x in entries):
            reason='check_revision'
        elif any(x.get('state')=='suspended' for x in entries):
            reason='suspended'
        else:
            reason='review_only'
        row=dict(remote,source_matched=local,decision=reason)
        decisions[digest]=row
        counts[reason]+=1
        byte_counts[reason]+=ref['bytes']
    return {'schema':1,'read_only':True,'model':server.get('model'),'records':decisions,
            'counts':dict(counts),'bytes':dict(byte_counts),'total':len(items),
            'source_matched':len(source),'server_matched':sum(bool(x['matching_stores']) for x in live.values())}


def compare_folder(data, pid, folder, locations=None):
    import host
    items=select(data,pid)
    conf=host.read_config()
    host.active(conf)
    command=['exec',host.NAME,'razer','devices','--audit','--json']
    if pid:
        command.append(pid)
    p=host.call(*command,check=False,capture=True)
    if p.returncode or len(p.stdout)>16*1024**2:
        raise ValueError('Server audit unavailable')
    # The discovery directory stays on the host. No host path is sent into Docker.
    server=json.loads(p.stdout)
    source,_=scan(items,{'archive':Path(folder)},locations=locations)
    result=compare(items,server,source)
    from tools.device_preserve import choose
    normal=set(choose(data,result))
    extended=set(choose(data,result,True))
    result['eligible']={label:{'count':len(keys),'bytes':sum(items[h]['bytes'] for h in keys)}
                        for label,keys in [('default',normal),('with_revisions',extended)]}
    for h,record in result['records'].items():
        record['preserve']='default' if h in normal else 'revision' if h in extended else 'excluded'
    return result


def comparison_report(result):
    print(f"Read-only comparison  |  {result['total']} identities  |  {result['source_matched']} in folder  |  {result['server_matched']} on server")
    for reason,n in sorted(result['counts'].items()):
        print(f"  {reason:20} {n:>5}   {result['bytes'][reason]:>15,} bytes")
    for k,label in [('default','Eligible resources'),('with_revisions','Total with distinct revisions')]:
        if k in result.get('eligible',{}):
            item=result['eligible'][k]
            print(f"  {label}  |  {item['count']} objects  |  {item['bytes']:,} bytes")
    print('Each digest is counted once. No files imported, activated or queued.')
    print('Use --json for URLs, revisions, SHA-256, matched stores and individual decisions.')
