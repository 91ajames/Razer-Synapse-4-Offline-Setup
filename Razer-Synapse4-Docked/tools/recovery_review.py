"""Review missing resources and opt into one retry for selected SVG declarations."""
from collections import Counter, defaultdict
import hashlib
import json
import re
import sqlite3
import sys

REASONS={
    'svg_animation':'SVG animation', 'svg_css_function':'SVG CSS function',
    'svg_external_content':'SVG external reference', 'upstream_404':'Upstream 404',
    'upstream_403':'Upstream 403', 'dns_failure':'DNS resolution',
    'upstream_tls':'Upstream TLS', 'upstream_certificate':'Upstream certificate',
    'timeout':'Timeout', 'integrity':'Content integrity', 'mime_mismatch':'Media type',
    'other_svg':'Other SVG validation', 'other':'Other failures',
}
# Compare exact filenames only, within this public host. No target URL is synthesized.
MEDIA=re.compile(r'https://apps\.razer\.com/(?:[A-Za-z0-9_.-]{1,96}/){1,16}([A-Za-z0-9_-][A-Za-z0-9_.-]{0,180}\.svg)')
MAX_TARGETS=128
MAX_READ=32*1024**2
MAX_FILE=2*1024**2


def category(outcome,detail):
    if detail in REASONS:
        return detail
    if outcome in REASONS:
        return outcome
    return 'other_svg' if isinstance(detail,str) and detail.startswith('svg_') else 'other'


def breakdown(counts):
    # No arbitrary database values, paths or vendor messages in dashboard data.
    return [{'reason':text,'count':counts[key]} for key,text in REASONS.items() if counts.get(key)]


def summary(snapshot):
    scoped=set(snapshot['scoped'])
    failures={x['source']:x for x in snapshot['failed'] if x['source'] in scoped}
    states=Counter(x['state'] for x in failures.values())
    states['unattempted']=len(scoped)-len(failures)
    counts=Counter(category(x['outcome'],x['detail']) for x in failures.values() if x['state']=='suspended')
    return {'scope':snapshot['scope'],'missing':len(scoped),'outside':len(set(snapshot['missing'])-scoped),
            'states':dict(states),'suspensions':breakdown(counts)}


def _basename(url):
    if isinstance(url,str) and len(url)<=2048 and '/./' not in url and '/../' not in url:
        match=MEDIA.fullmatch(url)
        if match:
            return match[1]


def _name(value):
    return value if re.fullmatch('[a-zA-Z_][a-zA-Z0-9_-]{0,47}',value) else 'other'


def _animation(el):
    import activation as v
    tag=el.tag.rsplit('}',1)[-1]
    if tag in ('animate','animateTransform') and v._numeric_animation(el):
        return None
    attrs=el.attrib
    fields=set(attrs)-{'attributeName','attributeType','type','dur','begin','repeatCount','fill',
                       'from','to','values','keyTimes','keySplines','calcMode','additive'}
    clues=[]
    if fields:
        clues.append('extra '+','.join(sorted(_name(x.rsplit('}',1)[-1]) for x in fields)[:5]))
    if attrs.get('attributeType','XML')!='XML':
        clues.append('attributeType '+_name(attrs['attributeType']))
    if not ('values' in attrs or {'from','to'}<=attrs.keys()):
        clues.append('no values or from/to pair')
    if any(re.search(r'[a-zA-Z#]',attrs.get(k,'')) for k in ('values','from','to')):
        clues.append('non-numeric values')
    if 'begin' in attrs and not re.fullmatch(r'-?[.0-9]+(ms|s)?',attrs['begin']):
        clues.append('non-numeric start')
    if attrs.get('type'):
        clues.append(_name(attrs['type']))
    return ' · '.join([_name(tag),_name(attrs.get('attributeName','unspecified'))]+clues)


def explain(raw):
    """Return short syntax labels. Never render markup, expand entities or follow links."""
    import activation as v, recovery
    if not isinstance(raw,bytes) or not 0<len(raw)<=MAX_FILE:
        return 'size_limit',[]
    try:
        v._svg(raw)
        return 'accepted',[]
    except (ValueError,OverflowError,RecursionError) as exc:
        code=recovery.error_kind(exc)
    if code not in ('svg_animation','svg_css_function','svg_external_content'):
        return code,[]
    # Only examine markup already parsed by the release's XML reader.
    root=v._xml(raw)
    clues=set()
    for i,el in enumerate(root.iter()):
        if i>=100000 or len(clues)>=8:
            break
        tag=el.tag.rsplit('}',1)[-1]
        if code=='svg_animation' and tag.lower() in ('animate','animatetransform','animatemotion','set','animatecolor','discard','mpath'):
            text=_animation(el)
            if text:
                clues.add(text)
        elif code!='svg_animation':
            values=list(el.attrib.items())[:256]
            if tag=='style':
                values.append(('style',el.text or ''))
            for k,value in values:
                if len(clues)>=8:
                    break
                key=k.rsplit('}',1)[-1].lower()
                if code=='svg_css_function' and (key=='style' or key in v.CSS_PROPERTIES):
                    try:
                        text=v.LOCAL_URL.sub('',v._css_text(value))
                    except ValueError:
                        continue
                    for fn in re.finditer(r'(?<![A-Za-z0-9_-])([A-Za-z_-][A-Za-z0-9_-]{0,47})\s*\(',text):
                        if fn[1].lower() not in v.CSS_FUNCTIONS:
                            clues.add(_name(fn[1])+'()')
                        if len(clues)>=8:
                            break
                if code=='svg_external_content':
                    kind=None
                    if key=='base' or '\\' in value:
                        kind='base or escape'
                    elif key in ('href','src') and not v.FRAGMENT.fullmatch(value):
                        kind='embedded data' if value.strip().lower().startswith('data:') else 'non-fragment'
                    elif not v._local_svg_urls(value):
                        kind='non-local CSS URL'
                    if kind:
                        clues.add(_name(tag)+' · '+_name(key)+' · '+kind)
    return code,sorted(clues)[:8]


def inspect_local(snapshot, catalog, inv):
    """Compare digest-verified original index entries with suspended filenames."""
    scoped=set(snapshot['scoped'])
    targets=sorted((x for x in snapshot['failed'] if x['source'] in scoped and x['state']=='suspended'
        and category(x['outcome'],x['detail']) in ('svg_animation','svg_css_function','svg_external_content','other_svg')
        and _basename(x['source'])),key=lambda x:x['source'])
    wanted={_basename(x['source']) for x in targets[:MAX_TARGETS]}
    choices=defaultdict(list)
    for u,entry in inv.index.items():
        key=_basename(u)
        if key in wanted and isinstance(entry,dict) and entry.get('source')==u and entry.get('status',200)==200:
            choices[key].append(u)
    remaining=MAX_READ
    reads=0
    details={}
    result=[]
    for row in targets[:MAX_TARGETS]:
        u=row['source']
        key=_basename(u)
        expected=catalog.eligible(u) or {}
        entry={'file':key,'url':u,'reason':category(row['outcome'],row['detail']),'candidates':[], 'skipped':0}
        found=set()
        for path in sorted(choices[key]):
            if path==u:
                continue
            record=inv.index[path]
            size=record.get('bytes')
            if type(size) is not int or not 0<size<=min(remaining,MAX_FILE) or reads>=512:
                entry['skipped']+=1
                continue
            remaining-=size
            reads+=1
            state,raw=inv.body(path)
            if state!='verified' or not isinstance(raw,bytes) or len(raw)!=size:
                entry['skipped']+=1
                continue
            digest=hashlib.sha256(raw).hexdigest()
            if digest!=record.get('sha256'):
                entry['skipped']+=1
                continue
            if digest in found:
                continue
            found.add(digest)
            if digest not in details:
                details[digest]=explain(raw)
            outcome,clues=details[digest]
            if expected.get('bytes') not in (None,size) or expected.get('sha256') not in (None,digest):
                relation='declared size or SHA-256 differs'
            elif expected.get('sha256')==digest:
                relation='declared SHA-256 matches'
            else:
                relation='filename only'
            entry['candidates'].append({'path':path,'sha256':digest,'relation':relation,
                'verdict':outcome,'same_reason':outcome==entry['reason'],'clues':clues})
        result.append(entry)
    if not inv.stable():
        raise ValueError('Index changed')
    return {'targets':len(targets),'omitted':len(targets)-len(result),'rows':result}


def run(inspect=False):
    import recovery, graph_discovery as g
    try:
        cat=recovery.TypedCatalog()
        view=recovery.scoped_inventory(cat)
        info=summary(view)
        if inspect:
            index=g.a.PACKAGE_INDEX
            if index.is_symlink() or not 0<index.stat().st_size<=32*1024**2:
                raise ValueError('index')
            report=inspect_local(view,cat,g.Inventory())
    except (OSError,ValueError,TypeError,AttributeError,KeyError,RuntimeError,sqlite3.Error):
        print('Recovery review unavailable. Check the local indexes and retry when maintenance is idle.',file=sys.stderr)
        return 2
    print(f"Recovery review  |  {info['scope']}  |  {info['missing']} missing  |  {info['outside']} outside scope")
    print('  |  '.join(k+' '+str(n) for k,n in sorted(info['states'].items())))
    for item in info['suspensions']:
        print(f"{item['count']:>5}  {item['reason']}")
    if inspect:
        reproduced=accepted=0
        print('Local SVG comparison  |  Other paths are evidence only. No substitutions.')
        for entry in report['rows']:
            print(entry['url'],'|',entry['reason'])
            if not entry['candidates']:
                print('   No verified copy with this filename in the original index')
            if entry['skipped']:
                print('   Unverified or over limit:',entry['skipped'])
            reproduced+=any(c['same_reason'] for c in entry['candidates'])
            accepted+=any(c['verdict']=='accepted' for c in entry['candidates'])
            for c in entry['candidates']:
                print('  ',c['relation'],'|',c['verdict'],'|',', '.join(c['clues']) or 'no additional syntax details')
                print('  ',c['sha256'],c['path'])
        print('Same rejection reproduced for',reproduced,'of',report['targets'],'targets | omitted',report['omitted'])
        print('Local syntax passed for a same-name example for',accepted,'of',report['targets'],'targets. Target URLs remain unverified.')
    print('Local review only. No downloads, imports or retry changes.')
    return 0


def retry_candidates(snapshot,catalog,report):
    """A local example can justify a retry, never a URL alias or a successful download."""
    import retry_state
    scoped=set(snapshot['scoped'])
    failures={x['source']:x for x in snapshot['failed'] if x['state']=='suspended'
              and x['outcome']=='recovery_failed' and x['detail'] in ('svg_css_function','svg_animation')}
    approved={}
    for entry in report['rows']:
        url=entry['url']
        if url not in scoped or url not in failures or not _basename(url) or entry['skipped']:
            continue
        expected=catalog.eligible(url)
        if (not isinstance(expected,dict) or url in catalog.indexed or url in catalog.conflicts
            or not entry['candidates'] or any(c['verdict']!='accepted' or
                    c['relation'] not in ('filename only','declared SHA-256 matches') for c in entry['candidates'])):
            continue
        approved[url]=(retry_state.identity(url,expected),failures[url]['detail'])
    return approved


def recheck():
    import os,usage,recovery,retry_state
    import graph_discovery as g
    from operation import exclusive,Busy
    from tools.device_archive import idle
    try:
        if (usage.read_settings()['acquisition']!='automatic' or
                os.environ.get('MIRROR_RECOVERY_MODE') not in ('automatic','bypass')):
            print('Recovery is paused or offline. Settings unchanged.',file=sys.stderr)
            return 2
        with exclusive(usage.control()/'.cycle.lock'):
            ticket=idle()
            cat=recovery.TypedCatalog()
            snapshot=recovery.scoped_inventory(cat)
            path=g.a.PACKAGE_INDEX
            if path.is_symlink() or not 0<path.stat().st_size<=32*1024**2:
                raise ValueError('Index unavailable')
            report=inspect_local(snapshot,cat,g.Inventory())
            approved=retry_candidates(snapshot,cat,report)
            if ticket!=idle():
                raise ValueError('Server busy')
            with recovery.commit_guard(cat.root):
                candidates={u:pair for u,pair in approved.items() if not recovery.record_path(cat.root,u).exists()}
                queued=retry_state.reopen_svg(cat.root,candidates)
    except (Busy,OSError,ValueError,OverflowError,RecursionError,KeyError,TypeError,AttributeError,RuntimeError,sqlite3.Error):
        print('SVG recheck unavailable. Check local indexes and retry when idle.',file=sys.stderr)
        return 2
    print('Original SVG URLs reopened for one normal recovery attempt',len(queued))
    for url in queued:
        print('  ',url)
    print('No bytes substituted. Recovery must validate each original response. A failed recheck returns to suspension.')
    return 0


def reconcile_day(db,maintenance):
    """Independently sum the latest completed local date from the pass records."""
    import farm_maintenance as fm
    last=maintenance.get('last')
    if not last:
        return None
    date=fm.local_date(last['began'])
    day=date.isoformat()
    import datetime
    start=datetime.datetime.combine(date,datetime.time.min,tzinfo=fm.ZONE)
    end=start+datetime.timedelta(days=1)
    rows=db.execute('SELECT trigger,result,recovered FROM farm_runs WHERE began>=? AND began<?',
                    (int(start.timestamp()),int(end.timestamp()))).fetchall()
    if not rows or any(r[1]=='running' for r in rows):
        return None
    counts=Counter(r[0] for r in rows)
    known=all(type(r[2]) is int and r[2]>=0 for r in rows)
    n=sum(r[2] for r in rows) if known else None
    chart=maintenance['days'].get(day)
    totals=maintenance['recovered_files']
    return dict(day=day,retry=counts['retry'],recovered=n,passes=len(rows),
                match=(dict(counts)==chart and day in totals and totals[day]==n))


def reconcile():
    from contextlib import closing
    import time, data_farm as farm
    base=farm.BASE
    try:
        files=[base/n for n in ('traffic.json','resources.json','activity.sqlite3')]
        if (base.is_symlink() or any(p.is_symlink() or not p.is_file() for p in files) or
                any(p.stat().st_size>32*1024**2 for p in files[:2])):
            raise ValueError('Data Farm unavailable')
        traffic,resources=[json.loads(p.read_bytes()) for p in files[:2]]
        if (traffic['updated']!=resources['updated'] or not 0<=time.time()-traffic['updated']<=120 or
                traffic['maintenance'].get('current')):
            raise ValueError('Still updating')
        with closing(sqlite3.connect(files[-1].as_uri()+'?mode=ro',uri=True,timeout=3)) as db:
            db.execute('PRAGMA trusted_schema=OFF')
            row=reconcile_day(db,traffic['maintenance'])
        suspended,causes=farm.suspension_summary()
        good=(suspended is not None and suspended==resources.get('suspended') and causes==resources.get('suspension_reasons'))
        print('Suspended Now',resources.get('suspended'),' |  Current declarations',suspended,' | ', 'Match' if good else 'Refresh and check again')
        if row is None:
            print('No completed day available for comparison.')
            return 2
        print(row['day'],' |  Retry',row['retry'],' |  Recovered',row['recovered'] if row['recovered'] is not None else 'N/A',
              ' | ', 'Chart matches stored passes' if row['match'] else 'Refresh and check again')
        if row['recovered'] is None:
            print('At least one pass lacks a recorded measurement.')
            return 2
        return 0 if good and row['match'] else 1
    except (OSError,TypeError,KeyError,ValueError,OverflowError,AttributeError,RuntimeError,RecursionError,sqlite3.Error):
        print('Wait for maintenance to finish and Data Farm to refresh, then run recovery reconcile again.',file=sys.stderr)
        return 2
