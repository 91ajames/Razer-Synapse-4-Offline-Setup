"""Bounded, privacy-minimized observation history; never an acquisition input."""
import contextlib
import datetime
import re
import sqlite3
from urllib.parse import urlsplit

import acquisition as a
import usage

DB = 'unresolved_public.sqlite3'
LIMIT = 512
MAX_COUNT = 2**31-1
REVIEWED = frozenset({
    'https://apps.razer.com/sophie/',
    'https://apps.razer.com/sophie/index.html',
    'https://apps.razer.com/sophie/manifest.json',
    'https://apps.razer.com/sophie/service-worker.js',
    'https://apps.razer.com/api/',
    a.SHARED_INDEX, a.ALISHA_MAP,
})
REASONS = frozenset({'local_404', 'no_independent_declaration', 'conflicting_declaration'})
KINDS = frozenset({'none', 'cache_buster', 'workbox_revision', 'filter_unrecognized', 'other'})
GROUP = '[unlisted public-shaped path; not retained]'


def public_label(host, path):
    # Persist exact names only when reviewed/bundled. Even a public-looking
    # arbitrary client path can contain an identifier; aggregate those instead.
    from diagnostics import declared_log_target, observed_public_path, STRICT_LOG_PRIVACY
    import recovery
    if host not in recovery.HOSTS or not observed_public_path(host,path):
        return None
    url = 'https://' + host + path
    if STRICT_LOG_PRIVACY(path,recovery.EmptyHeaders(),host): return None
    if url in REVIEWED or (recovery.safe_url(url) and recovery.scope(url,{url}) and declared_log_target(host+path)):
        return url
    if recovery.scope(url,{url}):
        return 'https://' + host + '/' + GROUP
    return None


def query_kind(url, query):
    if not query: return 'none'
    if url == a.SHARED_INDEX:
        if url+'?'+query in (a.FILTER_INDEX_URLS | {a.ALISHA_INDEX_ALIAS}):
            return 'exact:'+query  # fixed, finite public selectors only
        if query.startswith('filter='): return 'filter_unrecognized'
    if re.fullmatch(r'(?:d|_|t|timestamp)=[0-9]{13}',query): return 'cache_buster'
    if re.fullmatch(r'__WB_REVISION__=[A-Fa-f0-9]{1,128}',query): return 'workbox_revision'
    return 'other'


def allowed_row(label, kind, reason):
    if reason not in REASONS or not isinstance(label,str) or not isinstance(kind,str): return False
    if kind not in KINDS:
        if label != a.SHARED_INDEX or not kind.startswith('exact:') or label+'?'+kind[6:] not in (a.FILTER_INDEX_URLS | {a.ALISHA_INDEX_ALIAS}):
            return False
    if reason!='local_404' and kind!='none': return False
    from recovery import HOSTS
    if label in {'https://'+h+'/'+GROUP for h in HOSTS}: return True
    try:
        p=urlsplit(label)
        return not p.query and not p.fragment and public_label(p.netloc,p.path)==label
    except (ValueError,TypeError): return False


def note(label, kind, reason, root=None):
    if not label or not allowed_row(label,kind,reason): return False
    root = usage.control() if root is None else root
    path = root / DB
    try:
        if not root.is_dir() or path.is_symlink(): return False
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
        with contextlib.closing(sqlite3.connect(path,timeout=.25)) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS observations (target TEXT, query_kind TEXT, reason TEXT, count INTEGER NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY(target,query_kind,reason))')
            db.execute('BEGIN IMMEDIATE')
            key=(label,kind,reason)
            if db.execute('SELECT 1 FROM observations WHERE target=? AND query_kind=? AND reason=?',key).fetchone():
                db.execute('UPDATE observations SET count=min(count+1,?),last_seen=? WHERE target=? AND query_kind=? AND reason=?',(MAX_COUNT,stamp,*key))
            else:
                if db.execute('SELECT count(*) FROM observations').fetchone()[0]>=LIMIT:
                    db.execute('DELETE FROM observations WHERE rowid=(SELECT rowid FROM observations ORDER BY last_seen,rowid LIMIT 1)')
                db.execute('INSERT INTO observations VALUES (?,?,?,1,?,?)',(*key,stamp,stamp))
        return True
    except (OSError,sqlite3.Error,ValueError): return False


def observe_http(handler, status, info):
    # Only genuine HTTPS GET/HEAD misses; never account, telemetry, POST,
    # cookie-bearing, protected, corrupt, pending or mismatched-host traffic.
    if status!=404 or info.get('transport')!='https' or info.get('method') not in ('GET','HEAD') or info.get('category')!='unresolved_resource':
        return False
    from diagnostics import STRICT_LOG_PRIVACY
    host=info.get('host'); target=getattr(handler,'path','')
    if not isinstance(target,str) or len(target)>4096 or STRICT_LOG_PRIVACY(target,handler.headers,host): return False
    if host!=getattr(handler.connection,'mirror_name',None): return False
    raw=getattr(handler,'requestline','').split()
    if len(raw)!=3 or raw[1]!=target: return False
    path,sep,query=target.partition('?')
    if '#' in target or info.get('public_path')!=path or info.get('protected_query'): return False
    label=public_label(host,path)
    return note(label,query_kind('https://'+host+path,query) if sep else 'none','local_404') if label else False


def observe_worker(url,detail):
    if detail not in ('no_independent_declaration','conflicting_declaration'):return False
    import recovery
    if not recovery.safe_url(url):return False
    p=urlsplit(url)
    return note(public_label(p.netloc,p.path),'none',detail)


def rows(root=None):
    root=usage.control() if root is None else root
    path=root/DB
    if path.is_symlink():raise ValueError('unsafe unresolved inventory')
    if not path.exists():return []
    result=[]
    with contextlib.closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
        for label,kind,reason,count,first,last in db.execute('SELECT target,query_kind,reason,count,first_seen,last_seen FROM observations ORDER BY last_seen DESC,target,reason LIMIT ?', (LIMIT,)):
            if not allowed_row(label,kind,reason) or type(count) is not int or not 1<=count<=MAX_COUNT: continue
            if not all(isinstance(t,str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} UTC',t) for t in (first,last)):continue
            result.append({'target':label,'query_kind':kind,'reason':reason,'count':count,'first_seen':first,'last_seen':last})
    return result
