"""Resource-level maintenance preferences and shared verified delivery inventory."""
import datetime as dt
import functools
import os
import re
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

MAX_ROWS = 30000
WEEK = 7 * 86400
CONFIG = 'maintenance_preferences.json'
DB = 'requested_resources.sqlite3'
SWEEP = 'recovery_sweep.json'
DEFAULTS = {'scope': 'requested', 'acquisition': 'automatic'}
# Retain the inert on-disk field until the current rollback-compatible format
# can be retired. The active preferences and both fixed ceilings ignore it.
_ROLLBACK_STORAGE_KEY = 'storage_gib'


def control():
    return Path(os.environ.get('MIRROR_CONTROL_DIR', '/control'))


def resume_devices(root, now):
    """Remember the last pre-shutdown report only when the gap spans a full week."""
    import refresh
    try:
        last = refresh.read_json(root/'traffic.json', 32*1024**2)['updated']
        if type(last) is int and 0 < last <= now-WEEK:
            refresh.atomic(root/'device-grace.json', refresh.encode(dict(last=last, until=now+WEEK)))
    except (OSError, ValueError, TypeError, KeyError):
        return


def device_grace(root, now):
    import refresh
    try:
        row = refresh.read_json(root/'data-farm'/'device-grace.json', 1024)
        if (type(row['last']) is int and type(row['until']) is int and
                0 < row['last'] <= now-WEEK and now <= row['until'] <= now+WEEK):
            return row['last']
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return None


def _validate_preferences(obj):
    if (not isinstance(obj,dict) or set(obj) != set(DEFAULTS)
            or obj['scope'] not in ('requested','full')
            or obj['acquisition'] not in ('automatic','paused')):
        raise ValueError('invalid maintenance preferences')
    return obj


def _read_preferences(root):
    from refresh import read_json
    path = root / CONFIG
    if not path.exists() and not path.is_symlink():
        return dict(DEFAULTS), 4
    row = read_json(path, 4096)
    if not isinstance(row,dict): raise ValueError('invalid maintenance preferences')
    legacy = row.pop(_ROLLBACK_STORAGE_KEY, 4)
    if type(legacy) is not int or not 1 <= legacy <= 64:
        raise ValueError('invalid maintenance preferences')
    return _validate_preferences(row), legacy


def read_settings(root=None):
    return _read_preferences(control() if root is None else root)[0]


def configure(root=None, **changes):
    from refresh import atomic, encode
    from operation import exclusive
    root = control() if root is None else root
    if not set(changes) <= set(DEFAULTS):
        raise ValueError('only scope and acquisition are configurable')
    with exclusive(root / '.maintenance_preferences.lock'):
        row, legacy = _read_preferences(root)
        row.update(changes)
        _validate_preferences(row)
        # The immediate predecessor requires the legacy field when reading this
        # file. Preserve its value without exposing it as a preference.
        atomic(root / CONFIG, encode({**row, _ROLLBACK_STORAGE_KEY: legacy}))
    return row


def public_source(url):
    """Accept only independently verified public resource identities, never raw client targets."""
    import acquisition as a
    import graph_discovery as g
    import compatibility as c
    if not isinstance(url,str) or len(url)>8192 or a.private_device_url(url): return None
    if url in set(a.API_BOOTSTRAP_URLS) | a.PUBLIC_SERVICE_DISCOVERY: return url
    fixed=c.canonical_release_api(url)
    if fixed and fixed==url: return fixed
    p=urlsplit(url)
    if p.query:
        if not re.fullmatch(r'__WB_REVISION__=[a-fA-F0-9]{1,128}',p.query) and not (p.query=='autoStart=1&forceHidden=1' and p.netloc=='apps.razer.com' and p.path in ('/synapse/dashboard/','/chroma-app/dashboard/')): return None
        url=p._replace(query='').geturl()
    import activation as act
    import feedback
    if feedback.ACCOUNT.search(url) or feedback.DEVICE.search(url) or feedback.UUID.search(url):return None
    if not (g.allowed(url,{url}) or act.visual_scope(url) or
            url=='https://cdn.razersynapse.com/synapse/banner/manifest.json'):return None
    # The feedback UI itself is public, but submission endpoints and other
    # account/diagnostic routes are never admitted by graph scope.
    return url

def connection(root, *, readonly=False):
    p=root/DB
    if p.is_symlink() or not root.is_dir(): raise OSError('unsafe request inventory')
    if readonly:return sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True,timeout=3)
    db=sqlite3.connect(p,timeout=3)
    try:
        db.execute('CREATE TABLE IF NOT EXISTS resources (source TEXT PRIMARY KEY, bytes INTEGER NOT NULL, sha256 TEXT NOT NULL, last_seen_day TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS pending (source TEXT PRIMARY KEY, last_seen_day TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS model_activity (model TEXT PRIMARY KEY, seen INTEGER NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS model_delivery (model TEXT PRIMARY KEY, served INTEGER NOT NULL)')
    except sqlite3.Error:db.close();raise
    return db

def touch_model(db, source, now, *, served=False):
    model = model_id(source)
    if model:
        db.execute('INSERT INTO model_activity VALUES(?,?) ON CONFLICT(model) DO UPDATE SET seen=excluded.seen WHERE seen!=excluded.seen',
                   (model,int(now.timestamp())))
        if served:
            db.execute('INSERT INTO model_delivery VALUES(?,?) ON CONFLICT(model) DO UPDATE SET served=excluded.served WHERE served!=excluded.served',
                       (model,int(now.timestamp())))


def record(rec, root=None, today=None):
    """Record a successful verified GET/range only. Aggregate; no per-client data."""
    root=control() if root is None else root
    try:
        source=public_source(rec.get('source'))
        size=rec.get('bytes'); sha=rec.get('sha256')
        if not source or type(size) is not int or size<=0 or not re.fullmatch(r'[a-f0-9]{64}',str(sha)):return False
        now=dt.datetime.now(dt.timezone.utc)
        day=today or now.date().isoformat()
        from contextlib import closing
        with closing(connection(root)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            old=db.execute('SELECT bytes,sha256,last_seen_day FROM resources WHERE source=?',(source,)).fetchone()
            if old is None:
                if db.execute('SELECT count(*) FROM resources').fetchone()[0]>=MAX_ROWS:return False
                db.execute('INSERT INTO resources VALUES (?,?,?,?)',(source,size,sha,day))
            elif old!=(size,sha,day):
                db.execute('UPDATE resources SET bytes=?,sha256=?,last_seen_day=? WHERE source=?',(size,sha,day,source))
            db.execute('DELETE FROM pending WHERE source=?',(source,))
            if not today:touch_model(db,source,now,served=True)
        requested_scope.cache_clear()
        return True
    except (OSError,ValueError,TypeError,sqlite3.Error):return False

def rows(root=None):
    root=control() if root is None else root
    if not (root/DB).exists():return []
    from contextlib import closing
    try:
        with closing(connection(root,readonly=True)) as db:
            # The first delivery may be creating the database concurrently.
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resources'").fetchone():return []
            return [dict(zip(('source','bytes','sha256','last_seen_day'),row)) for row in
                    db.execute('SELECT source,bytes,sha256,last_seen_day FROM resources ORDER BY source LIMIT ?', (MAX_ROWS,)) if public_source(row[0])==row[0]]
    except sqlite3.Error as exc:raise ValueError('requested resource inventory unavailable') from exc

def record_pending(source, root=None):
    """Called after independent catalog admission or exact recorded miss evidence."""
    root=control() if root is None else root
    try:
        if public_source(source)!=source:return False
        now=dt.datetime.now(dt.timezone.utc)
        day=now.date().isoformat()
        from contextlib import closing
        with closing(connection(root)) as db,db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM resources WHERE source=?',(source,)).fetchone():return True
            old=db.execute('SELECT last_seen_day FROM pending WHERE source=?',(source,)).fetchone()
            if old is None:
                if db.execute('SELECT count(*) FROM pending').fetchone()[0]>=MAX_ROWS:return False
                db.execute('INSERT INTO pending VALUES (?,?)',(source,day))
            elif old[0]!=day:db.execute('UPDATE pending SET last_seen_day=? WHERE source=?',(day,source))
            touch_model(db,source,now)
        requested_scope.cache_clear()
        return True
    except (OSError,ValueError,TypeError,sqlite3.Error):return False

def pending(root=None):
    root=control() if root is None else root
    if not (root/DB).exists():return []
    from contextlib import closing
    try:
        with closing(connection(root,readonly=True)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pending'").fetchone():return []
            return [{'source':u,'last_seen_day':day} for u,day in db.execute('SELECT source,last_seen_day FROM pending ORDER BY source LIMIT ?', (MAX_ROWS,)) if public_source(u)==u]
    except sqlite3.Error as exc:raise ValueError('pending resource inventory unavailable') from exc

def model_id(url):
    p=urlsplit(url)
    if p.netloc=='apps.razer.com':
        m=re.match(r'/synapse/(?:products/([0-9]+)(?:/|$)|lighting-engine/manifest/DeviceManifest_([0-9]+)_)',p.path)
        if m:return m[1] or m[2]
    if p.netloc=='app-assets.razer.com':
        m=re.match(r'/files/synapse/devices/([0-9]+)/',p.path)
        if m:return m[1]
    return None

@functools.lru_cache(maxsize=8)
def _models(selected):
    return frozenset(m for u in selected if (m:=model_id(u)) is not None)

def requested_models(selected=None, root=None):
    if selected is None:
        # Read the shared inventory directly, not the graph or a previously
        # cached worker snapshot. Another process may have learned a model.
        root=control() if root is None else root
        if not (root/DB).exists():return frozenset()
        from contextlib import closing
        try:
            with closing(connection(root,readonly=True)) as db:
                # Keep one snapshot while a completed GET moves pending → resources.
                db.execute('BEGIN')
                tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                selected=set()
                for table in ('resources','pending'):
                    if table in tables:
                        # Fixed table names and public model path prefixes only.
                        for (url,) in db.execute(f"""SELECT source FROM {table}
                            WHERE source LIKE 'https://apps.razer.com/synapse/products/%'
                            OR source LIKE 'https://apps.razer.com/synapse/lighting-engine/manifest/DeviceManifest_%'
                            OR source LIKE 'https://app-assets.razer.com/files/synapse/devices/%'"""):
                            if public_source(url)==url:selected.add(url)
        except sqlite3.Error as exc:raise ValueError('requested models unavailable') from exc
    return _models(frozenset(selected))


def sweep_context(root=None):
    root=control() if root is None else root
    scope=read_settings(root)['scope']
    return {'policy':2,'scope':scope,'models':sorted(requested_models(root=root),key=int) if scope=='requested' else []}


def sweep(root=None):
    from refresh import read_json
    root=control() if root is None else root
    p=root/SWEEP
    if not p.exists():return {'complete':False,'stop':'not_started'}
    row=read_json(p,128*1024)
    if type(row.get('complete')) is not bool or not isinstance(row.get('stop'),str):raise ValueError('invalid recovery sweep state')
    if row.get('context')!=sweep_context(root):
        # An old broad sweep, a changed explicit scope or additional observed
        # models need a scoped pass; existing retry identities remain intact.
        return {'complete':False,'stop':'scope_changed'}
    return row


def record_sweep(complete, stop, root=None, *, context=None):
    from refresh import atomic, encode
    root=control() if root is None else root
    atomic(root/SWEEP,encode({'complete':bool(complete),'stop':stop,
                              'context':sweep_context(root) if context is None else context}))

def status(root=None):
    root=control() if root is None else root
    return {**read_settings(root), 'requested_resources':len(rows(root)), 'pending_resources':len(pending(root)),
            'active_models':sorted(requested_models(root=root),key=int), 'initial_recovery':sweep(root)}

def restricted():
    return os.environ.get('MIRROR_REVIEW_SCOPE')=='requested'


def initial_review():
    return os.environ.get('MIRROR_INITIAL_ACQUISITION')=='1'


@functools.lru_cache(maxsize=1)
def requested_scope():
    import acquisition as a
    import graph_discovery as g
    from refresh import read_json
    requested={row['source'] for row in rows()+pending()}
    active_models=requested_models(requested)
    import device_catalog as dc
    catalog_urls={dc.BASE+n for n in dc.NAMES}
    # Literal dependencies independently observed from verified local documents.
    # Expand forward only: a shared dependency must not imply every app using it.
    edges={}
    try:
        report=read_json(Path('/graph/latest.json'),g.MAX_REPORT)
        for e in report.get('edges',[]):
            src,target=e.get('source'),e.get('target')
            if isinstance(src,str) and isinstance(target,str) and 'verified_local' in e.get('origins',[]) and public_source(src)==src and public_source(target)==target:
                edges.setdefault(src,set()).add(target)
    except (OSError,ValueError,TypeError,AttributeError):pass
    active=set(requested); frontier=set(requested)
    for _ in range(5):
        children=set().union(*(edges.get(u,set()) for u in frontier)) if frontier else set()
        children={u for u in children if (model_id(u) is None or model_id(u) in active_models) and (u not in catalog_urls or u in requested)}
        frontier=children-active;active.update(frontier)
        if not frontier:break
    active.update(a.API_BOOTSTRAP_URLS);active.update(a.PUBLIC_SERVICE_DISCOVERY)
    active.update(a.RELEASE_NOTES_URLS)
    active.update({a.SHARED_INDEX})
    return frozenset(active)

def device_wanted(url, scope=None, *, models=None):
    if not (restricted() if scope is None else scope=='requested'):return True
    model=model_id(url)
    return model is None or model in (requested_models(requested_scope()) if models is None else models)


def wanted(url,scope=None,*,initial=None,selected=None,models=None):
    if not (restricted() if scope is None else scope=='requested'):return True
    import acquisition as a
    if selected is None:selected=requested_scope()
    if models is None:models=requested_models(selected)
    model=model_id(url)
    # Model membership is learned ONLY from actual admitted requests. Include
    # all independently declared components for that model, not other models.
    if model is not None:return model in models
    if (initial_review() if initial is None else initial):return True
    if url in selected:return True
    # Keep the shared installer transaction and essential public APIs intact.
    return url in a.MODULES or url in a.EXPECTED or a.managed_manifest(url) or url in a.API_BOOTSTRAP_URLS


def select(urls):
    if not restricted():return list(urls)
    selected=requested_scope();models=requested_models(selected)
    return [u for u in urls if wanted(u,selected=selected,models=models)]
