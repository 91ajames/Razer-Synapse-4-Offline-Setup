"""Local operational counters. Never store request content, identity or free-form targets."""
import atexit
import datetime
from bisect import bisect_left
import contextlib
import farm_maintenance
from tools.public_downloads import visible as visible_download
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import stat
import tempfile
import threading
import time

BASE = Path('/control/data-farm')
PERIOD = 14 * 86400
ACTIVE = os.environ.get('MIRROR_FARM_ACTIVE') == '1'
LOCK = threading.Lock()
PENDING = {}
# Batched observations from the hosting worker. Only fixed diagnostic groups
# are accepted here. No raw targets, request headers or client addresses.
LIVE = {}
LAST = 0
DIRS = (Path('/data/Resources'), Path('/recovery/objects'), Path('/refresh/objects'))
RESOURCE_METRICS = frozenset(('initial','updates','recovery','guides','served','local_links'))
HTTP_METRICS = frozenset(('razer_requests','razer_local','razer_other','razer_blocked',
                          'razer_not_found','razer_unavailable','razer_errors','razer_in','razer_out'))
HTTPS_METRICS = HTTP_METRICS | {'razer_online','razer_tls','bypass_received','bypass_sent','bypass_tunnels',
                               'online_received','online_sent','online_tunnels'}
METRICS_BY_PORT = {0:RESOURCE_METRICS,80:HTTP_METRICS|{'bypass_received','bypass_sent','bypass_tunnels'},443:HTTPS_METRICS}
SCHEMA = """
CREATE TABLE IF NOT EXISTS windows (
  closed INTEGER NOT NULL, name TEXT NOT NULL, n INTEGER NOT NULL, seconds INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS expiry ON windows(closed);
CREATE INDEX IF NOT EXISTS events ON windows(name,closed);
CREATE TABLE IF NOT EXISTS live_groups (
  name TEXT PRIMARY KEY, seen INTEGER NOT NULL, pending INTEGER NOT NULL,
  last_seen INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS observations (
  day INTEGER NOT NULL, name TEXT NOT NULL, n INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  PRIMARY KEY(day,name)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS layout (slot INTEGER PRIMARY KEY CHECK(slot=1), body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hourly (
  hour INTEGER NOT NULL, port INTEGER NOT NULL, metric TEXT NOT NULL, total INTEGER NOT NULL,
  PRIMARY KEY(hour,port,metric)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS counters (
  day TEXT NOT NULL, port INTEGER NOT NULL, metric TEXT NOT NULL, total INTEGER NOT NULL,
  PRIMARY KEY(day,port,metric)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS state (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS farm_dates (day TEXT PRIMARY KEY) WITHOUT ROWID;
""" + farm_maintenance.SCHEMA
ERRORS = (OSError, sqlite3.Error, OverflowError, ValueError)
_LOCAL = threading.local()


def _db():
    path = BASE/'activity.sqlite3'
    prior = getattr(_LOCAL, 'conn', None)
    if prior is not None and _LOCAL.path == path:
        return prior
    if BASE.is_symlink() or path.is_symlink():
        raise OSError('Unexpected metrics link')
    BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists() and not path.is_file():
        raise OSError('Invalid metrics database')
    conn = sqlite3.connect(str(path), timeout=1)
    try:
        conn.execute('PRAGMA trusted_schema=OFF')
        conn.executescript(SCHEMA)
    except BaseException:
        conn.close()
        raise
    _LOCAL.path, _LOCAL.conn = path, conn
    return conn


def disconnect():
    conn = getattr(_LOCAL,'conn',None)
    if conn is not None:
        conn.close()
        _LOCAL.conn = None


def start():
    """Called once by the supervisor. Children inherit the enabled meter."""
    global ACTIVE
    LIVE.clear()
    PENDING.clear()
    _LOCAL.lifetime = None
    farm_maintenance.changes.clear()
    os.environ['MIRROR_FARM_ACTIVE'] = '1'
    ACTIVE = True
    now = int(time.time())
    os.environ['MIRROR_FARM_STARTED'] = str(now)
    try:
        db = _db()
        with db:
            previous = dict(db.execute("SELECT name,value FROM state"))
            since = previous.get('since',0)
            if previous.get('history_revision'):
                # Never re-import runs removed by replacing statistics.
                since = max(since, previous.get('previous_saved', now))
            farm_maintenance.import_background(db, BASE, since, now)
            _adopt_last_run(db, previous, now)
            db.execute("DELETE FROM counters WHERE day='run'")
            db.execute('DELETE FROM live_groups')
            farm_maintenance.interrupt_open_runs(db)
            db.execute("INSERT OR REPLACE INTO state VALUES('start',?)",(now,))
            db.execute("INSERT OR IGNORE INTO state VALUES('since',?)",(now,))
    except ERRORS:
        warning()
    finally:
        disconnect()


def warning():
    if not getattr(warning,'shown',False):
        warning.shown=True
        from log_display import message
        message('LOGGING','Data Farm storage unavailable. Counters may be incomplete.','WARNING')


def metric_allowed(port, metric):
    return metric in METRICS_BY_PORT.get(port, ())


def approved_group(key):
    """Never expose legacy unassigned events or treat certificate aliases as routes."""
    if len(key)<2 or not key[1]:
        return False
    from log_display import GUIDE_HOST, DOWNLOAD_HOSTS, PUBLIC_GUIDES
    if key[0]=='acquired':
        return (len(key)==6 and key[1] in DOWNLOAD_HOSTS and key[3]=='GET'
                and type(key[5]) is int and key[5] in (200,206) and visible_download(*key[2:], host=key[1]))
    if key[0] in ('online','guide'):
        if key[0]=='guide' and (len(key)!=6 or key[3]!='GET'):return False
        return (len(key)==6 and key[1]==GUIDE_HOST and key[2]=='https' and key[3] in ('GET','HEAD')
                and type(key[4]) is str and key[4] in PUBLIC_GUIDES and type(key[5]) is int and key[5]==200)
    if key[0]=='bypass':
        from bypass import EVENT_TUNNELS
        return key[1] in EVENT_TUNNELS
    from external_tls import TLS_NAMES
    return key[0] in ('connection','http','request','local') and key[1] in TLS_NAMES


def _adopt_last_run(db, state, now):
    """Use only the immediately preceding measured run, once, before its normal reset.

    A per-branch count cannot be split across UTC dates. Earlier mixed HTTP
    totals stay intact unless the old per-port breakdown reconciles exactly.
    """
    if 'observation_epoch' in state:
        return
    db.execute("INSERT INTO state VALUES('observation_epoch',?)", (now,))
    started=state.get('start')
    if not started or started>now or (state.get('history_revision') and state.get('previous_saved',now)>=started):
        return
    day=started//86400
    date=time.strftime('%Y-%m-%d',time.gmtime(started))
    rows=db.execute('SELECT name,seen,last_seen FROM live_groups').fetchall()
    if not rows or any(last<started or last>now or last//86400!=day for _,_,last in rows):
        return
    counts={80:{},443:{}}
    saved=[]
    for name,n,last in rows:
        key=json.loads(name)
        if not approved_group(key) or n<1:
            continue
        if key[0] in ('request','local','http'):
            port={'https':443,'http':80}.get(key[2])
            if not port or len(key)!=6:
                continue
            status=403 if key[0]=='http' else key[-1]
            if type(status) is not int:
                continue
            code=outcome(status)
            if key[0]=='request' and status not in (403,404):
                group=counts[port]
                group[code]=group.get(code,0)+n
                if code=='razer_local':
                    key[0]='local'
        saved.append((day,json.dumps(key,separators=(',',':')),n,last))
    db.executemany('INSERT INTO observations VALUES(?,?,?,?) ON CONFLICT(day,name) DO UPDATE SET '
                   'n=n+excluded.n, last_seen=max(last_seen,excluded.last_seen)',saved)
    for port,split in counts.items():
        n=sum(split.values())
        if not n:
            continue
        earlier=dict(db.execute("SELECT day,total FROM counters WHERE port=? AND metric='razer_other' "
                                "AND day IN ('run',?)", (port,date)))
        if earlier.get('run')!=n or earlier.get(date,0)<n:
            continue
        db.execute("UPDATE counters SET total=total-? WHERE day=? AND port=? AND metric='razer_other'",(n,date,port))
        db.execute("DELETE FROM counters WHERE day=? AND port=? AND metric='razer_other' AND total=0",(date,port))
        if 'razer_local' in split:
            split['local_links']=split['razer_local']
        db.executemany('INSERT INTO counters VALUES(?,?,?,?) ON CONFLICT(day,port,metric) DO UPDATE SET total=total+excluded.total',
                       [(date,0 if k=='local_links' else port,k,v) for k,v in split.items()])


def observe(key, pending):
    """Count one actual observation, including the first individually logged event.

    The diagnostic grouper owns the pending count. Never infer it by subtracting
    rolling totals, which may include earlier runs or expire during this window.
    """
    if not ACTIVE or not approved_group(key):
        return
    with LOCK:
        now = int(time.time())
        batch = (farm_maintenance.day_number(now), key)
        LIVE[batch] = (LIVE.get(batch, (0,))[0]+1, pending, now)


def _save_live(db):
    if not LIVE:
        return
    rows=[(day,json.dumps(key,separators=(',',':')),n,pending,stamp)
          for (day,key),(n,pending,stamp) in LIVE.items()]
    db.executemany(
        'INSERT INTO live_groups VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET '
        'seen=seen+excluded.seen, pending=excluded.pending, last_seen=excluded.last_seen',
        ((key,n,pending,stamp) for day,key,n,pending,stamp in rows))
    # A log summary moves pending repeats into AO. It never increments this table.
    db.executemany(
        'INSERT INTO observations VALUES(?,?,?,?) ON CONFLICT(day,name) DO UPDATE SET '
        'n=n+excluded.n, last_seen=max(last_seen,excluded.last_seen)',
        ((day,key,n,stamp) for day,key,n,pending,stamp in rows))


def repeat(key, record, *, clock=None):
    """Each key is built from approved enums. The first separately printed event never enters this ledger."""
    count, seconds = record['repeat_count'], record['window_seconds']
    if ACTIVE and not approved_group(key):
        # Unattributed disconnects remain in the console without a dashboard ledger.
        return
    if not ACTIVE:
        record.update(total_ao=count,total_window_seconds=seconds)
        return
    closed = time.time_ns()//1000000 if clock is None else clock
    name = json.dumps(key,separators=(',',':'))
    try:
        # Move the open count into the closed window in a single transaction,
        # including any observations made since the last one-second flush.
        with LOCK:
            db = _db()
            with db:
                _save_live(db)
                db.execute('UPDATE live_groups SET pending=0 WHERE name=?', (name,))
                db.execute('INSERT INTO windows VALUES(?,?,?,?)',(closed,name,count,seconds))
                total, duration = db.execute('SELECT sum(n),sum(seconds) FROM windows WHERE name=? AND closed>? AND closed<=?',
                                            (name,closed-PERIOD*1000,closed)).fetchone()
            LIVE.clear()
        record.update(total_ao=total,total_window_seconds=duration)
    except ERRORS:
        record.update(total_ao=None,total_window_seconds=None)
        warning()
    finally:
        disconnect()


def _write(force=False):
    global LAST
    if not (PENDING or LIVE or farm_maintenance.changes) or (not force and time.monotonic() - LAST < 2):
        return
    LAST = time.monotonic()
    try:
        db = _db()
        with db:
            _save_live(db)
            db.executemany('INSERT INTO counters VALUES(?,?,?,?) ON CONFLICT(day,port,metric) DO UPDATE SET total=total+excluded.total',
                           [(day,port,key,n) for (date,hour,port,key),n in PENDING.items() for day in (date,'run')])
            db.executemany('INSERT INTO hourly VALUES(?,?,?,?) ON CONFLICT(hour,port,metric) DO UPDATE SET total=total+excluded.total',
                           [(hour,port,key,n) for (_,hour,port,key),n in PENDING.items()])
            farm_maintenance.write(db)
        farm_maintenance.changes.clear()
        PENDING.clear()
        LIVE.clear()
    except ERRORS:
        warning()
    finally:
        # Request handlers are short-lived. Never leave a database open on a request thread.
        disconnect()


def count(metric, n, port=0):
    if not ACTIVE or not metric_allowed(port,metric) or type(n) is not int or n<=0:
        return
    _count_together(port, (metric,), n)


def _count_together(port, metrics, n):
    _record((port,metric,n) for metric in metrics)


def _record(values, source='other_bytes'):
    """A response, its service and its status must share one calendar day and flush."""
    now=int(time.time())
    date=farm_maintenance.local_date(now).isoformat()
    with LOCK:
        for port,metric,n in values:
            if not n or not metric_allowed(port,metric):continue
            if port == 0 and metric in ('initial', 'updates', 'recovery'):
                farm_maintenance.add_locked('bytes', n)
                farm_maintenance.add_locked(source if source in farm_maintenance.SOURCES else 'other_bytes', n)
            key=(date,now//3600,port,metric)
            PENDING[key]=PENDING.get(key,0)+n
        _write()


def flush():
    if ACTIVE:
        with LOCK:
            _write(True)
        disconnect()


atexit.register(flush)


@contextlib.contextmanager
def initial_recovery(initial):
    # The long-lived recovery worker handles both client requests and initial sweeps.
    previous = getattr(_LOCAL, 'initial', False)
    _LOCAL.initial = initial
    try:
        yield
    finally:
        _LOCAL.initial = previous


def downloaded(block, channel='updates', source=None):
    if block and ACTIVE:
        initial = getattr(_LOCAL, 'initial', False) or os.getenv('MIRROR_INITIAL_ACQUISITION')=='1'
        metric='initial' if initial else channel
        if metric_allowed(0,metric):
            _record([(0,metric,len(block))], source or ('repairs' if channel=='recovery' else 'other_bytes'))
    return block


def tls_opened(port, name=None):
    """Count a completed handshake once. Only an approved SNI is Razer traffic."""
    if ACTIVE:
        import external_tls
        if port==443 and name in external_tls.TLS_NAMES:
            count('razer_tls',1,port)


def relayed(n,from_upstream):
    """A successful relay write contributes once to its direction on port 443."""
    if ACTIVE and n>0:
        count('bypass_received' if from_upstream else 'bypass_sent',n,443)


def http_service(handler):
    """Classify the listener and validated destination, never the response status."""
    if getattr(handler,'farm_resource',False) and handler.farm_port in (80,443) and handler.farm_signed_in:
        return 'razer'
    if getattr(handler,'farm_home',False) or handler.farm_port not in (80,443):
        return 'excluded'
    path=getattr(handler,'path','')
    import external_tls, feedback
    headers=getattr(handler,'headers',None)
    hosts=headers.get_all('Host',[]) if headers is not None else []
    host=hosts[0].lower().removesuffix(':443' if handler.farm_port==443 else ':80') if len(hosts)==1 else ''
    sni=getattr(handler.connection,'mirror_name',None)
    if host not in external_tls.TLS_NAMES:
        return 'excluded'
    if handler.farm_port==443:
        if host!=sni or not getattr(handler.connection,'mirror_covered',True):
            return 'excluded'
    else:
        tls=getattr(getattr(handler,'server',None),'tls',None)
        if host not in getattr(tls,'meter_names',external_tls.TLS_NAMES):
            return 'excluded'
    if (path.partition('?')[0]=='/healthz' or
            (host=='apps.razer.com' and getattr(handler,'command',None)=='POST' and path==feedback.ENDPOINT)):
        return 'excluded'
    return 'razer'


class Meter:
    """Hold byte counts only until a response identifies the service."""
    def __init__(self,stream,port):
        self.stream,self.port=stream,port
        self.scope=None
        self.pending=0

    def charge(self,direction,n):
        if not n:return
        if self.scope is None:
            self.pending+=n
            return
        if self.scope=='razer':
            count('razer_'+direction,n,self.port)

    def assign(self,scope,direction):
        self.scope=scope
        self.charge(direction,self.pending)
        self.pending=0

    def __getattr__(self,name):
        return getattr(self.stream,name)

    def read(self,*args):
        block=self.stream.read(*args)
        self.charge('in',len(block))
        return block

    def readline(self,*args):
        block=self.stream.readline(*args)
        self.charge('in',len(block))
        return block

    def write(self,block):
        n=self.stream.write(block)
        self.charge('out',n)
        return n


def outcome(code):
    """Classify the mirror response separately from its body length."""
    if code == 403:
        return 'razer_blocked'
    if code == 404:
        return 'razer_not_found'
    if code == 503:
        return 'razer_unavailable'
    if 200 <= code < 400:
        return 'razer_local'
    return 'razer_errors'


class Metered:
    """Application bytes on published services, including HTTP headers, excluding TLS framing."""
    def setup(self):
        super().setup()
        if ACTIVE:
            port=getattr(self.server,'published_port',None) or (443 if isinstance(self.connection,ssl.SSLSocket) else 80)
            self.rfile=Meter(self.rfile,port)
            self.wfile=Meter(self.wfile,port)
            self.farm_port=port

    def handle_one_request(self):
        if not hasattr(self,'farm_port'):
            return super().handle_one_request()
        self.farm_home=False
        self.farm_service=None
        self.farm_status=None
        reader,writer=self.rfile,self.wfile
        reader.scope=writer.scope=None
        try:
            super().handle_one_request()
        finally:
            # No response or validated destination means no measured HTTP bytes.
            if self.farm_service is None:
                reader.assign('excluded','in')
                writer.assign('excluded','out')
            self.farm_finish()

    def farm_finish(self,delivered=False):
        """Finalize once, at the first resource write or when the request ends."""
        code=self.farm_status
        if code is None:return
        self.farm_status=None
        if self.farm_service!='razer':return
        kind=outcome(code)
        values=[(self.farm_port,key,1) for key in ('razer_requests',kind)]
        if kind=='razer_local':
            values.append((0,'local_links',1))
        _record(values)

    def send_response(self,code,message=None):
        if hasattr(self,'farm_port') and code>=200 and self.farm_service is None:
            self.farm_service=http_service(self)
            self.farm_status=code
            self.rfile.assign(self.farm_service,'in')
            self.wfile.assign(self.farm_service,'out')
        super().send_response(code,message)


def suspension_summary():
    """Count current unresolved declarations once. Only aggregate labels leave the worker."""
    import recovery, retry_state
    from collections import Counter
    from tools.recovery_review import breakdown, category
    try:
        catalog=recovery.TypedCatalog()
        rows=retry_state.rows(catalog.root)
        paused=[url for url,row in rows.items() if row[1]>=retry_state.LIMIT]
        if not paused:
            return 0,[]
        catalog.refresh()
        totals=Counter()
        for url in paused:
            if url in catalog.indexed or url not in catalog.rows:
                continue
            expected=catalog.eligible(url)
            row=rows[url]
            if (expected is not None and retry_state.current(row,retry_state.identity(url,expected))
                    and not recovery.read_record(catalog.root,url)):
                totals[category(row[3],row[4])]+=1
        return sum(totals.values()),breakdown(totals)
    except (TypeError,KeyError,AttributeError,RuntimeError,*ERRORS):
        return None,[]


def scan():
    """Count regular resource files on disk, excluding index and report files."""
    result=[]
    for root in DIRS:
        files=size=0
        if root.is_dir() and not root.is_symlink():
            for parent,dirs,names in os.walk(root,followlinks=False):
                if Path(parent)==root and root==DIRS[0]:
                    continue
                for name in names:
                    if name.endswith(('.part','.tmp')):continue
                    try:s=(Path(parent)/name).lstat()
                    except OSError:continue
                    if stat.S_ISREG(s.st_mode):
                        files+=1
                        size+=s.st_size
        result.append({'files':files,'bytes':size})
    from tools import device_delivery
    try:
        saved=device_delivery.inventory()
        if saved:
            refs=device_delivery.reference()[0]
            result.append({'files':len(saved),'bytes':sum(refs[h]['bytes'] for h in saved)})
    except (OSError,ValueError,TypeError,KeyError):
        pass
    from tools import device_guides
    try:
        _, guides = device_guides.inventory()
        if guides['objects']:
            result.append({'kind':'guides','files':guides['objects'],'bytes':guides['bytes']})
        files=list(device_guides.files.inventory())
        if files:
            result.append({'kind':'downloads','files':len(files),'bytes':sum(f[2] for f in files)})
    except device_guides.ERRORS:
        pass
    paused,reasons=suspension_summary()
    return {'observed':int(time.time()),'files':sum(x['files'] for x in result),
            'bytes':sum(x['bytes'] for x in result),'stores':result,'suspended':paused,'suspension_reasons':reasons}


def _domain_windows(db, cutoff, now, groups):
    """Union of reported intervals per host and kind, in whole seconds.

    Closed windows have a millisecond timestamp and an integer duration.
    Walk backwards using the expiry index. Only the portion before the
    earliest covered point can add time. Keep original branch sums intact.
    """
    covered={}
    query=('SELECT name,closed,seconds FROM windows WHERE closed>? AND closed<=? '
           'ORDER BY closed DESC')
    for name,end,seconds in db.execute(query,(cutoff,now)):
        group=groups.get(name)
        if not group:
            continue
        start=end-seconds*1000
        edge,total=covered.get(group,(end,0))
        covered[group]=(min(edge,start),total+max(0,min(edge,end)-start))
    result={'http':{},'connection':{}}
    for (kind,host),(_,millis) in covered.items():
        result[kind][host]=(millis+500)//1000
    return result


class _Lifetime:
    """Incremental, rebuildable index of completed windows for the report worker.

    Only aggregate totals and disjoint domain intervals are cached. The database
    remains authoritative across restarts. Writers may close windows out of order.
    """
    def __init__(self):
        self.base, self.row, self.now, self.first = BASE, 0, 0, None
        self.groups, self.spans, self.covered = {}, {}, {}

    def include(self, key, start, end):
        spans = self.spans.setdefault(key, [])
        i = bisect_left(spans, (start,))
        if i and spans[i-1][1]>=start:
            i -= 1
        j = i
        total = self.covered.get(key, 0)
        while j<len(spans) and spans[j][0]<=end:
            a,b = spans[j]
            total -= b-a
            start, end = min(start,a), max(end,b)
            j += 1
        spans[i:j] = [(start,end)]
        self.covered[key] = total + end-start

    def report(self, db, now):
        self.now = now
        # rowid is only a cursor within this exporter's lifetime. Rebuild after
        # a clock change or if an imported window is ahead of the report clock.
        future = False
        for row,end,name,n,seconds in db.execute(
                'SELECT rowid,closed,name,n,seconds FROM windows WHERE rowid>? ORDER BY rowid', (self.row,)):
            if end>now:
                future = True
                continue
            group = self.groups.get(name)
            if group is None:
                parts=json.loads(name)
                if not approved_group(parts):
                    self.row=row
                    continue
                group = self.groups[name] = dict(group=parts, additional=0, seconds=0)
            group['additional'] += n
            group['seconds'] += seconds
            parts = group['group']
            if len(parts)>=2 and parts[0] in ('http','connection'):
                self.include((parts[0],parts[1]),end-seconds*1000,end)
            self.first = min(self.first,end) if self.first is not None else end
            self.row = row
        domains={'http':{},'connection':{}}
        for (kind,host),millis in self.covered.items():
            domains[kind][host]=(millis+500)//1000
        if future:self.now = float('inf')
        return dict(groups=[dict(g) for g in self.groups.values()],domain_seconds=domains,
                    first_closed=self.first//1000 if self.first is not None else None)


def snapshot(now=None):
    live_report = now is None
    now=time.time_ns()//1000000 if now is None else now
    db=_db()
    cutoff=now-PERIOD*1000
    # Keep the write lock short, especially on a first read of a large archive.
    # Only a live report establishes a measured day with zero activity.
    if live_report:
        today = farm_maintenance.local_date(now//1000).isoformat()
        with db:
            db.execute('INSERT OR IGNORE INTO farm_dates VALUES(?)', (today,))
            db.execute("INSERT OR IGNORE INTO hourly VALUES(?,0,'served',0)",(now//3600000,))
            db.execute('DELETE FROM hourly WHERE hour<?',(now//3600000-23,))
    with db:
        if not db.in_transaction:db.execute('BEGIN')
        # The 14-day reporting window is independent of database retention.
        events=[]
        groups={}
        for key,n,seconds in db.execute('SELECT name,sum(n),sum(seconds) FROM windows WHERE closed>? AND closed<=? GROUP BY name ORDER BY sum(n) DESC,name',(cutoff,now)):
            values=json.loads(key)
            if not approved_group(values):
                continue
            events.append(dict(group=values,additional=n,seconds=seconds))
            if len(values)>=2 and values[0] in ('http','connection'):
                groups[key]=(values[0],values[1])
        # Daily totals survive restarts. An open summary can straddle midnight
        # or a restore, so its pending count must never supply a daily total.
        today=farm_maintenance.day_number(now//1000)
        live = [dict(group=group, seen=seen, pending=pending, last_seen=last)
                for key,seen,pending,last in db.execute("""
                    SELECT o.name, o.n, coalesce(l.pending,0), o.last_seen
                    FROM observations o LEFT JOIN live_groups l USING(name)
                    WHERE o.day=:today
                    UNION ALL
                    SELECT l.name, 0, l.pending, l.last_seen FROM live_groups l
                    WHERE l.pending>0 AND NOT EXISTS (
                        SELECT 1 FROM observations WHERE day=:today AND name=l.name)
                    ORDER BY 4 DESC, 1""", {'today':today})
                if approved_group(group:=json.loads(key))]
        observations=[]
        for name,recent,total,last in db.execute(
                'SELECT name,sum(CASE WHEN day>=? THEN n ELSE 0 END),sum(n),max(last_seen) '
                'FROM observations WHERE day<=? GROUP BY name',(today-13,today)):
            group=json.loads(name)
            if approved_group(group):
                observations.append(dict(group=group,recent=recent,total=total,last_seen=last))
        state=dict(db.execute('SELECT name,value FROM state'))
        index=getattr(_LOCAL,'lifetime',None) if live_report else None
        revision=state.get('history_revision',0)
        if index is None or index.base!=BASE or index.now>now or index.revision!=revision:
            index=_Lifetime()
            index.revision=revision
        lifetime=index.report(db,now)
        if live_report:_LOCAL.lifetime=index
        def totals(condition):
            result={}
            for port,key,n in db.execute('SELECT port,metric,sum(total) FROM counters WHERE '+condition+' GROUP BY port,metric'):
                if metric_allowed(port,key):
                    result.setdefault(str(port),{})[key]=n
            return result
        daily={day:{} for day, in db.execute('SELECT day FROM farm_dates ORDER BY day')}
        for day,port,key,n in db.execute("SELECT day,port,metric,total FROM counters WHERE day!='run' ORDER BY day"):
            if metric_allowed(port,key):
                daily.setdefault(day,{}).setdefault(str(port),{})[key]=n
        hourly={}
        for hour,port,key,n in db.execute('SELECT * FROM hourly WHERE hour BETWEEN ? AND ?', (now//3600000-23,now//3600000)):
            if metric_allowed(port,key):
                hourly.setdefault(str(hour),{}).setdefault(str(port),{})[key]=n
        traffic={'hourly':hourly,'updated':now//1000,'since':state.get('since'),'started':state.get('start'),'overall':totals("day!='run'"),
                 'session':totals("day='run'"),'daily':daily,'live':live,'observations':observations,
                 'history_revision':revision,'has_previous':'previous_saved' in state,
                 'domain_seconds':_domain_windows(db,cutoff,now,groups),'lifetime':lifetime,
                 'maintenance':farm_maintenance.report(db, BASE, now//1000)}
    return events,traffic


def replace_report(name,obj):
    raw=json.dumps(obj,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()
    temp=None
    try:
        with tempfile.NamedTemporaryFile(dir=BASE,prefix='.report-',delete=False) as f:
            temp=Path(f.name)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp,BASE/name)
    finally:
        if temp:temp.unlink(missing_ok=True)


def current_status():
    try:
        state=json.loads(Path('/tmp/supervisor-status.json').read_bytes())
        if state.get('ready') is True:return 'Running'
    except (OSError,ValueError,AttributeError):pass
    return 'Starting'


def export(inventory=None,stopping=False):
    if not ACTIVE:return
    flush()
    try:
        events,traffic=snapshot()
        now=traffic['updated']
        if inventory is None:
            inventory=scan()
        totals=traffic['overall'].get('0',{})
        resources=dict(inventory,local_links=totals.get('local_links',0),served=totals.get('served',0),initial=totals.get('initial',0),
                       updates=totals.get('updates',0),recovery=totals.get('recovery',0))
        status='Stopped' if stopping else current_status()
        activity = dict(period_days=14,groups=events,live=traffic.pop('live'),
                        observations=traffic.pop('observations'),
                        domain_seconds=traffic.pop('domain_seconds'),lifetime=traffic.pop('lifetime'))
        for filename,values in (('repeats.json',activity),
                                ('resources.json',resources),('traffic.json',dict(traffic,status=status))):
            replace_report(filename,dict(values,updated=now))
    except (TypeError,KeyError,*ERRORS):
        warning()
    finally:disconnect()


def run_reports(stop):
    # One background writer replaces snapshots. No HTTP request scans volumes.
    inventory=None
    next_scan=0
    previous=None
    while not stop.is_set():
        status=current_status()
        if previous!=status or time.monotonic()>=next_scan:
            inventory=scan()
            previous=status
            next_scan=time.monotonic()+60
        export(inventory)
        stop.wait(5)


MONTH = r'(?:19[7-9][0-9]|[2-9][0-9]{3})-(?:0[1-9]|1[0-2])'
MONTH_REPORT = re.compile(r'/data-farm-(' + MONTH + r')\.json')


DAY_REPORT = re.compile(r'/data-farm-day-(' + MONTH + r'-[0-3][0-9])\.json')

def daily_activity(day):
    # Only return the selected day's aggregate keys. A live window may span midnight.
    if not ACTIVE or BASE.is_symlink():
        return None
    date = datetime.date.fromisoformat(day)
    if date > farm_maintenance.local_date(time.time()):
        raise ValueError('future day')
    path = BASE/'activity.sqlite3'
    if path.is_symlink() or not path.is_file():
        return None
    with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True, timeout=1)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        rows = [dict(group=group, seen=n, last_seen=stamp, pending=0)
                for key,n,stamp in db.execute(
                    'SELECT name,n,last_seen FROM observations WHERE day=? ORDER BY last_seen DESC,name',
                    ((date-farm_maintenance.EPOCH).days,))
                if approved_group(group:=json.loads(key))]
    return json.dumps(dict(day=day, live=_dashboard_groups(rows)),separators=(',',':')).encode()


def _dashboard_groups(rows):
    """Hide old download paths on the dashboard without rewriting saved history."""
    from log_display import DOWNLOAD_HOSTS
    merged = {}
    result = []
    for row in rows:
        key = row['group']
        if len(key) != 6 or key[1] not in DOWNLOAD_HOSTS or (key[0] in ('guide','acquired') and approved_group(key)) or (
                key[0] in ('local','request') and visible_download(*key[2:], host=key[1])):
            result.append(row)
            continue
        public = (*key[:4], None, key[5])
        if public not in merged:
            merged[public] = dict(row, group=list(public))
            result.append(merged[public])
            continue
        target = merged[public]
        for field in ('seen','pending','recent','total','additional','seconds'):
            if field in row:
                target[field] = target.get(field, 0) + row[field]
        if 'last_seen' in row:
            target['last_seen'] = max(target.get('last_seen', 0), row['last_seen'])
    return result


def public_data(month=None):
    """Read only fixed aggregate reports. No report paths or request data from the client."""
    try:
        if not ACTIVE or BASE.is_symlink():return None
        if month is not None and not re.fullmatch(MONTH, month):return None
        def load(name):
            path = BASE/name
            if path.is_symlink() or not path.is_file():raise ValueError('Invalid report')
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as file:
                return json.load(file)
        # The exporter publishes traffic last. Retry a read crossing the replacement.
        for attempt in range(3):
            result=load('traffic.json')
            resources, repeats = load('resources.json'), load('repeats.json')
            if result['updated'] == resources['updated'] == repeats['updated']:
                break
            if attempt<2:time.sleep(.015)
        else:
            return None
        if result['started'] != int(os.getenv('MIRROR_FARM_STARTED','0')):
            raise ValueError('Awaiting this run')
        # A fixed monthly projection avoids sending years of history every five
        # seconds. A date is only a filter, never a path or an SQL expression.
        local = farm_maintenance.local_date(result['updated'])
        today = result['today'] = local.isoformat()
        result['timezone'] = farm_maintenance.ZONE.key
        earliest = (local-datetime.timedelta(days=30)).isoformat()
        maintenance = result['maintenance']
        result['first_day'] = min(farm_maintenance.local_date(result['since']).isoformat(),
                                  min(result['daily'], default=today),
                                  min(maintenance['days'], default=today))
        def period(records):
            return {day:values for day,values in records.items()
                    if day<=today and (day[:7]==month if month else day>=earliest)}
        result['daily'] = period(result['daily'])
        for key in ('days','runs','recovered_files','summaries'):
            maintenance[key] = period(maintenance.get(key,{}))
        if month:
            history = dict(month=month, daily=result['daily'], updated=result['updated'],
                           maintenance={key:maintenance[key] for key in ('days','runs','recovered_files','summaries')})
            return json.dumps(history,separators=(',',':'),allow_nan=False).encode()
        result['resources']=resources
        result['repeats']=_dashboard_groups(repeats['groups'])
        result['live']=_dashboard_groups(repeats.get('live',[]))
        result['observations']=_dashboard_groups(repeats.get('observations',[]))
        result['domain_seconds']=repeats.get('domain_seconds',{})
        result['lifetime']=repeats.get('lifetime',{})
        if 'groups' in result['lifetime']:
            result['lifetime']['groups']=_dashboard_groups(result['lifetime']['groups'])
        result['mode']=os.getenv('MIRROR_RECOVERY_MODE','automatic')
        docker_ip=os.getenv('MIRROR_LAN_IP') or os.getenv('MIRROR_BRIDGE_IP')
        if docker_ip:result['docker_ip']=docker_ip
        import farm_layout
        result['layout']=farm_layout.saved()
        from tools import portal_settings
        result['update_available']=portal_settings.update_available()
        return json.dumps(result,separators=(',',':'),allow_nan=False).encode()
    except (TypeError,KeyError,AttributeError,*ERRORS):
        return None


def home_http(handler,*,named):
    path=handler.path
    if path!='/' and not path.startswith(('/data-farm','/feedback/')):
        return False
    handler.farm_home=True
    handler.farm_read=True
    handler.close_connection=True
    redirect=(named and path=='/' and handler.command in ('GET','HEAD') and
              not any(handler.headers.get_all(k) for k in ('Cookie','Authorization','Proxy-Authorization',
                                                           'Transfer-Encoding','Content-Length','Expect')))
    handler.send_response(404 if path.startswith('/feedback/') else 302 if redirect else 403)
    if redirect:handler.send_header('Location','https://razer.home.arpa/')
    handler.send_header('Content-Length','0')
    handler.send_header('Connection','close')
    handler.send_header('Cache-Control','no-store')
    handler.end_headers()
    return True


def dashboard(handler):
    from dashboard_http import LanRequest
    if not (isinstance(handler.connection,ssl.SSLSocket) or isinstance(handler,LanRequest)) or not handler.valid_host():
        handler.reply(403)
        return True
    if handler.path not in ('/','/data-farm.js') and not handler.farm_signed_in:
        handler.reply(401)
        return True
    resource = re.fullmatch(r'/data-farm/file/([0-9a-f]{64})',handler.path)
    if resource:
        from tools import device_links
        device_links.deliver(handler,resource[1])
        return True
    legacy = re.fullmatch(r'/data-farm/guides/([0-9A-F]{4})[.]pdf',handler.path)
    if legacy or handler.path.startswith('/master-guides/'):
        from tools import device_guides
        try:
            pid = legacy[1] if legacy else device_guides.GUIDE_IDS[handler.path]
            path = device_guides.path_for(pid)
            raw = device_guides.read(pid)
            if raw is None and handler.guide_navigation():
                raw = device_guides.acquire(pid)
        except KeyError:
            handler.reply(404)
            return True
        except BlockingIOError:
            handler.reply(429,b'Please reopen the guide in 30 seconds.',headers=[('Retry-After','30')],content_type='text/plain')
            return True
        except device_guides.ERRORS:
            handler.reply(503,b'The guide is unavailable. Check the server connection and try the link again in 30 seconds.',
                          headers=[('Retry-After','30')],content_type='text/plain')
            return True
        if raw is None:
            handler.reply(404,b'This guide is not available offline yet.',content_type='text/plain')
            return True
        import io
        from tools import device_links
        device_links.stream(handler,io.BytesIO(raw),len(raw),path.rsplit('/',1)[1],'application/pdf')
        return True
    if handler.path in ('/data-farm-backup.jsonl','/data-farm-previous.jsonl','/data-farm-restore'):
        import farm_backup
        farm_backup.handle(handler)
        return True
    month = MONTH_REPORT.fullmatch(handler.path)
    day = DAY_REPORT.fullmatch(handler.path)
    if not month and not day and handler.path not in ('/', '/data-farm.json', '/data-farm.js', '/data-farm-settings.json', '/data-farm-devices.json', '/data-farm-resources.zip', '/data-farm-catalog.zip'):
        handler.reply(404)
        return True
    handler.farm_home=True
    import farm_page
    handler.close_connection=True
    headers=handler.headers
    request=handler.requestline.split()
    code=200
    body=b''
    mime='text/plain; charset=utf-8'
    if handler.command not in ('GET','HEAD'):
        code=405
    elif (len(request)!=3 or request[1]!=handler.path or
          headers.get_all('Content-Length',[]) not in ([],['0']) or
          any(headers.get_all(key,[]) for key in ('Transfer-Encoding','Expect'))):
        code=400
    elif any(headers.get_all(key,[]) for key in ('Authorization','Proxy-Authorization')):
        code=403
    elif handler.path=='/data-farm-settings.json':
        from tools import portal_settings
        mime='application/json; charset=utf-8'
        values=portal_settings.export()
        if not values['address'] and isinstance(handler,LanRequest):values['address']=handler.lan_host
        body=json.dumps(values,separators=(',',':')).encode()
    elif handler.path=='/data-farm-devices.json':
        from tools.device_resources import dashboard_bytes
        mime='application/json; charset=utf-8'
        body=dashboard_bytes()
    elif handler.path in ('/data-farm-resources.zip','/data-farm-catalog.zip'):
        from tools.device_resources import resources_zip
        try:
            body=resources_zip(catalog=True) if handler.path=='/data-farm-catalog.zip' else resources_zip()
            if body is None:
                code=404
                body=b''
            else:
                mime='application/zip'
        except BlockingIOError:
            code=429
        except ERRORS:
            code=503
    elif day:
        mime='application/json; charset=utf-8'
        try:
            body=daily_activity(day.group(1))
            if body is None:code=503;body=b'{}'
        except ValueError:code=400;body=b'{}'
        except ERRORS:code=503;body=b'{}'
    elif month or handler.path=='/data-farm.json':
        mime='application/json; charset=utf-8'
        body=public_data(month.group(1) if month else None)
        if body is None:code=503;body=b'{}'
    elif handler.path=='/data-farm.js':
        mime='text/javascript; charset=utf-8'
        body=farm_page.SCRIPT.encode('utf-8')
    else:
        mime='text/html; charset=utf-8'
        import farm_layout
        state='signed' if handler.farm_signed_in else ('locked' if handler.server.auth else 'setup')
        layout=json.dumps(farm_layout.saved(),separators=(',',':'))
        # saved() permits numeric dimensions, panel indices and unit codes only.
        remaining=handler.server.auth.remaining(handler.token()) if handler.farm_signed_in else 0
        body=(farm_page.PAGE.replace('%%ACCESS%%',state).replace('%%TTL%%',str(remaining))
              .replace('%%LAYOUT%%',layout).encode('utf-8'))
    handler.farm_read=code==200
    handler.send_response(code)
    for k,v in (
        ('Content-Length',str(len(body))),('Content-Type',mime),('Connection','close'),
        ('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),
        ('Cross-Origin-Resource-Policy','same-origin'),('Referrer-Policy','no-referrer'),
        ('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")):
        handler.send_header(k,v)
    if code==200 and mime=='application/zip':
        handler.send_header('Content-Disposition','attachment; filename="Razer-TXT-Resources.zip"')
    if code==405:handler.send_header('Allow','GET, HEAD')
    handler.end_headers()
    if handler.command=='GET' and body:handler.wfile.write(body)
    return True
