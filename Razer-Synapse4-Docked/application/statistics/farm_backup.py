"""Signed-in Data Farm transfers. Import only typed counters from a reviewed file."""
import contextlib
import datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import ssl
import tempfile
import threading
import time

import data_farm as farm
import farm_layout
import farm_maintenance as maintenance

FORMAT = 'Razer Data Farm'
VERSION = 6
MAX_BYTES = 512 * 1024**2
MAX_LINE = 2048
MAX_SUM = (1 << 53) - 1
MAX_PORTS = 256
MAX_RUNS = 100000
# Older files contain mixed and local-service totals. Validate the original
# names for compatibility without publishing or reclassifying those totals.
LEGACY = {'in','out','requests','blocked','not_found','tls_connections',
          'dashboard_requests','home_requests','vault_requests','unassigned_requests',
          'services_in','services_out'}
GATE = threading.Lock()
REVIEWS = {}
# All identifiers and column orders are server-defined. No uploaded database or SQL.
TABLES = {
    'farm_dates': 'day',
    'layout': 'slot,body',
    'hourly': 'hour,port,metric,total',
    'counters': 'day,port,metric,total',
    'windows': 'closed,name,n,seconds',
    'observations': 'day,name,n,last_seen',
    'farm_runs': 'stamp,began,trigger,result,finished,bytes,checked,updated,recovered',
    'farm_detail': 'stamp,'+','.join(maintenance.DETAIL),
    'farm_audit': 'stamp,'+','.join(maintenance.AUDIT),
}
FILTERS = {'counters':" WHERE day!='run'", 'farm_runs':" WHERE result!='running'"}


class Conflict(Exception):
    pass


def check(ok):
    if not ok:
        raise ValueError('Invalid statistics')


def number(n, maximum=MAX_SUM):
    return type(n) is int and 0 <= n <= maximum


def group_key(key):
    # Reuse the same closed set of names, endpoints and operations as the logger.
    import diagnostics as d
    check(type(key) is list and len(key) in (3, 6))
    check(all(type(v) is str or v is None for v in key))
    if len(key)==3:
        kind,host,event=key
        check(kind=='connection')
        if event=='tls_sni_or_callback':
            check(host in d.AXON_HOSTS)
        else:
            row=dict(event=kind, host=host, category=event, stage='tls_handshake', peer_timeout=False)
            check(d._telemetry_key(row)==tuple(key))
    else:
        kind,host,transport,method,path,operation=key
        check(kind=='http')
        row=dict(event=kind,host=host,transport=transport,method=method,
                 category='diagnostic_host_blocked',status=403,body_bytes_written=0,
                 body_write_complete=True,diagnostic_endpoint_observed=path,diagnostic_operation=operation)
        check(d._telemetry_key(row)==tuple(key))
    return json.dumps(key,separators=(',',':'))


def observation_key(key):
    """Only export or import the bounded, public branch keys used by diagnostics."""
    import diagnostics as d
    check(type(key) is list and len(key) in (3,6))
    check(type(key[0]) is str and type(key[1]) is str and farm.approved_group(key))
    kind,host,transport=key[:3]
    if kind in ('online','guide','acquired'):
        # approved_group already checks the public download tuple.
        return json.dumps(key,separators=(',',':'))
    if kind in ('local','request'):
        check(len(key)==6 and transport in ('http','https'))
        method,path,status=key[3:]
        check(type(method) is str and method in d.METHODS|{'OTHER'})
        check(type(status) is int and 200<=status<=599)
        check((kind=='local')==(farm.outcome(status)=='razer_local'))
        if host in d.DOWNLOAD_HOSTS and path is not None:
            check(farm.visible_download(transport, method, path, status, host))
        elif path is not None:
            check(host in d.p.NAMES and type(path) is str and len(path)<=320 and
                  (d.declared_log_target(host+path) or d.verified_public_path(host,path)))
    elif kind=='bypass':
        check(len(key)==3 and transport in ('connected','capacity_limit','unavailable'))
    elif kind=='connection' and transport=='resource_tls_accepted':
        check(len(key)==3)
    else:
        return group_key(key)
    return json.dumps(key,separators=(',',':'))


def encode(row):
    return (json.dumps(row,separators=(',',':'),allow_nan=False)+'\n').encode('ascii')


def write_snapshot(db, out, previous=False):
    state=dict(db.execute('SELECT name,value FROM state'))
    prefix='before_' if previous else ''
    if previous and 'previous_saved' not in state:
        raise Conflict('No safety copy is available.')
    created=state['previous_saved'] if previous else int(time.time())
    since=state['previous_since'] if previous else state['since']
    digest=hashlib.sha256()
    def send(row):
        line=encode(row)
        check(len(line)<=MAX_LINE)
        if out.tell()+len(line)+128>MAX_BYTES:
            raise Conflict('This history exceeds the 512 MiB transfer limit.')
        digest.update(line)
        out.write(line)
    send([FORMAT,VERSION,created,since])
    empty=True
    ports=set()
    for name,columns in TABLES.items():
        if name=='layout' and not previous:
            send(['layout',1,farm_layout.current(db) or farm_layout.defaults()])
            continue
        if name in ('farm_detail','farm_audit','hourly','layout'):
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (prefix+name,)).fetchone():continue
        if previous and name=='observations' and not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='before_observations'").fetchone():
            continue
        sql='SELECT '+columns+' FROM '+prefix+name+FILTERS.get(name,'')
        if name in ('farm_audit','farm_detail'):
            sql+=" WHERE stamp IN (SELECT stamp FROM "+prefix+"farm_runs WHERE result!='running')"
        if name=='farm_runs':
            # A safety copy from an older build has no response measurements.
            has_responses=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                                     (prefix+'farm_responses',)).fetchone()
            sql=('SELECT '+columns+(',upstream_404' if has_responses else ',NULL')+
                 ' FROM '+prefix+name+(' LEFT JOIN '+prefix+'farm_responses USING(stamp)' if has_responses else '')+
                 FILTERS[name])
        if name=='hourly':sql+=f' WHERE hour BETWEEN {created//3600-23} AND {created//3600}'
        for index,row in enumerate(db.execute(sql)):
            if name=='layout':
                row=(1,farm_layout.validate(json.loads(row[1])))
            if name in ('counters','hourly') and not farm.metric_allowed(row[1],row[2]):
                continue
            if name=='counters':
                ports.add(row[1])
                if len(ports)>MAX_PORTS:
                    raise Conflict('Too many distinct ports for a dashboard transfer. Use a full host backup.')
            if name=='farm_runs' and index>=MAX_RUNS:
                raise Conflict('Too many maintenance runs for a dashboard transfer. Use a full host backup.')
            if name in ('windows','observations'):
                key=json.loads(row[1])
                if not farm.approved_group(key):
                    continue
                (group_key if name=='windows' else observation_key)(key)
                row=(row[0],key,*row[2:])
            send([name,*row])
            empty=False
    if empty:
        raise Conflict('Waiting for the first statistics report.')
    out.write(encode(['sha256',digest.hexdigest()]))
    return created


def read_snapshot(stream, size, path):
    """Validate line by line into a new local staging DB. Never open client bytes as SQLite."""
    remaining=size
    digest=hashlib.sha256()
    def read():
        nonlocal remaining
        check(remaining>0)
        raw=stream.readline(min(remaining,MAX_LINE))
        check(raw.endswith(b'\n'))
        remaining-=len(raw)
        row=json.loads(raw.decode('ascii'))
        check(type(row) is list and row and raw==encode(row))
        if row[0]!='sha256':
            digest.update(raw)
        return row

    head=read()
    check(len(head)==4 and head[0]==FORMAT and type(head[1]) is int and head[1] in (1,2,3,4,5,VERSION))
    version=head[1]
    created,since=head[2:]
    check(number(created,int(time.time())+300) and number(since,created) and since>0)
    last=datetime.datetime.fromtimestamp(created+(14*3600 if version>=4 else 0),datetime.timezone.utc).date().isoformat()
    def day(value):
        check(type(value) is str and '1970-01-01'<=value<=last and
              datetime.date.fromisoformat(value).isoformat()==value)

    counts={k:0 for k in TABLES}
    totals={}
    ports=set()
    statements={k:'INSERT INTO '+k+' VALUES('+','.join('?' for _ in v.split(','))+')' for k,v in TABLES.items()}
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.executescript(farm.SCHEMA)
        while True:
            key,*fields=read()
            if key=='sha256':
                check(not remaining and fields==[digest.hexdigest()])
                break
            upstream=None
            if key=='farm_runs' and version>=2:
                check(len(fields)==10)
                upstream=fields.pop()
                check(upstream is None or number(upstream))
            check(key in TABLES and len(fields)==len(TABLES[key].split(',')))
            if key=='farm_dates':
                day(fields[0])
            elif key=='layout':
                check(version>=5 and type(fields[0]) is int and fields[0]==1 and not counts[key])
                fields[1]=json.dumps(farm_layout.validate(fields[1]),separators=(',',':'))
            elif key=='hourly':
                hour,port,metric,n=fields
                check(version>=5 and number(hour,created//3600) and created//3600-24<=hour)
                check(number(port,65535) and farm.metric_allowed(port,metric) and number(n))
                totals['hourly',metric]=totals.get(('hourly',metric),0)+n
                check(totals['hourly',metric]<=MAX_SUM)
            elif key=='counters':
                date,port,metric,n=fields
                day(date)
                check(number(port,65535) and (port in (0,80,443) or port>=1024))
                ports.add(port)
                check(len(ports)<=MAX_PORTS)
                check(farm.metric_allowed(port,metric) or (version==1 and port!=0 and metric in LEGACY))
                check(number(n))
                totals[metric]=totals.get(metric,0)+n
                check(totals[metric]<=MAX_SUM)
            elif key=='observations':
                date,group,n,last_seen=fields
                check(version>=3 and number(last_seen,created) and number(date) and
                      ((last_seen-12*3600)//86400<=date<=(last_seen+14*3600)//86400
                       if version>=4 else date==last_seen//86400))
                check(number(n) and n>0)
                totals['events']=totals.get('events',0)+n
                check(totals['events']<=MAX_SUM)
                fields[1]=observation_key(group)
            elif key=='windows':
                end,group,n,seconds=fields
                check(number(end,created*1000+999) and end>0 and number(n,2**31-1) and n>0 and number(seconds,600))
                totals['ao']=totals.get('ao',0)+n
                check(totals['ao']<=MAX_SUM)
                fields[1]=group_key(group)
                if version>=2:
                    check(farm.approved_group(group))
            elif key=='farm_detail':
                check(version>=6 and isinstance(fields[0],str) and (fields[1] is None or number(fields[1])))
                check(all(number(n) for n in fields[2:]))
                run=db.execute('SELECT bytes FROM farm_runs WHERE stamp=?',(fields[0],)).fetchone()
                check(run is not None and number(run[0]) and sum(fields[4:])==run[0] and fields[2]<=run[0])
            elif key=='farm_audit':
                check(version>=4 and isinstance(fields[0],str) and all(n is None or number(n) for n in fields[1:]))
                run=db.execute('SELECT checked,updated FROM farm_runs WHERE stamp=?',(fields[0],)).fetchone()
                check(run is not None)
                if all(n is not None for n in fields[3:]):check(sum(fields[3:])==run[0])
                if fields[1] is not None and fields[2] is not None:check(fields[2]<=fields[1])
            elif key=='farm_runs':
                check(counts[key]<MAX_RUNS)
                stamp,began,trigger,result,finished,*measures=fields
                check(type(stamp) is str and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)',stamp))
                check(number(began,created) and maintenance.epoch(stamp)==began)
                check(trigger in (maintenance.TRIGGERS if version>=3 else ('manual','scheduled')) and result in maintenance.RESULTS[1:])
                check((finished is None and result=='interrupted_restart') or
                      (number(finished,created) and began<=finished))
                check(all(n is None or number(n) for n in measures))
            db.execute(statements[key],fields)
            if upstream is not None:
                db.execute('INSERT INTO farm_responses VALUES(?,?)',(stamp,upstream))
            counts[key]+=1
        check(any(counts.values()))
    return dict(created=created,since=since,days=counts['farm_dates'],runs=counts['farm_runs'],
                windows=counts['windows'],requests=totals.get('razer_requests',0)),digest.hexdigest()


def revision(db):
    row=db.execute("SELECT value FROM state WHERE name='history_revision'").fetchone()
    return row[0] if row else 0


def replace_history(db, path, since, expected):
    """A single commit replaces saved data and its safety copy. Worker state stays live."""
    db.execute('ATTACH DATABASE ? AS incoming',(str(path),))
    try:
        with db:
            db.execute('BEGIN IMMEDIATE')
            if revision(db)!=expected:
                raise Conflict('History changed. Review the backup again.')
            if db.execute("SELECT 1 FROM farm_runs WHERE result='running' LIMIT 1").fetchone():
                raise Conflict('Maintenance is running. Wait for it to finish and review the backup again.')
            old_since=db.execute("SELECT value FROM state WHERE name='since'").fetchone()[0]
            # A superseded cleanup trigger must never re-import deliberately replaced rows.
            db.execute('DROP TRIGGER IF EXISTS save_expired_window')
            db.execute('DROP TRIGGER IF EXISTS save_expired_pass')
            db.execute('DROP TABLE IF EXISTS main.before_farm_responses')
            db.execute('CREATE TABLE main.before_farm_responses AS SELECT stamp,upstream_404 FROM main.farm_responses')
            db.execute('DELETE FROM main.farm_responses')
            db.execute('INSERT INTO main.farm_responses SELECT stamp,upstream_404 FROM incoming.farm_responses')
            layout=farm_layout.current(db) or farm_layout.defaults()
            db.execute('INSERT OR REPLACE INTO main.layout VALUES(1,?)',(json.dumps(layout,separators=(',',':')),))
            for name,columns in TABLES.items():
                where=FILTERS.get(name,'')
                db.execute('DROP TABLE IF EXISTS main.before_'+name)
                db.execute('CREATE TABLE main.before_'+name+' AS SELECT '+columns+' FROM main.'+name+where)
                if name=='layout' and not db.execute('SELECT 1 FROM incoming.layout').fetchone():continue
                db.execute('DELETE FROM main.'+name+where)
                db.execute('INSERT INTO main.'+name+' SELECT '+columns+' FROM incoming.'+name)
            db.executemany('INSERT OR REPLACE INTO state VALUES(?,?)',
                           [('previous_saved',int(time.time())),('previous_since',old_since),
                            ('since',since),('history_revision',expected+1)])
    finally:
        db.execute('DETACH DATABASE incoming')


def restore(db, stream, size, action, origin):
    now=time.monotonic()
    for k in list(REVIEWS):
        if REVIEWS[k][0]<now:
            del REVIEWS[k]
    review=REVIEWS.pop(action,None)
    if action!='preview' and (not review or review[1]!=origin):
        raise Conflict('Review expired. Select the backup again.')
    if shutil.disk_usage(farm.BASE).free < 32*1024**2 + size*3:
        raise Conflict('Insufficient free space for a safe restore.')
    with tempfile.TemporaryDirectory(prefix='.review-',dir=farm.BASE) as tmp:
        path=Path(tmp)/'validated.sqlite3'
        info,digest=read_snapshot(stream,size,path)
        if action=='preview':
            if len(REVIEWS)>=16:
                del REVIEWS[next(iter(REVIEWS))]
            ticket=secrets.token_hex(24)
            REVIEWS[ticket]=(time.monotonic()+300,origin,digest,revision(db))
            return dict(info,ticket=ticket)
        if review[2]!=digest or time.monotonic()>review[0]:
            raise Conflict('The file changed or the review expired. Review the backup again.')
        replace_history(db,path,info['since'],review[3])
        REVIEWS.clear()
        return dict(info,restored=True)


def send(handler, code, length, filename=None):
    handler.farm_read=code==200
    handler.send_response(code)
    headers={'Content-Length':str(length),'Connection':'close','Cache-Control':'no-store',
             'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
             'Cross-Origin-Resource-Policy':'same-origin','X-Frame-Options':'DENY',
             'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'",
             'Content-Type':'application/json; charset=utf-8'}
    if filename:
        headers['Content-Type']='application/octet-stream'
        headers['Content-Disposition']='attachment; filename="'+filename+'"'
    for k,v in headers.items():
        handler.send_header(k,v)
    handler.end_headers()


def handle(handler):
    """Keep the local network and origin checks in addition to the shared session."""
    handler.farm_home=True
    handler.close_connection=True
    h=handler.headers
    def answer(code,value):
        raw=encode(value)
        send(handler,code,len(raw))
        if handler.command!='HEAD':
            handler.wfile.write(raw)

    from dashboard_http import LanRequest
    if not getattr(handler,'farm_signed_in',False) or not (isinstance(handler.connection,ssl.SSLSocket) or isinstance(handler,LanRequest)):
        return answer(401,{'error':'Sign in to Data Farm.'})
    upload=handler.path=='/data-farm-restore'
    if handler.command!=('POST' if upload else 'GET'):
        return answer(405,{'error':'Unsupported method.'})
    request=handler.requestline.split()
    if (len(request)!=3 or request[1]!=handler.path or len(h.get_all('Host',[]))!=1 or
        any(h.get_all(k,[]) for k in ('Expect','Transfer-Encoding','Content-Encoding','Authorization','Proxy-Authorization')) or
        h.get_all('Sec-Fetch-Site',[]) not in ([],['same-origin'])):
        return answer(403,{'error':'Use the local dashboard.'})
    try:
        addr=ipaddress.ip_address(handler.client_address[0])
        if addr.version==6 and addr.ipv4_mapped:
            addr=addr.ipv4_mapped
        if not (addr.is_private or addr.is_loopback):
            return answer(403,{'error':'Statistics transfers require a local connection.'})
    except ValueError:
        return answer(403,{'error':'Invalid client.'})
    origin=('https://' if isinstance(handler.connection,ssl.SSLSocket) else 'http://')+h['Host'].lower()
    lengths=h.get_all('Content-Length',[])
    if upload:
        actions=h.get_all('X-Data-Farm-Review',[])
        if (h.get_all('Origin',[])!=[origin] or h.get_all('Content-Type',[])!=['application/octet-stream']
            or len(actions)!=1 or not re.fullmatch(r'preview|[0-9a-f]{48}',actions[0])):
            return answer(403,{'error':'Open the restore dialog on this dashboard.'})
        if len(lengths)!=1 or not re.fullmatch(r'[1-9][0-9]{0,8}',lengths[0]) or int(lengths[0])>MAX_BYTES:
            return answer(413,{'error':'Choose a statistics file up to 512 MiB.'})
    elif lengths not in ([],['0']):
        return answer(400,{'error':'Unexpected download body.'})
    # An immediate confirmation may arrive while the preview connection is closing.
    if not farm.ACTIVE or not GATE.acquire(timeout=2):
        return answer(503,{'error':'Statistics are busy. Try again shortly.'})
    started=False
    try:
        handler.connection.settimeout(30)
        farm.flush()
        if upload:
            # A metered request can flush and close the request thread's connection.
            # Use a dedicated handle for the two-phase restore.
            farm._db()
            farm.disconnect()
            with contextlib.closing(sqlite3.connect(farm.BASE/'activity.sqlite3',timeout=5)) as db:
                db.execute('PRAGMA trusted_schema=OFF')
                result=restore(db,handler.rfile,int(lengths[0]),actions[0],origin)
            started=True
            return answer(200,result)
        previous=handler.path=='/data-farm-previous.jsonl'
        db=farm._db()
        with tempfile.TemporaryFile(dir=farm.BASE) as out:
            with db:
                db.execute('BEGIN')
                created=write_snapshot(db,out,previous)
            name=time.strftime('Data-Farm-%Y%m%d-%H%M%S-UTC.jsonl',time.gmtime(created))
            started=True
            send(handler,200,out.tell(),name)
            out.seek(0)
            shutil.copyfileobj(out,handler.wfile,128*1024)
    except Conflict as exc:
        if not started:answer(409,{'error':str(exc)})
    except (ValueError,TypeError,OverflowError,RecursionError,sqlite3.IntegrityError,KeyError):
        if not started:answer(400,{'error':'Invalid, damaged or unsupported Data Farm backup.'})
    except (OSError,sqlite3.Error):
        if not started:answer(503,{'error':'Statistics storage unavailable. Check disk space and try again.'})
    finally:
        farm.disconnect()
        GATE.release()

