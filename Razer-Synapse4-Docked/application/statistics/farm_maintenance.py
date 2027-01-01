"""Data Farm's view of scheduled, manual, background recovery and retry passes.

Only the scheduler tags its own children. The shared recovery worker tags one
proactive request at a time. A client download never contributes to a pass.
Per-pass amounts come from the worker that handled each transfer.
"""
import contextlib
import datetime
import json
import os
import threading
from zoneinfo import ZoneInfo

ZONE = ZoneInfo(os.environ.get('TZ') or 'UTC')
EPOCH = datetime.date(1970, 1, 1)

def local_date(stamp):
    return datetime.datetime.fromtimestamp(stamp, ZONE).date()

def day_number(stamp):
    return (local_date(stamp) - EPOCH).days

SOURCES = ('packages', 'visuals', 'catalogs', 'manifests', 'public_api', 'discovery', 'scripts', 'assets', 'repairs', 'other_bytes')
DETAIL = ('suspended','unchanged_bytes','not_modified',*SOURCES)
SCHEMA = """
CREATE TABLE IF NOT EXISTS farm_detail (
  stamp TEXT PRIMARY KEY, suspended INTEGER, unchanged_bytes INTEGER DEFAULT 0,
  not_modified INTEGER DEFAULT 0, packages INTEGER DEFAULT 0, visuals INTEGER DEFAULT 0, catalogs INTEGER DEFAULT 0, manifests INTEGER DEFAULT 0, public_api INTEGER DEFAULT 0, discovery INTEGER DEFAULT 0, scripts INTEGER DEFAULT 0, assets INTEGER DEFAULT 0, repairs INTEGER DEFAULT 0, other_bytes INTEGER DEFAULT 0) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS farm_runs (
  stamp TEXT PRIMARY KEY, began INTEGER NOT NULL, trigger TEXT NOT NULL,
  result TEXT NOT NULL, finished INTEGER, bytes INTEGER, checked INTEGER,
  updated INTEGER, recovered INTEGER) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS farm_began ON farm_runs(began);
CREATE TABLE IF NOT EXISTS farm_audit (
  stamp TEXT PRIMARY KEY, detected INTEGER, deferred INTEGER, verified_indexes INTEGER,
  verified_archives INTEGER, verified_recovery INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS farm_responses (
  stamp TEXT PRIMARY KEY, upstream_404 INTEGER NOT NULL) WITHOUT ROWID;
"""
AUDIT = ('detected','deferred','verified_indexes','verified_archives','verified_recovery')
DETAIL_DAYS = 7
TRIGGERS = ('manual', 'scheduled', 'recovery', 'retry')
RESULTS = ('running', 'pass_finished', 'failed', 'interrupted', 'interrupted_restart', 'deferred')
ENV = 'MIRROR_FARM_PASS'
KIND_ENV = 'MIRROR_FARM_TRIGGER'
_local = threading.local()
# Accessed under data_farm.LOCK only.
changes = {}


def epoch(stamp):
    if not isinstance(stamp, str) or len(stamp) > 40:
        return None
    try:
        dt = datetime.datetime.fromisoformat(stamp)
        if dt.tzinfo and dt.utcoffset() == datetime.timedelta(0) and 1970 <= dt.year < 9999:
            return int(dt.timestamp())
    except (OverflowError, ValueError, OSError):
        pass
    return None


def identity(entry):
    if isinstance(entry, dict) and entry.get('trigger') in TRIGGERS:
        stamp = entry.get('started')
        if epoch(stamp) is not None:
            return stamp


def save(db, entry):
    stamp = identity(entry)
    result = entry.get('result', 'running') if stamp else None
    if result not in RESULTS:
        return
    end = epoch(entry.get('finished'))
    begin = epoch(stamp)
    if result != 'running' and (end is None or end < begin):
        return
    db.execute('INSERT INTO farm_runs VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(stamp) '
               'DO UPDATE SET result=excluded.result, finished=excluded.finished WHERE farm_runs.trigger=excluded.trigger',
               (stamp, begin, entry['trigger'], result, end, 0, None, 0, 0))
    # A missing measurement differs from a measured zero.
    if result == 'running':
        db.execute('INSERT OR IGNORE INTO farm_audit(stamp) VALUES(?)', (stamp,))
        db.execute('INSERT OR IGNORE INTO farm_responses VALUES(?,0)', (stamp,))
        db.execute('INSERT OR IGNORE INTO farm_detail(stamp) VALUES(?)', (stamp,))


def read_status(base):
    path = base.parent / 'maintenance_status.json'
    try:
        if not path.is_symlink() and path.is_file() and path.stat().st_size <= 1024 * 1024:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as f:
                value = json.load(f)
            if isinstance(value, dict):
                return value
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def import_background(db, base, since, now):
    """One upgrade only. Recover actual times and outcomes from the scheduler.
    No measurements can be inferred for previously unmetered passes.
    """
    if db.execute("SELECT 1 FROM state WHERE name='background_since'").fetchone():
        return
    db.execute("INSERT INTO state VALUES('background_since',?)", (now,))
    if not since:
        return
    history = read_status(base).get('history')
    if not isinstance(history, list):
        return
    for entry in history[-100:]:
        stamp = identity(entry)
        if not stamp or entry['trigger'] not in ('recovery', 'retry'):
            continue
        began, end = epoch(stamp), epoch(entry.get('finished'))
        if end is None or not since <= began <= end <= now or entry.get('result') not in RESULTS[1:]:
            continue
        db.execute('INSERT OR IGNORE INTO farm_runs VALUES(?,?,?,?,?,NULL,NULL,NULL,NULL)',
                   (stamp, began, entry['trigger'], entry['result'], end))


def interrupt_open_runs(db):
    # The scheduler controls the next pass. Only Data Farm owns its history.
    db.execute("UPDATE farm_runs SET result='interrupted_restart' WHERE result='running'")


def record(entry):
    import data_farm as farm
    if not farm.ACTIVE or not identity(entry):
        return
    try:
        paused = farm.suspension_summary()[0] if entry.get('result') in ('pass_finished','failed') else None
        db = farm._db()
        with db:
            if entry.get('result')=='interrupted_restart':
                # Do not resurrect a run absent from a restored statistics snapshot.
                db.execute("UPDATE farm_runs SET result=?,finished=? WHERE stamp=?",
                           ('interrupted_restart',epoch(entry.get('finished')),identity(entry)))
            else:
                save(db, entry)
                if paused is not None:
                    db.execute('UPDATE farm_detail SET suspended=? WHERE stamp=?',(paused,identity(entry)))
    except farm.ERRORS:
        farm.warning()
    finally:
        farm.disconnect()


@contextlib.contextmanager
def children(entry):
    """The scheduler is a dedicated process. Only its subprocesses inherit this tag."""
    stamp = identity(entry)
    previous = os.environ.pop(ENV, None)
    old_kind = os.environ.pop(KIND_ENV, None)
    if stamp:
        os.environ[ENV] = stamp
        os.environ[KIND_ENV] = entry['trigger']
    try:
        yield
    finally:
        os.environ.pop(ENV, None)
        os.environ.pop(KIND_ENV, None)
        if old_kind is not None:
            os.environ[KIND_ENV] = old_kind
        if previous is not None:
            os.environ[ENV] = previous


@contextlib.contextmanager
def recovery(entry):
    previous = getattr(_local, 'stamp', None)
    stamp = identity(entry)
    _local.stamp = (stamp,entry['trigger']) if stamp else None
    try:
        yield
    finally:
        _local.stamp = previous


def upstream_response(connection):
    """Count each real upstream 404 once, before callers handle or retry it."""
    response = connection.getresponse()
    if response.status == 404 and (getattr(_local, 'stamp', None) or os.environ.get(ENV)):
        add('upstream_404', 1)
    if response.status == 304 and (getattr(_local, 'stamp', None) or os.environ.get(ENV)):
        add('not_modified', 1)
    return response


def add_locked(field, amount):
    stamp,kind = getattr(_local, 'stamp', None) or (os.environ.get(ENV),os.environ.get(KIND_ENV))
    if stamp and kind in TRIGGERS and field in ('bytes', 'updated', 'checked', 'recovered', 'upstream_404', *AUDIT, *DETAIL[1:]) and type(amount) is int and amount >= 0:
        key = (stamp, kind, field)
        changes[key] = changes.get(key, 0) + amount


def add(field, amount):
    import data_farm as farm
    if farm.ACTIVE:
        with farm.LOCK:
            add_locked(field, amount)
            farm._write()


def write(db):
    for (stamp, kind, field), amount in changes.items():
        # Field names come exclusively from the fixed counters above.
        table = 'farm_detail' if field in DETAIL else 'farm_audit' if field in AUDIT else 'farm_responses' if field == 'upstream_404' else 'farm_runs'
        db.execute(f'UPDATE {table} SET {field}=coalesce({field},0)+? '
                   "WHERE stamp IN (SELECT stamp FROM farm_runs WHERE stamp=? AND trigger=?)",
                   (amount, stamp, kind))


# A day can contain a full pass and multiple retries. Never add inventory sizes.
SUM_FIELDS = ('bytes','updated','recovered','upstream_404','detected','deferred',*DETAIL[1:])

def include_run(totals, run):
    totals['count'] = totals.get('count', 0) + 1
    totals.setdefault('began', run['began'])
    totals['last_start'] = run['began']
    if run.get('finished') is not None:totals['suspended'] = run.get('suspended')
    for key in SUM_FIELDS:
        n = run.get(key)
        old = totals.get(key, 0)
        totals[key] = old+n if old is not None and n is not None else None
    if run['checked'] is not None:
        for key in ('checked','verified_indexes','verified_archives','verified_recovery'):
            totals[key] = run[key]
    end = run['finished']
    duration = totals.get('duration',0)
    totals['duration'] = duration+end-run['began'] if end is not None and duration is not None else None
    if run['result']!='pass_finished':
        totals['incomplete'] = totals.get('incomplete',0)+1


def report(db, base, now):
    offline = os.getenv('MIRROR_RECOVERY_MODE') == 'offline'
    status = {} if offline else read_status(base)
    due = status.get('next_due_epoch')
    if type(due) not in (int, float) or not 0 < due < 253402300800:
        due = None
    failures=status.get('full_failures')
    first_detail = local_date(now) - datetime.timedelta(days=DETAIL_DAYS-1)
    days, runs, summaries = {}, {}, {}
    fields = ('began', 'trigger', 'result', 'finished', 'bytes', 'checked', 'updated', 'recovered', 'upstream_404', *AUDIT, *DETAIL)
    current = last = None
    for row in db.execute('SELECT '+','.join(fields)+' FROM farm_runs LEFT JOIN farm_responses USING(stamp) LEFT JOIN farm_audit USING(stamp) LEFT JOIN farm_detail USING(stamp) '
                          'WHERE began<=? ORDER BY began, stamp', (now,)):
        if row[1] not in TRIGGERS or row[2] not in RESULTS:
            continue
        run = dict(zip(fields, row))
        day = local_date(run['began']).isoformat()
        counts = days.setdefault(day, {})
        counts[run['trigger']] = counts.get(run['trigger'], 0) + 1
        include_run(summaries.setdefault(day, {}), run)
        if day >= first_detail.isoformat():
            runs.setdefault(day, []).append(run)
        if run['result'] == 'running':
            current = run
        else:
            last = run

    return dict(offline=offline, full_retry=type(failures) is int and failures>0, due=int(due) if due else None,
                queued=not offline and (base.parent / 'maintenance.request').is_file(),
                current=None if offline else current, last=last, days=days, runs=runs, summaries=summaries,
                recovered_files={day: row['recovered'] for day,row in summaries.items()})
