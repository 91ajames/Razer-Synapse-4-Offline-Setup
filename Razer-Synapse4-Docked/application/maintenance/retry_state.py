"""Bounded, persistent recovery failure history, keyed by exact public declaration."""
import hashlib
import sqlite3
from contextlib import closing
from pathlib import Path

FILE='recovery_failures.sqlite3'
LIMIT=3
INTERVAL=86400
MAX_ROWS=30000
SVG_RECHECK_DETAILS=('svg_embedded_styling','svg_inline_styling','svg_executable_element','svg_active_content','svg_external_content','validation_failed','unclassified_previous_attempt')
RECHECK='svg_policy_recheck'
LOCAL_RECHECK='svg_example_recheck'


def reopen_svg(root, approved):
    """An explicit one-time retry of the original URL. Save the old evidence first."""
    if not approved:
        return []
    if len(approved)>128:
        raise ValueError('SVG review limit')
    reopened=[]
    with closing(connect(root)) as db,db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS svg_example_history (source TEXT, declaration TEXT, failures INTEGER, last_attempt REAL, outcome TEXT, detail TEXT, PRIMARY KEY(source,declaration))')
        for u,(key,reason) in sorted(approved.items()):
            if (not u.startswith('https://apps.razer.com/') or not u.endswith('.svg') or
                    reason not in ('svg_animation','svg_css_function')):
                continue
            row=db.execute('SELECT * FROM failures WHERE source=? AND declaration=? AND failures=? AND outcome=? AND detail=?',
                           (u,key,LIMIT,'recovery_failed',reason)).fetchone()
            if not row:
                continue
            if db.execute('INSERT OR IGNORE INTO svg_example_history VALUES (?,?,?,?,?,?)',row).rowcount!=1:
                continue
            db.execute('UPDATE failures SET failures=0,last_attempt=0,outcome=?,detail=? WHERE source=? AND declaration=?',
                       (RECHECK,LOCAL_RECHECK,u,key))
            reopened.append(u)
    return reopened

def identity(url, expected):
    from refresh import encode
    return hashlib.sha256(encode([url,expected])).hexdigest()

def connect(root, readonly=False):
    path=Path(root)/FILE
    if path.is_symlink():raise OSError('unsafe retry inventory')
    if readonly:return sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=3)
    db=sqlite3.connect(path,timeout=3)
    try:
        db.execute('CREATE TABLE IF NOT EXISTS failures (source TEXT PRIMARY KEY, declaration TEXT NOT NULL, failures INTEGER NOT NULL, last_attempt REAL NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL)')
    except sqlite3.Error:db.close();raise
    return db

def migrate_svg_policy(root):
    """Preserve pre-fix failure evidence and reopen relevant SVGs exactly once."""
    with closing(connect(root)) as db,db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS validation_migrations (name TEXT PRIMARY KEY)')
        # Re-evaluate only rejection categories whose validation rules changed.
        version='numeric_svg_v2'
        if not db.execute('SELECT 1 FROM validation_migrations WHERE name=?',(version,)).fetchone():
            db.execute("CREATE TABLE IF NOT EXISTS svg_v2_history AS SELECT * FROM failures WHERE lower(source) LIKE '%.svg' AND outcome='recovery_failed' AND detail IN ('svg_css_function','svg_css_property','svg_animation')")
            db.execute('UPDATE failures SET failures=0,last_attempt=0,outcome=?,detail=? WHERE source IN (SELECT source FROM svg_v2_history)',(RECHECK,RECHECK))
            db.execute('INSERT INTO validation_migrations VALUES (?)',(version,))
        if db.execute('SELECT 1 FROM validation_migrations WHERE name=?',(RECHECK,)).fetchone():return
        db.execute('CREATE TABLE IF NOT EXISTS previous_svg_failures (source TEXT PRIMARY KEY, declaration TEXT NOT NULL, failures INTEGER NOT NULL, last_attempt REAL NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL)')
        where="lower(source) LIKE '%.svg' AND detail IN ("+','.join('?' for _ in SVG_RECHECK_DETAILS)+')'
        db.execute('INSERT OR IGNORE INTO previous_svg_failures SELECT * FROM failures WHERE '+where,SVG_RECHECK_DETAILS)
        db.execute('UPDATE failures SET failures=0,last_attempt=0,outcome=?,detail=? WHERE '+where,(RECHECK,RECHECK,*SVG_RECHECK_DETAILS))
        db.execute('INSERT INTO validation_migrations VALUES (?)',(RECHECK,))


def rows(root):
    if not (Path(root)/FILE).exists() and not (Path(root)/FILE).is_symlink():return {}
    with closing(connect(root,True)) as db:
        return {r[0]:r[1:] for r in db.execute('SELECT source,declaration,failures,last_attempt,outcome,detail FROM failures ORDER BY source LIMIT ?', (MAX_ROWS,))}

def lookup(root,url):
    path=Path(root)/FILE
    if not path.exists() and not path.is_symlink():return None,0
    with closing(connect(root,True)) as db:
        row=db.execute('SELECT declaration,failures,last_attempt,outcome,detail FROM failures WHERE source=?',(url,)).fetchone()
        return row,db.execute('SELECT count(*) FROM failures').fetchone()[0]


def current(row,key):
    return row if row is not None and row[0]==key else None

def eligible(row,key,now):
    row=current(row,key)
    return row is None or row[1]==0 or (row[1]<LIMIT and now>=row[2]+INTERVAL)

def failure(root,url,key,now,outcome,detail):
    with closing(connect(root)) as db,db:
        db.execute('BEGIN IMMEDIATE')
        old=db.execute('SELECT declaration,failures,last_attempt,outcome,detail FROM failures WHERE source=?',(url,)).fetchone()
        previous=current(old,key)
        if previous is None and old is None and db.execute('SELECT count(*) FROM failures').fetchone()[0]>=MAX_ROWS:
            raise OSError('retry inventory limit reached')
        count=1 if previous is None else min(LIMIT,previous[1]+1)
        if previous and previous[1]==0 and previous[3:5]==(RECHECK,LOCAL_RECHECK):
            count=LIMIT
        db.execute('INSERT INTO failures VALUES (?,?,?,?,?,?) ON CONFLICT(source) DO UPDATE SET declaration=excluded.declaration,failures=excluded.failures,last_attempt=excluded.last_attempt,outcome=excluded.outcome,detail=excluded.detail',(url,key,count,now,outcome,detail))
    changed=previous is None or (outcome,detail)!=previous[3:5] or count==LIMIT
    return count,changed

def clear(root,url):
    if not (Path(root)/FILE).exists():return
    with closing(connect(root)) as db,db:
        db.execute('DELETE FROM failures WHERE source=?',(url,))

def import_legacy(root, candidates, history, attempts, existing):
    """Old ledgers have timestamps/hashes, not counts: record one known attempt.
    Only still-missing, independently declared resources are imported.
    """
    entries=[(u,key,0,0,RECHECK,RECHECK) if u.lower().endswith('.svg') else
             (u,key,1,float(attempts.get(key,0)),'legacy_attempt','unclassified_previous_attempt')
             for u,key in candidates.items() if u not in existing and key in history]
    if not entries:return
    with closing(connect(root)) as db,db:
        db.execute('BEGIN IMMEDIATE')
        room=MAX_ROWS-db.execute('SELECT count(*) FROM failures').fetchone()[0]
        batch=entries[:max(0,room)]
        db.executemany('INSERT OR IGNORE INTO failures VALUES (?,?,?,?,?,?)',batch)
        prior=[(u,key,1,float(attempts.get(key,0)),'legacy_attempt','unclassified_previous_attempt') for u,key,count,*_ in batch if count==0]
        if prior:
            db.execute('CREATE TABLE IF NOT EXISTS previous_svg_failures (source TEXT PRIMARY KEY, declaration TEXT NOT NULL, failures INTEGER NOT NULL, last_attempt REAL NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL)')
            db.executemany('INSERT OR IGNORE INTO previous_svg_failures VALUES (?,?,?,?,?,?)',prior)
