"""Local-first downloads, PDF verification and compatibility with earlier saved guides."""
from contextlib import closing, contextmanager
from concurrent.futures import Future
import hashlib
import http.client
import io
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import threading
import time
from urllib.parse import quote, unquote

import bypass
import data_farm
from log_display import GUIDE_HOST
from tools.device_details import DETAILS
from tools.device_references import MANUALS
from tools import public_downloads as files

STORE = Path('/discovery/device-guides.sqlite3')
LIMIT = 24 * 1024 * 1024
PREFIX = files.PREFIX
PATHS = {pid: url[len(PREFIX):] for pid, row in DETAILS.items()
         if (url := row.get('Guide') or '').startswith(PREFIX+'/') and files.pdf_path(url[len(PREFIX):])}
GUIDE_IDS = {path:pid for pid,path in PATHS.items()}
GUIDE_IDS.update({files.from_url(url):pid for pid,url in MANUALS.items()})
LOCK = threading.Lock()
FLIGHTS = {}
RETRY = {}
ERRORS = (OSError, ValueError, sqlite3.Error, http.client.HTTPException, subprocess.SubprocessError)


def require(ok):
    if not ok:
        raise ValueError('Invalid device guide')


def path_for(pid):
    if type(pid) is not str or pid not in PATHS:
        raise KeyError('Unknown guide')
    return PATHS[pid]


def validate_pdf(raw):
    require(0 < len(raw) <= LIMIT and re.match(rb'%PDF-(?:1\.[0-7]|2\.0)[\r\n]', raw))
    tail = re.search(rb'startxref\s+([0-9]{1,10})\s+%%EOF[\x00\t\r\n ]*\Z', raw[-2048:])
    require(tail and 0 < int(tail[1]) < len(raw))
    # Read page metadata without executing actions or rendering the document.
    result = subprocess.run(['/usr/bin/pdfinfo', '-'], input=raw, capture_output=True,
                            timeout=6, env={'LC_ALL': 'C', 'HOME': '/nonexistent'})
    require(result.returncode == 0 and b'Syntax Error' not in result.stderr)
    for rule in (rb'^Pages:\s+[1-9][0-9]{0,3}\s*$', rb'^JavaScript:\s+no\s*$', rb'^Encrypted:\s+no\s*$'):
        require(re.search(rule, result.stdout, re.M))


def fetch(path):
    require(files.pdf_path(path))
    with io.BytesIO() as stage:
        files.receive(path, stage, LIMIT)
        return stage.getvalue()


@contextmanager
def database(write=False):
    require(stat.S_ISDIR(STORE.parent.lstat().st_mode))
    for suffix in ('', '-journal', '-wal', '-shm'):
        try:
            info = STORE.with_name(STORE.name + suffix).lstat()
        except FileNotFoundError:
            continue
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    if not write and not STORE.exists():
        yield None
        return
    with closing(sqlite3.connect(STORE.as_uri() + ('?mode=rwc' if write else '?mode=ro'),
                                 timeout=4, uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA foreign_keys=ON')
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, LIMIT + 4096)
        with db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            if write:
                db.execute('CREATE TABLE IF NOT EXISTS pdf (sha TEXT PRIMARY KEY, body BLOB NOT NULL)')
                db.execute('CREATE TABLE IF NOT EXISTS guides (url TEXT PRIMARY KEY, sha TEXT NOT NULL REFERENCES pdf(sha))')
            yield db


def checked(sha, body):
    require(type(body) is bytes and 0 < len(body) <= LIMIT and hashlib.sha256(body).hexdigest() == sha)
    return body


def read(pid):
    return read_pdf(path_for(pid))


def read_pdf(path):
    require(files.pdf_path(path))
    if not STORE.exists() and not STORE.is_symlink():
        return None
    with database() as db:
        row = db.execute('SELECT guides.sha, body FROM guides LEFT JOIN pdf USING(sha) WHERE url=?',
                         (files.original(path),)).fetchone()
        return checked(*row) if row else None


def inventory(verify=False):
    if not STORE.exists() and not STORE.is_symlink():
        return set(), {'objects': 0, 'bytes': 0, 'urls': 0}
    with database() as db:
        links = dict(db.execute('SELECT url,sha FROM guides'))
        require(all(files.pdf_path(files.from_url(url)) for url in links))
        sizes = dict(db.execute('SELECT sha,length(body) FROM pdf'))
        require(set(sizes) == set(links.values()))
        for sha, size in sizes.items():
            require(isinstance(sha, str) and re.fullmatch('[a-f0-9]{64}', sha) and 0 < size <= LIMIT)
        if verify:
            require(db.execute('PRAGMA quick_check').fetchall() == [('ok',)])
            for sha, raw in db.execute('SELECT sha,body FROM pdf'):
                validate_pdf(checked(sha, raw))
        return set(links), {'objects': len(sizes), 'bytes': sum(sizes.values()), 'urls': len(links)}


def attach(data):
    try:
        urls, _ = inventory()
    except ERRORS:
        urls = set()
    data['guide_fetch'] = bypass.enabled()
    data['saved_guides'] = sorted(urls)
    data['guide_ids'] = sorted(PATHS.keys() | MANUALS.keys())


def store(path, raw):
    require(files.pdf_path(path))
    validate_pdf(raw)
    sha = hashlib.sha256(raw).hexdigest()
    with database(True) as db:
        db.execute('INSERT OR IGNORE INTO pdf VALUES (?,?)', (sha, raw))
        require(db.execute('SELECT body=? FROM pdf WHERE sha=?', (raw, sha)).fetchone() == (1,))
        db.execute('INSERT INTO guides VALUES (?,?)', (files.original(path), sha))


def acquire(pid):
    return _obtain(path_for(pid), portal=True)


def _obtain(path, *, portal=False, handler=None):
    """Share a single commit. Each file response has an independent read position."""
    pdf = files.pdf_path(path)
    with LOCK:
        pending = FLIGHTS.get(path)
        if pending is None:
            if len(FLIGHTS) >= 4:
                raise BlockingIOError()
            FLIGHTS[path] = job = Future()
    if pending is not None:
        result = pending.result(timeout=45 if pdf else 615)
        return result if pdf else files.open_file(path)
    try:
        raw = read_pdf(path) if pdf else files.open_file(path)
        if raw is None:
            if not bypass.enabled():
                raise PermissionError()
            if time.monotonic() < RETRY.get(path,0):
                raise BlockingIOError()
            try:
                if pdf:
                    files.reserve(STORE.parent,2*LIMIT)
                    raw = fetch(path)
                    store(path,raw)
                else:
                    files.store(path)
                    raw = files.open_file(path)
                    require(raw is not None)
            except ERRORS:
                with LOCK:
                    if len(RETRY)>=512:RETRY.pop(next(iter(RETRY)))
                    RETRY[path]=time.monotonic()+30
                raise
            if handler is not None:
                handler.download_saved = True
            if portal:
                data_farm.observe(('guide',GUIDE_HOST,'https','GET',path,200),0)
        job.set_result(raw if pdf else True)
        return raw
    except BaseException as exc:
        job.set_exception(exc)
        raise
    finally:
        with LOCK:
            FLIGHTS.pop(path,None)


def serve(handler):
    import server
    h = handler.headers
    handler.close_connection = True
    path = handler.path
    tokens = handler.requestline.split()
    if (not files.public_path(path) or len(tokens)!=3 or tokens[1]!=path or
            handler.command not in ('GET','HEAD') or h.get_all('Content-Length',[]) not in ([],['0']) or
            any(k in h for k in ('Transfer-Encoding','Authorization','Proxy-Authorization','Expect'))):
        return handler.reply(403)
    host = getattr(handler.connection, 'mirror_name', GUIDE_HOST)
    ref = files.reference(host, path)
    pdf = files.pdf_path(ref)
    try:
        if handler.command=='HEAD' or any('prefetch' in h.get(k,'').lower() for k in ('Purpose','Sec-Purpose','X-Moz')):
            raw = read_pdf(ref) if pdf else files.open_file(ref)
        else:
            raw = _obtain(ref,handler=handler)
    except (files.Missing,PermissionError):
        return handler.reply(404)
    except ERRORS:
        return handler.reply(503,[('Retry-After','30')])
    if raw is None:
        return handler.reply(404)
    source,size = (io.BytesIO(raw),len(raw)) if pdf else raw
    with source:
        handler.download_path = path
        start,end,status = 0,size-1,200
        if handler.command=='GET' and 'Range' in h and 'If-Range' not in h:
            try:
                value, = h.get_all('Range')
                start,end = server.parse_range(value,size)
                status = 206
            except ValueError:
                return handler.reply(416,[('Content-Range',f'bytes */{size}')])
        handler.send_response(status)
        handler.send_header('Content-Type','application/pdf' if pdf else 'application/octet-stream')
        mode = 'inline' if pdf else 'attachment'
        filename = path.rsplit('/',1)[1]
        disposition = f'{mode}; filename="{filename}"'
        if '%' in filename:
            disposition += "; filename*=UTF-8''" + quote(unquote(filename), safe='')
        handler.send_header('Content-Disposition',disposition)
        handler.send_header('Cache-Control','private, no-cache')
        handler.send_header('X-Content-Type-Options','nosniff')
        handler.send_header('Referrer-Policy','no-referrer')
        if not pdf:
            handler.send_header('Content-Security-Policy',"default-src 'none'; sandbox")
        handler.send_header('Connection','close')
        handler.send_header('Accept-Ranges','bytes')
        if status==206:
            handler.send_header('Content-Range',f'bytes {start}-{end}/{size}')
        remaining=end-start+1
        handler.send_header('Content-Length',str(remaining))
        handler.end_headers()
        if handler.command=='GET':
            source.seek(start)
            files.send_body(handler, source, remaining)
