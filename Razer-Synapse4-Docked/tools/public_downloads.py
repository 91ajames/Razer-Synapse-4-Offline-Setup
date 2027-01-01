"""Anonymous downloads from the two Razer download hosts. Never use a URL as a disk path."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import tempfile
import time
from urllib.parse import unquote

import operation
from tools.device_references import MANUALS
from log_display import GUIDE_HOST, SHORT_DOWNLOAD_HOST, DOWNLOAD_HOSTS, PUBLIC_GUIDES

FILE_LIMIT = 2 * 1024**3
CHUNK = 256 * 1024
PREFIX = 'https://' + GUIDE_HOST
KNOWN_URLS = frozenset(MANUALS.values()) | {PREFIX + path for path in PUBLIC_GUIDES}


class Missing(OSError):
    """The origin reports that this file does not exist."""


def public_path(path):
    if (not isinstance(path,str) or not 1 < len(path) <= 1024 or not path.startswith('/')
            or not re.fullmatch(r"(?:[A-Za-z0-9/_.!$'()*+,~&=-]|%[0-9A-Fa-f]{2})+",path)):
        return False
    try:
        decoded = unquote(path, errors='strict')
    except UnicodeError:
        return False
    if (decoded.count('/') != path.count('/') or not decoded.isprintable() or
            any(c in decoded for c in '\\?#:;%<>"|@') or
            re.search(r'(?i)(?:^|/)(?:login|oauth2?|auth|token|account|private|session|user|users)(?:/|$)|(?:token|password|signature|secret|session|key)=',decoded)):
        return False
    return all(part and not part.startswith(('.', ' ')) and not part.endswith(('.', ' '))
               and len(part.encode('utf8')) <= 255 for part in decoded[1:].split('/'))


def reference(host, path):
    """Keep legacy path keys unchanged. Qualify the second origin to isolate its records."""
    require(host in DOWNLOAD_HOSTS and public_path(path))
    return path if host == GUIDE_HOST else 'https://' + host + path


def target(ref):
    if isinstance(ref, str) and ref.startswith('https://' + SHORT_DOWNLOAD_HOST + '/'):
        return SHORT_DOWNLOAD_HOST, ref[len('https://' + SHORT_DOWNLOAD_HOST):]
    return GUIDE_HOST, ref


def original(ref):
    host, path = target(ref)
    require(public_path(path))
    return 'https://' + host + path


def from_url(url):
    require(isinstance(url, str))
    ref = url.removeprefix(PREFIX)
    require(original(ref) == url)
    return ref


def visible(transport, method, path, status, host=GUIDE_HOST):
    """Only a successful public download or a known catalog miss can name a path."""
    return (transport == 'https' and method in ('GET', 'HEAD') and public_path(path)
            and (status in (200, 206) or status in (404, 503) and f'https://{host}{path}' in KNOWN_URLS))


def pdf_path(ref):
    _, path = target(ref)
    return public_path(path) and unquote(path).lower().endswith('.pdf')


def require(valid):
    if not valid:
        raise ValueError('Invalid public download')


def reserve(folder, amount):
    try:
        operation.reserve(folder, amount)
    except operation.DiskReserve as exc:
        raise OSError('Insufficient download space') from exc


def receive(ref, dest, limit, *, folder=None):
    """Follow only the fixed same-path handoff. Send no client headers or credentials."""
    import bypass, data_farm
    host, path = target(ref)
    require(public_path(path))
    pdf = pdf_path(path)
    deadline = time.monotonic() + (35 if pdf else 600)
    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError('Download timed out')
        return min(left, 25)

    ctx = ssl.create_default_context()
    digest = hashlib.sha256()
    for hop in range(2):
        with bypass.connect_public(host) as sock:
            sock.settimeout(remaining())
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                tls.settimeout(remaining())
                accept = 'application/pdf' if pdf else '*/*'
                tls.sendall((f'GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {accept}\r\n'
                             'Accept-Encoding: identity\r\nConnection: close\r\n\r\n').encode('ascii'))
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    if response.status in (404,410):
                        raise Missing()
                    headers = response.headers
                    if response.status in (301, 302, 303, 307, 308):
                        require(host == SHORT_DOWNLOAD_HOST and hop == 0 and
                                headers.get_all('Location') == [PREFIX + path])
                        host = GUIDE_HOST
                        continue
                    require(response.status == 200 and not headers.get_all('Content-Range'))
                    require(len(headers.get_all('Content-Type', [])) == 1)
                    mime = headers.get_content_type()
                    if pdf:
                        require(mime in ('application/pdf','application/octet-stream'))
                    else:
                        require(mime not in ('text/html','application/xhtml+xml','application/pdf'))
                    require(not re.search(r'(?i)\b(?:private|no-store)\b',','.join(headers.get_all('Cache-Control',[]))))
                    require(not re.search(r'(?i)(?:cookie|authorization|\*)',','.join(headers.get_all('Vary',[]))))
                    require(headers.get_all('Content-Encoding', []) in ([], ['identity']))
                    lengths = headers.get_all('Content-Length', [])
                    encodings = headers.get_all('Transfer-Encoding', [])
                    if encodings:
                        require(not lengths and len(encodings)==1 and encodings[0].lower()=='chunked')
                        expected = None
                    else:
                        require(len(lengths)==1 and re.fullmatch(r'[0-9]{1,10}',lengths[0]))
                        expected = int(lengths[0])
                        require(0 < expected <= limit)
                    size = checked = 0
                    try:
                        while True:
                            tls.settimeout(remaining())
                            part = response.read1(min(CHUNK, limit+1-size))
                            if not part:
                                break
                            size += len(part)
                            require(size <= limit)
                            if folder and size > checked:
                                checked = min(size+8*1024**2,expected or limit)
                                reserve(folder, max(len(part),checked-size+len(part)))
                            digest.update(part)
                            dest.write(part)
                        require(size and (expected is None or size==expected))
                    finally:
                        data_farm.count('guides',size)
        return digest.hexdigest(), size
    raise ValueError('Unexpected download redirect')



def send_body(handler, source, remaining):
    import data_farm
    while remaining:
        chunk = source.read(min(CHUNK, remaining))
        if not chunk or handler.wfile.write(chunk) != len(chunk):
            raise OSError('Short file transfer')
        remaining -= len(chunk)
        data_farm.count('served', len(chunk))


def base():
    from tools import device_guides
    return device_guides.STORE.parent/'public-downloads'


def key(path):
    require(not pdf_path(path))
    return hashlib.sha256(original(path).encode('ascii')).hexdigest()


def folder_for(path):
    directory = base()
    if directory.is_symlink() or directory.parent.is_symlink():
        raise ValueError('Invalid storage directory')
    return directory/key(path)


def store(path):
    target = folder_for(path)
    folder = target.parent
    folder.mkdir(mode=0o700,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder,prefix='.incoming-') as tmp:
        stage = Path(tmp)
        with (stage/'body').open('xb') as body:
            sha,size = receive(path,body,FILE_LIMIT,folder=folder)
            body.flush()
            os.fsync(body.fileno())
        with (stage/'record').open('x',encoding='ascii') as record:
            json.dump([path,sha,size],record)
            record.flush()
            os.fsync(record.fileno())
        operation.sync_directory(stage)
        stage.rename(target)
        operation.sync_directory(folder)


def _regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink==1)
    return info


def _record(folder):
    require(stat.S_ISDIR(folder.lstat().st_mode))
    ref = folder/'record'
    require(_regular(ref).st_size <= 4096)
    data = json.loads(ref.read_bytes())
    require(type(data) is list and len(data)==3)
    path,sha,size = data
    require(folder_for(path)==folder and isinstance(sha,str) and re.fullmatch('[a-f0-9]{64}',sha))
    require(type(size) is int and 0<size<=FILE_LIMIT and _regular(folder/'body').st_size==size)
    return path,sha,size


def open_file(path):
    folder = folder_for(path)
    if not folder.exists() and not folder.is_symlink():
        return None
    saved,sha,size = _record(folder)
    require(saved==path)
    source = os.fdopen(os.open(folder/'body',os.O_RDONLY|os.O_NOFOLLOW),'rb')
    try:
        require(hashlib.file_digest(source,'sha256').hexdigest()==sha)
        source.seek(0)
        return source,size
    except BaseException:
        source.close()
        raise


def inventory(verify=False):
    folder = base()
    if not folder.exists() and not folder.is_symlink():
        return
    require(stat.S_ISDIR(folder.lstat().st_mode) and not folder.parent.is_symlink())
    for item in sorted(folder.iterdir()):
        if item.name.startswith('.incoming-'):
            continue
        path,sha,size = _record(item)
        if verify:
            opened = open_file(path)
            require(opened is not None)
            opened[0].close()
        yield path,sha,size


def remove(path,sha):
    folder = folder_for(path)
    require(_record(folder)[:2]==(path,sha))
    require({p.name for p in folder.iterdir()}=={'body','record'})
    with tempfile.TemporaryDirectory(dir=folder.parent,prefix='.incoming-') as tmp:
        folder.rename(Path(tmp)/'removed')
        operation.sync_directory(folder.parent)
