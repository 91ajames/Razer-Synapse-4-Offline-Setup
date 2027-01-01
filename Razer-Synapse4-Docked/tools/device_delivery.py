"""Exact local resource routes for completed, verified device batches."""
from collections import Counter
from functools import lru_cache
import hashlib
import json
import os
import re
import sqlite3
import stat
import threading
from tools import device_archive as archive, device_preserve as store
from tools.device_snapshot import INDEX

SOURCE = 'device-archive'
_LOCK = threading.RLock()
_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, sqlite3.Error, RecursionError)
_MANIFEST = re.compile(r'https://apps\.razer\.com/synapse/products/[0-9]+/(?:ui|mw)/(?:manifests/)?[A-Za-z0-9._-]+\.json')
_BINARY = re.compile(r'https://app-assets\.razer\.com/(?:files|manifest)/synapse/(?:[A-Za-z0-9][A-Za-z0-9_.-]*/)*[A-Za-z0-9_+.-]+\.(?:exe|dll)', re.I)


def routes(items):
    """Only immutable original URLs with one unambiguous digest. No filename or PID aliases."""
    counts = Counter(url for r in items.values() for url in set(r['urls']))
    table = {}
    for h, r in items.items():
        kind = r['kind']
        if (kind not in ('manifest','manufacturer') or r.get('role_review') or r.get('expected')
                or not r['urls'] or not store.HEX.fullmatch(h)
                or type(r['bytes']) is not int or not 0 < r['bytes'] <= store.MAX_BATCH):
            continue
        pattern = _MANIFEST if kind == 'manifest' else _BINARY
        if any(counts[u] != 1 or not pattern.fullmatch(u) for u in r['urls']):
            continue
        for url in r['urls']:
            table[url] = h
    return table


@lru_cache(maxsize=1)
def reference():
    files = json.loads(INDEX)['files']
    return files, routes(files)


def stamp(path):
    try:
        return archive.stamp(path.lstat())
    except FileNotFoundError:
        return None


@lru_cache(maxsize=2)
def _inventory(base, generation):
    return store.inventory(base, reference()[0])


def inventory():
    root = store.BASE
    if root.parent.is_symlink() or root.is_symlink():
        raise ValueError('Invalid device store')
    generation = stamp(root)
    if not generation:
        return {}
    return _inventory(root, generation)


def open_resource(path, digest, size):
    """Use directory handles throughout. Never follow a symlink or stream a hard link."""
    base = store.BASE
    if (path.parent.parent != base or path.name != digest or not store.HEX.fullmatch(digest)
            or not store.HEX.fullmatch(path.parent.name)):
        raise ValueError('Invalid device record')
    flags = os.O_RDONLY | os.O_NOFOLLOW
    folder = flags | os.O_DIRECTORY
    parent = os.open(base.parent, folder)
    try:
        root = os.open(base.name, folder, dir_fd=parent)
        try:
            batch = os.open(path.parent.name, folder, dir_fd=root)
            try:
                names = os.listdir(batch)
                if (not names or len(names) > len(reference()[0]) or
                        any(not store.HEX.fullmatch(n) for n in names) or
                        store.key_for(names) != path.parent.name):
                    raise ValueError('Incomplete device batch')
                fd = os.open(digest, flags | os.O_NONBLOCK, dir_fd=batch)
            finally:
                os.close(batch)
        finally:
            os.close(root)
    finally:
        os.close(parent)
    stream = os.fdopen(fd, 'rb')
    s = os.fstat(fd)
    if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_size != size:
        stream.close()
        raise ValueError('Invalid device object')
    return stream


@lru_cache(maxsize=1024)
def _verified(path, digest, size, before, md5):
    with open_resource(path, digest, size) as stream:
        if archive.file_hash(stream) != digest:
            return False
        if md5:
            stream.seek(0)
            if hashlib.file_digest(stream, lambda:hashlib.md5(usedforsecurity=False)).hexdigest() != md5:
                return False
        return before == archive.stamp(os.fstat(stream.fileno())) == stamp(path)


def _generation(catalog):
    import retry_state
    return tuple((p, stamp(p)) for p in (
        catalog.data/'package_integrity.json',catalog.root/'records',catalog.graph,
        catalog.root/retry_state.FILE, catalog.root/(retry_state.FILE+'-wal'),store.BASE))


@lru_cache(maxsize=1)
def _declarations(generation):
    # This is the existing local declaration reader. It cannot start acquisition.
    import recovery, refresh
    catalog = recovery.TypedCatalog()
    index = catalog.data/'package_integrity.json'
    if index.is_symlink() or not isinstance(refresh.read_json(index,32*1024**2),dict):
        raise ValueError('Package index unavailable')
    catalog.refresh()
    if _generation(catalog) != generation:
        raise ValueError('Device reference changed')
    return catalog


def declarations():
    import recovery
    with _LOCK:
        return _declarations(_generation(recovery.TypedCatalog()))


def admitted(url, h, catalog, failures):
    import recovery, retry_state
    if (url in catalog.indexed or url in catalog.conflicts or not recovery.safe_url(url)
            or os.path.lexists(recovery.record_path(catalog.root,url))):
        return False
    spec = catalog.eligible(url) or {}
    original = reference()[0][h]
    if spec.get('sha256') not in (None,h) or spec.get('bytes') not in (None,original['bytes']):
        return False
    failure = failures.get(url)
    if failure and failure[1] >= retry_state.LIMIT:
        return False
    return True


def ready(catalog=None, *, verify=False):
    """Metadata for the signed-in panel, with content checks for maintenance."""
    import retry_state
    saved = inventory()
    if not saved:
        return {}
    catalog = catalog or declarations()
    failures = retry_state.rows(catalog.root)
    files, table = reference()
    output = {}
    for u, h in table.items():
        if h not in saved or not admitted(u,h,catalog,failures):
            continue
        if verify:
            path = saved[h]
            try:
                if not _verified(path,h,files[h]['bytes'],stamp(path),(catalog.eligible(u) or {}).get('md5')):
                    continue
            except _ERRORS:
                continue
        output[u] = h
    return output


def available(catalog):
    """Skip duplicate recovery of validated, directly servable objects."""
    try:
        return set(ready(catalog,verify=True))
    except _ERRORS:
        return set()


def resolve(host, target):
    if host not in ('apps.razer.com','app-assets.razer.com') or not target.startswith('/'):
        return None
    url = 'https://' + host + target
    files, table = reference()
    h = table.get(url)
    if not h:
        return None
    try:
        path = inventory().get(h)
        if not path:
            return None
        import retry_state
        catalog = declarations()
        if not admitted(url,h,catalog,retry_state.rows(catalog.root)):
            return None
        item = files[h]
        md5 = (catalog.eligible(url) or {}).get('md5')
        if md5 and not _verified(path,h,item['bytes'],stamp(path),md5):
            raise ValueError('Device revision mismatch')
        mime = 'application/json' if item['kind']=='manifest' else 'application/octet-stream'
        return path,dict(source=url,sha256=h,bytes=item['bytes'],status=200,content_type=mime),SOURCE
    except _ERRORS as exc:
        raise ValueError('Unavailable device resource') from exc


def summary():
    found = inventory()
    current = ready()
    active = set(current.values())
    return dict(stored=len(found),objects=len(active),urls=len(current),
                bytes=sum(reference()[0][h]['bytes'] for h in active),
                other=len(found)-len(active),routes=dict(sorted(current.items())))

