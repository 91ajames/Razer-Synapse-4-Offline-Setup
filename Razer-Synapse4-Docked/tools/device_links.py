"""Authenticated file links. Destinations come exclusively from the server catalog."""
import hashlib
import os
import re
import sqlite3
import stat
from functools import lru_cache
from urllib.parse import urlsplit

from tools import device_delivery


@lru_cache(maxsize=1)
def pins():
    """Only single, unambiguous catalog identities can authorize a new download."""
    import recovery
    files, routes = device_delivery.reference()
    table = dict(routes)
    for h, row in files.items():
        if row['kind']=='unresolved':
            for url in row['urls']:
                if device_delivery._BINARY.fullmatch(url) and all(
                        u.get('expected')==h for k,u in files.items() if k!=h and url in u['urls']):
                    table[url]=h
            continue
        if row['kind'] != 'application' or row.get('role_review') or row.get('expected'):
            continue
        for url in row['urls']:
            if (re.fullmatch(r'https://manifest-assets\.razersynapse\.com/[A-Za-z0-9_.+-]+\.exe', url)
                    and sum(url in r['urls'] for r in files.values()) == 1):
                table[url] = h
    return {url: (h, files[h]['bytes']) for url, h in table.items() if recovery.safe_url(url)}


def observed_pins(catalog):
    """Only exact product declarations for recently observed IDs can extend maintenance."""
    import usage
    from tools import device_catalogue, device_inventory, device_resources
    if usage.read_settings()['acquisition']!='automatic':return set()
    recent,_=device_resources.server_activity()
    if not recent:return set()
    ref=device_inventory.snapshot()
    linked=device_catalogue.directly_linked(ref)
    digests={h for pid in recent for h in linked.get(pid,())}
    digests.update(h for manifest,_,h,*_ in device_catalogue.DECLARATIONS if manifest in digests)
    allowed=set()
    for url,(sha,size) in pins().items():
        pid=usage.model_id(url)
        if sha not in digests or (pid and f'{int(pid):04X}' not in recent):continue
        if url in catalog.conflicts or url in catalog.indexed:continue
        if url not in catalog.rows:catalog.add(url,size,sha)
        spec=catalog.eligible(url)
        if spec and spec['sha256'] in (None,sha) and spec['bytes'] in (None,size):
            if not url.endswith('.json'):catalog.add(url,size,sha)
            allowed.add(url)
    return allowed


def specification(url, catalog):
    """Augment a direct lookup using the exact digest of a public file."""
    if url in catalog.conflicts:
        return None
    spec = catalog.eligible(url)
    pin = pins().get(url)
    if not pin or (spec and url.endswith('.json')):
        return spec
    sha, size = pin
    if spec and (spec['sha256'] not in (None,sha) or spec['bytes'] not in (None,size)):
        return spec
    return dict(sha256=sha, bytes=size, md5=spec and spec['md5'])


@lru_cache(maxsize=1)
def reviewed():
    # Links in role review can use an independently authorized original only.
    return {u for row in device_delivery.reference()[0].values() if row.get('role_review')
            for u in row['urls'] if device_delivery._BINARY.fullmatch(u)}


def links(data):
    import recovery
    from tools.device_resources import manifest_model
    urls = set(pins()) | reviewed()
    for row in data['devices'].values():
        urls.update(row.get('manifest_references', ()))
        urls.update(x['url'] for x in row.get('lighting_manifests', ()))
    for row in data['files'].values():
        urls.update(u for u in row['sources'] if manifest_model(u))
    for group in data.get('unlisted_links', {}).values():
        urls.update(group)
    return {url:hashlib.sha256(url.encode()).hexdigest() for url in sorted(urls)
            if recovery.safe_url(url) and (url in pins() or url in reviewed() or manifest_model(url))}


@lru_cache(maxsize=1)
def fixed():
    return {hashlib.sha256(url.encode()).hexdigest():url for url in set(pins())|reviewed()}


def destination(token):
    if token in fixed():
        return fixed()[token]
    from tools.device_resources import _dashboard
    return next((u for u, key in links(_dashboard()[0]).items() if key == token), None)


def stream(handler, source, size, name, mime):
    from tools.public_downloads import send_body
    inline = mime in ('application/pdf', 'application/json')
    handler.farm_resource = True
    handler.close_connection = True
    handler.send_response(200)
    for key, value in (
        ('Content-Type',mime), ('Content-Length',str(size)),
        ('Content-Disposition',('inline' if inline else 'attachment')+'; filename="'+name+'"'),
        ('Cache-Control','no-store'), ('X-Content-Type-Options','nosniff'),
        ('Referrer-Policy','no-referrer'), ('Cross-Origin-Resource-Policy','same-origin'),
        ('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'; base-uri 'none'")):
        handler.send_header(key,value)
    handler.end_headers()
    if handler.command != 'HEAD':
        send_body(handler, source, size)


def deliver(handler, token):
    import host_policy, server
    try:
        url = destination(token)
        if url is None:
            return handler.reply(404)
        p = urlsplit(url)
        item = server.resolve(p.netloc,p.path)
        if item is None and handler.guide_navigation() and host_policy.MODE != 'offline':
            host_policy.request_recovery(url,panel=True)
            item = server.resolve(p.netloc,p.path)
        if item is None:
            handler.farm_resource = True
            return handler.reply(503 if host_policy.MODE!='offline' else 404,
                                 b'This resource is unavailable. Check Recovery review or try again later.',
                                 content_type='text/plain')
        path, rec, index = item
        if rec.get('source') != url or rec.get('status',200) != 200:
            raise ValueError('unexpected resource')
        sha, size = rec['sha256'], rec['bytes']
        if not p.path.endswith('.json') and url in pins() and pins()[url]!=(sha,size):
            raise ValueError('different package revision')
        if index == device_delivery.SOURCE:
            f = device_delivery.open_resource(path,sha,size)
        else:
            f = os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb')
        with f:
            s = os.fstat(f.fileno())
            if (not stat.S_ISREG(s.st_mode) or not 0 < size == s.st_size or
                    hashlib.file_digest(f,'sha256').hexdigest() != sha):
                raise ValueError('invalid resource')
            f.seek(0)
            mime = 'application/json' if p.path.endswith('.json') else 'application/octet-stream'
            stream(handler,f,size,p.path.rsplit('/',1)[1],mime)
    except (OSError,ValueError,TypeError,KeyError,sqlite3.Error):
        if not getattr(handler,'farm_resource',False):
            handler.farm_resource=True
            handler.reply(503,b'Resource validation or storage failed.',content_type='text/plain')
