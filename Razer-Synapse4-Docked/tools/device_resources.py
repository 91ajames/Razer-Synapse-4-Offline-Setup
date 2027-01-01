"""Signed-in model activity and read-only exports of the server's public resource lists."""
from contextlib import closing
from datetime import date, datetime, timezone
import io
import json
import os
import re
import sqlite3
import stat
import threading
from urllib.parse import urlsplit, unquote
import zipfile

import acquisition as a
import compatibility
import discovery
import device_catalog
import feedback
import usage
from tools import device_inventory, device_catalogue

MAX_TEXT = 32 * 1024**2
MAX_URLS = 100000
_EXPORT = threading.Lock()
_MANIFEST = re.compile(
    r'https://apps\.razer\.com/synapse/(?:'
    r'products/([1-9][0-9]{0,7})/(?:ui|mw)/(?:manifest|installer-manifest|manifests/manifest-[0-9]{1,6}(?:\.[0-9]{1,6}){1,5})\.json'
    r'|(?:products/([1-9][0-9]{0,7})/mw/lighting-manifests|lighting-engine/manifest)/DeviceManifest_([1-9][0-9]{0,7})_[0-9]{1,8}\.json)')
_PRIVATE = re.compile(r'(?i)(?:^|/)(?:private|auth|oauth|password|login|account|logout|token|credentials?|secret|serial|session|callback|identity|sso|user-id|device-id)(?:/|[._-]|$)')
_VERSION = re.compile(r' - Manifest resource version ([0-9]{1,6}(?:\.[0-9]{1,6}){1,5})')
_FLAGS = ('Requested', 'Manifest declared', 'Archived version')


def manifest_model(url):
    match = _MANIFEST.fullmatch(url)
    if not match or (match[2] and match[2] != match[3]):
        return None
    return match[1] or match[3]


def _now():
    return datetime.now(timezone.utc)


def server_activity(*, counts=None, history=False):
    """One consistent, read-only snapshot of model requests from all clients."""
    root = usage.control()
    if not (root / usage.DB).exists():
        return {}, set()
    models, manifests = {}, set()
    with closing(usage.connection(root, readonly=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        tables = {x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table, kind in (('resources','served'), ('pending','pending')):
            if table not in tables:
                continue
            sql = f"""SELECT source, last_seen_day FROM {table}
                      WHERE source LIKE 'https://apps.razer.com/synapse/products/%'
                         OR source LIKE 'https://apps.razer.com/synapse/lighting-engine/manifest/DeviceManifest_%'
                         OR source LIKE 'https://app-assets.razer.com/files/synapse/devices/%'
                      LIMIT ?"""
            for source, day in db.execute(sql, (usage.MAX_ROWS,)):
                if not isinstance(source, str) or not isinstance(day, str):
                    continue
                try:
                    if len(day) != 10 or date.fromisoformat(day).isoformat() != day:
                        continue
                    if usage.public_source(source) != source:
                        continue
                    model = usage.model_id(source)
                    if not model or not re.fullmatch('[1-9][0-9]{0,7}', model):
                        continue
                    if 'DeviceManifest_' in source and manifest_model(source) != model:
                        continue
                except (ValueError, TypeError):
                    continue
                key = f'{int(model):04X}'
                row = models.setdefault(key, {})
                row[kind] = max(day, row.get(kind, ''))
                if counts is not None:
                    totals = counts.setdefault(key, {})
                    totals[kind] = totals.get(kind, 0) + 1
                if manifest_model(source) == model:
                    manifests.add(source)
        seen = dict(db.execute('SELECT model,seen FROM model_activity')) if 'model_activity' in tables else {}
        delivered = dict(db.execute('SELECT model,served FROM model_delivery')) if 'model_delivery' in tables else {}
    import farm_maintenance
    now = _now()
    grace = usage.device_grace(root, now.timestamp())
    for key, row in list(models.items()):
        when = seen.get(str(int(key,16)))
        day = date.fromisoformat(max(row.values()))
        def within(anchor):
            if type(when) is int:
                return 0 <= anchor-when <= usage.WEEK
            return 0 <= (datetime.fromtimestamp(anchor,timezone.utc).date()-day).days <= 7
        recent = within(now.timestamp()) or bool(grace and within(grace))
        if history:
            row['active'] = recent
            row['expired'] = bool(not grace and not recent and day <= now.date()
                                  and (when is None or type(when) is int and 0 < when < now.timestamp()))
        elif not recent:
            del models[key]
            if counts is not None:counts.pop(key,None)
            continue
        # Preserve old date-only records when no exact timestamp was collected.
        model = str(int(key,16))
        for kind, stamp in (('served',delivered.get(model,when if 'pending' not in row else None)),('pending',when)):
            if kind not in row or type(stamp) is not int or not 0 < stamp <= now.timestamp():continue
            instant=datetime.fromtimestamp(stamp,timezone.utc)
            if instant.date().isoformat()==row[kind]:
                row[kind]=instant.astimezone(farm_maintenance.ZONE).strftime('%Y-%m-%d %H:%M:%S %Z')
    return models, manifests


def _complete_observed(data,observed):
    """Fill only exact public selector matches. Never infer a connection from a shared driver."""
    if not data.get('server_models'):return
    import graph_discovery as graph
    import recovery
    known = set(data['server_models'])
    catalog = device_catalog.load(usage.control())
    try:inventory = graph.Inventory()
    except (OSError,ValueError,TypeError,KeyError):inventory = None
    labels=dict(zip(device_catalog.NAMES,('Synapse 4','Windows 10','Synapse 2','Dual dongle','Xbox devices','Xbox headsets','In development')))
    entries = {f"{r['productId']:04X}":r for r in catalog}
    urls = observed | device_catalog.seeds([r for k,r in entries.items() if k in known])
    by_model = {}
    for url in sorted(urls):
        if pid:=manifest_model(url):
            by_model.setdefault(f'{int(pid):04X}',[]).append(url)
    limits = 32*1024**2
    lookups = 4096
    for key in sorted(known):
        row = data['devices'].get(key)
        if row is None:
            row=dict(related=[],features=dict(lighting=[],polling=[],power=[]))
            data.setdefault('supplements',{})[key]=row
        if key in entries:
            record = entries[key]
            row['editions'] = sorted(set(row.get('editions',()))|set(record['editionIds']))
            row['catalogs'] = sorted(set(row.get('catalogs',()))|{labels[n] for n in record['catalogs']})
            ids=set().union(*(record[f] for f in device_catalog.ALIASES.values()))
            related={f'{pid:04X}' for pid in ids if f'{pid:04X}' in data['devices'] and pid!=int(key,16)}
            row['related']=sorted(set(row.get('related',()))|related)
            if record['nonChroma'] and not row['features']['lighting']:
                row['non_chroma']=True
        for url in by_model.get(key,()):
            if limits<=0 or not lookups:break
            lookups-=1
            item=recovery.read_record(recovery.ROOT,url)
            indexed=inventory and isinstance(inventory.index,dict) and inventory.index.get(url)
            try:
                if indexed and isinstance(indexed,dict) and indexed.get('source')==url:
                    meta=indexed
                    if type(meta.get('bytes')) is not int or not 0<meta['bytes']<=min(device_catalog.MAX_BYTES,limits):continue
                    limits-=meta['bytes']
                    state,body=inventory.body(url)
                    if state!='verified':continue
                elif item:
                    path,meta,_=item
                    if not 0<meta['bytes']<=min(device_catalog.MAX_BYTES,limits):continue
                    limits-=meta['bytes']
                    body=_read(path)
                else:continue
                if not isinstance(body,bytes) or len(body)!=meta['bytes'] or discovery.sha(body)!=meta['sha256']:continue
                if not isinstance(device_catalog.parse(body),dict):continue
                if 'DeviceManifest_' in url:
                    edition=int(url.rsplit('_',1)[1][:-5])
                    grid=device_inventory._lighting_summary(url,body,int(key,16),edition)
                    if not any(x['url']==url for x in row.get('lighting_manifests',())):
                        row.setdefault('lighting_manifests',[]).append(grid)
                        if key in data['devices']:
                            data['meta']['lighting_manifests']=data['meta'].get('lighting_manifests',0)+1
                        if not row['features']['lighting'] and not row.get('non_chroma'):
                            row['features']['lighting']=['Locally verified lighting grid']
                            if key in data['devices']:data['meta']['feature_counts']['lighting']+=1
                observed.add(url)
                data.setdefault('local_manifests',{})[url]={'bytes':len(body),'sha256':meta['sha256']}
            except (OSError,ValueError,TypeError,KeyError,RecursionError,OverflowError):
                continue


def _dashboard():
    data = json.loads(device_inventory.reference_bytes())
    counts = {}
    try:
        data['server_models'], observed = server_activity(counts=counts)
        data['model_counts'] = counts
    except (OSError, ValueError, sqlite3.Error):
        data['server_models'] = None
        observed = set()
    from tools import device_archive
    device_archive.attach(data)
    device_catalogue.attach(data)
    from tools import device_delivery
    local = {}
    try:
        local = device_delivery.ready()
        for url,h in local.items():
            data['files'][h].setdefault('delivery_urls',[]).append(url)
        data['delivery_count'] = len(set(local.values()))
    except device_delivery._ERRORS:
        data['delivery_count'] = None
    _complete_observed(data,observed)
    recorded = {u for r in data['files'].values() if r['kind'] == 'manifest' for u in r['urls']}
    for url in sorted(_known_manifests(set(data['devices']) | set(data['server_models'] or {}), observed) - recorded):
        key = f'{int(manifest_model(url)):04X}'
        if key in data['devices']:
            data['devices'][key].setdefault('manifest_references', []).append(url)
        else:
            data.setdefault('unlisted_links',{}).setdefault(key,[]).append(url)
    from tools import device_firmware
    device_firmware.attach(data, local)
    return data, observed


def dashboard_bytes():
    from tools import device_guides
    data = _dashboard()[0]
    from tools import device_links
    device_guides.attach(data)
    data['resource_links'] = device_links.links(data)
    return json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def _read(path):
    if path.parent.is_symlink():
        raise ValueError('invalid resource directory')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return b''
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_TEXT:
            raise ValueError('invalid resource file')
        body = stream.read(MAX_TEXT + 1)
        if len(body) != st.st_size:
            raise ValueError('resource file changed')
        return body


def _known_manifests(models, observed):
    """Only recorded URLs. Never manufacture model paths or assume an edition."""
    if not models:
        return set()
    urls = set(observed)
    for record in device_inventory.snapshot()['files'].values():
        if record['kind'] == 'manifest':
            urls.update(record['urls'])
    urls.update(u for u in a.STATIC_DISCOVERED if 'DeviceManifest_' in u)
    try:
        raw = _read(a.PACKAGE_INDEX)
        if raw:
            for u, r in discovery.document(raw, MAX_TEXT).items():
                if (manifest_model(u) and isinstance(r,dict) and r.get('source') == u and
                        type(r.get('bytes')) is int and r['bytes'] > 0 and
                        isinstance(r.get('sha256'),str) and discovery.HEX.fullmatch(r['sha256'])):
                    urls.add(u)
    except (OSError, ValueError, RecursionError):
        # This optional index is independent of the two resource queues.
        pass
    return {u for u in urls if (n := manifest_model(u)) and f'{int(n):04X}' in models}


def _classify(url):
    """Revalidate a URL from the queue without trusting annotations or arbitrary queries."""
    if (not url.startswith('https://') or len(url) > 8192 or not url.isascii() or
            any(ord(c) <= 32 or ord(c) == 127 for c in url) or '#' in url or '\\' in url):
        return None
    try:
        p = urlsplit(url)
        if p.username is not None or p.password is not None or a.private_device_url(url):
            return None
        if url in a.API_BOOTSTRAP_URLS or url in a.PUBLIC_SERVICE_DISCOVERY or url in a.RELEASE_NOTES_URLS:
            return 'recovery'
        path = unquote(p.path, errors='strict')
        if ('%' in path or path.count('/') != p.path.count('/') or any(c in path for c in '\\?#\r\n\0')
                or any(x in ('.','..') for x in path.split('/')) or _PRIVATE.search(path)
                or feedback.ACCOUNT.search(path) or feedback.DEVICE.search(path) or feedback.UUID.search(path)):
            return None
        if p.query and not (re.fullmatch(r'__WB_REVISION__=[A-Fa-f0-9]{1,128}',p.query)
                            or p.query == 'autoStart=1&forceHidden=1'
                            or compatibility.canonical_release_api(url) == url):
            return None
        model = manifest_model(url)
        if 'DeviceManifest_' in path and not model:
            return None
        if model and device_catalog.path_allowed(path):
            return 'component' if 'DeviceManifest_' in path else 'recovery'
        if a.installation_url(url):
            if not a.primary_application(url):
                return 'component'
        elif a.recovery_url(url):
            return 'recovery'
    except (ValueError, TypeError, UnicodeError):
        return None
    return None


def _component(url, description):
    label = a.report_label(url)
    model = manifest_model(url)
    if model and 'DeviceManifest_' in url and not a.lighting_manifest_ids(url):
        item = device_inventory.snapshot()['devices'].get(f'{int(model):04X}')
        title = item['name'] if item else 'Razer product ' + model
        name = url.rsplit('/',1)[-1]
        edition = name[:-5].rsplit('_',1)[-1]
        place = 'Product middleware' if '/mw/' in url else 'Lighting engine'
        label = f'{title} - Lighting manifest - {place} - Product {model} - Edition {edition} - {name}'
    # Only carry over the exact version and provenance suffixes generated by acquisition.
    if description.startswith(label) and len(description) <= 8192:
        suffix = description[len(label):]
        versions = sorted(set(_VERSION.findall(suffix)))
        rebuilt = ''.join(' - Manifest resource version ' + v for v in versions)
        rebuilt += ''.join(' - ' + flag for flag in _FLAGS if ' - '+flag in suffix)
        if suffix == rebuilt:
            label += rebuilt
    return url + a.INSTALL_DELIMITER + label + '\n'



PROFILE_FILE = 'Device_Details_Profile.txt'
NO_PROFILE = 'No Profile and Hardware Readings was loaded'


def observed_report(data):
    """Report model requests and immutable per-connection evidence without client identifiers."""
    seen, devices, files = data['server_models'], data['devices'], data['files']
    if seen is None:
        return b'Server-observed models\r\nRequest history unavailable.\r\n'
    rows = ['Server-observed models', '='*72,
            f'{len(seen)} models   |   All clients on this server',
            'Requests show resource activity. They cannot confirm a live connection.']
    if not seen:
        rows.append('No model requests have been recorded.')
    def field(label, value, pad='  '):
        if value is not None and value != '':
            rows.append(pad + label.ljust(21) + str(value))

    def section(title):
        rows.extend(('', title, '-'*len(title)))

    def filename(h):
        return ' / '.join(files[h]['names']) or h[:16]

    def record(h, i):
        f = files[h]
        rows.append(f'  {i}. {filename(h)}')
        field('Class', f['family']+' / '+f['kind'], '     ')
        field('Versions', ' / '.join(dict.fromkeys(f['versions']+f['declared'])), '     ')
        field('Product IDs', ', '.join('0x'+k for k in f['products']), '     ')
        if f.get('delivery_urls'):
            status = 'Served resource'
        elif f.get('local_state') == 'indexed':
            status = 'In server index'
        elif f.get('preserved'):
            status = 'Stored on server'
        elif f.get('local_state') == 'different':
            status = 'Different revision on server'
        else:
            status = 'Catalog reference'
        if f.get('role_review') or f['kind'] in ('historical','quarantine','unresolved'):
            status += ' / held for review'
        field('Status',status,'     ')
        field('SHA-256' if f['kind']!='unresolved' else 'Expected SHA-256',h,'     ')
        for url in sorted(f['urls']):
            field('Served URL' if url in f.get('delivery_urls',()) else 'Original URL',url,'     ')
        for source in sorted(f['sources']):
            field('Declared by',source,'     ')

    def listing(title, ids):
        section(f'{title} ({len(ids)})')
        if not ids:
            rows.append('  No linked record.')
        for i, h in enumerate(sorted(ids,key=lambda h:(filename(h).casefold(),h)),1):
            record(h,i)

    def connection(k):
        d = devices.get(k,{})
        return f"0x{k}  /  {int(k,16)}  /  {d.get('role','Model')}  /  {d.get('name','Unlisted Razer model')}"

    for i, key in enumerate(sorted(seen,key=lambda k:(devices.get(k,{}).get('name','').casefold(),k)),1):
        r = devices.get(key) or data.get('supplements',{}).get(key,{})
        name = r.get('name','Unlisted Razer model')
        group = r.get('connections',[key])
        keys = [key] + [k for k in group if k != key]
        rows.extend(('', '='*72, f'{i:02d}   {name}   |   0x{key}', '='*72))
        field('Name',name)
        field('Model ID',r.get('model',key))
        field('Decimal PID',int(key,16))
        field('Hex PID','0x'+key)
        field('Product catalogs',', '.join(r.get('catalogs',())))
        field('Other names',' / '.join(r.get('alternate_names',())))
        field('Last resource served',seen[key].get('served'))
        section('Catalog connections')
        rows.extend('  '+connection(k) for k in keys)
        for k in r.get('related',()):
            if k not in keys:
                rows.append('  Related ID   '+connection(k))
        section('Documented features')
        links=set(data.get("unlisted_links",{}).get(key,()))
        for k in keys:
            d = devices.get(k,{})
            rows.append('  '+connection(k))
            for label,value in d.get('details',{}).items():
                if value.startswith('https://'):
                    links.add(value)
                else:
                    field(label,value,'     ')
            for label,values in d.get('features',{}).items():
                field(label.title(),' / '.join(values),'     ')
            if d.get('non_chroma'):
                rows.append('     Listed as non-Chroma.')
            if d.get('note'):
                rows.append('     '+d['note'])
            for alias,role in d.get('usb_search',{}).items():
                field('USB search only',f'{alias} · {role}','     ')
            for label,value in d.get('connection_info',()):
                field(label,value,'     ')
            if d.get('article'):
                field('Support article',d['article'],'     ')
            for label,value in d.get('unconfirmed',()):
                field('Unconfirmed',f'{label} · {value}','     ')
            for light in d.get('lighting_manifests',()):
                field('Lighting manifest',light['summary'],'     ')
                links.add(light['url'])
            links.update(d.get('manifest_references',()))
        hashes=r.get('model_records',())
        section('Links')
        links.update(u for h in hashes for u in files[h]['urls'])
        rows.extend(['  '+u for u in sorted(links)] or ['  No recorded links.'])
        section('Device archive')
        rows.append(f'  {len(hashes)} distinct records across {len(keys)} catalog connections.')
        listing('Manifests',[h for h in hashes if files[h]['family']=='manifest'])
        listing('Drivers',[h for h in hashes if files[h]['family']=='driver'])
        listing('Other records',[h for h in hashes if files[h]['family'] not in ('manifest','driver')])
        section('Windows driver evidence')
        rows.append('  Hardware IDs and INF files by connection')
        for k in keys:
            d=devices.get(k,{})
            matches=d.get('matches',())
            role=d.get('role','Model')
            rows.extend(('', f'  {role} INF entries ({len(matches)})   |   0x{k}'))
            if not matches:
                rows.append('    No matching Windows INF entry recorded.')
            for n,m in enumerate(matches,1):
                rows.append(f"    {n}. {m['id']}")
                field('Package', filename(m['package']), '       ')
                field('INF file', f"{m['member']}  (line {m['line']})", '       ')
                field('Version',m['version'],'       ')
                field('Bus / architecture',' / '.join(filter(None,(m['bus'],m['architecture'],m['interface']))),'       ')
                field('Section',m['section'],'       ')
                field('INF SHA-256',m['sha256'],'       ')
                for kind in ('cat','sys'):
                    paths=[c for c in m.get('companions',()) if c['kind']==kind]
                    if not paths:
                        field(kind.upper()+' name',m[kind],'       ')
                    for c in paths:
                        label = c.get('origin', kind.upper()+' path')
                        note = ' (multiple entries)' if c['listed'] > 1 else ''
                        field(label,c['path']+note,'       ')
        # Cross references are never attributed to the observed connection as driver hits.
        related = [h for h in hashes if h not in r.get('packages',())]
        section(f'Related model records ({len(related)})')
        rows.extend([f'  {filename(h)}   |   {h[:12]}' for h in sorted(related,key=filename)] or ['  None.'])
        if r.get('references'):
            rows.append('  Additional declarations only. Compatibility is unconfirmed.')
            for j,h in enumerate(r['references'],1):
                record(h,j)
    result=('\r\n'.join(rows)+'\r\n').encode('utf-8')
    if len(result)>MAX_TEXT:
        raise ValueError('Model report too large')
    return result



def resources_zip(*, catalog=False):
    """Build two importable UTF-8 lists and two readable reports in memory. Leave all source queues untouched."""
    if not _EXPORT.acquire(blocking=False):
        raise BlockingIOError('resource export busy')
    try:
        data, observed = _dashboard()
        models = set(data['server_models'] or {})
        if catalog:
            models.update(data['devices'])
        elif data['server_models'] is None:
            raise ValueError('Request history unavailable')
        entries = {}
        for path in (a.COMPONENT_FILES, a.RECOVERY_FILES):
            for line in _read(path).decode('utf-8-sig').splitlines():
                raw, _, text = line.partition('||\\')
                u = raw.strip()
                if u and len(u) <= 8192:
                    entries.setdefault(u, text.strip())
                if len(entries) > MAX_URLS:
                    raise ValueError('resource list too large')
        for url in _known_manifests(models, observed):
            entries.setdefault(url, '')
        if catalog:
            # Only reviewed URLs belong in the export.
            for record in device_inventory.snapshot()['files'].values():
                if record['kind'] == 'manifest' or (record['kind'] == 'manufacturer' and not record.get('role_review')):
                    for url in record['urls']:
                        entries.setdefault(url, '')
        if len(entries) > MAX_URLS:
            raise ValueError('resource list too large')
        components, recovery = io.BytesIO(), io.BytesIO()
        for url in sorted(entries):
            kind = _classify(url)
            if kind == 'component':
                components.write(_component(url, entries[url]).encode('utf-8'))
            elif kind == 'recovery':
                recovery.write((url+'\n').encode('utf-8'))
            if components.tell() + recovery.tell() > MAX_TEXT:
                raise ValueError('resource output too large')
        if not components.tell() and not recovery.tell() and not models:
            return None
        output = io.BytesIO()
        with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            archive.writestr('RazerComponents.txt', components.getvalue())
            archive.writestr('resource_recovery_urls.txt', recovery.getvalue())
            archive.writestr('Server-observed models.txt', observed_report(data))
            # The browser fills only this final, uncompressed entry from the selected local profile.
            archive.writestr(PROFILE_FILE, NO_PROFILE, compress_type=zipfile.ZIP_STORED)
        return output.getvalue()
    finally:
        _EXPORT.release()
