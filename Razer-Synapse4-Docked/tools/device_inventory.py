"""Connection lookup, local checks and device resource preservation."""
import argparse
from functools import lru_cache
import hashlib
import json
import re
import sys
import threading
import time

from tools.device_snapshot import INDEX
from tools import device_archive, device_catalogue

FEATURES = ('lighting', 'polling', 'power')
_SCAN_LOCK = threading.Lock()
_cache = None


@lru_cache(maxsize=1)
def snapshot():
    return json.loads(INDEX)


def normalize(text):
    """Use four digits for hexadecimal IDs and a decimal prefix for ambiguous values."""
    value = text.strip().lower()
    if re.fullmatch(r'(0x)?[a-f0-9]{4}', value):
        return value[-4:].upper()
    if value.startswith('dec:'):
        value = value[4:]
    if re.fullmatch('[0-9]{1,5}', value) and int(value) < 65536:
        return f'{int(value):04X}'


def _lighting_summary(url, body, pid, edition):
    """Allow only bounded numeric fields and explicit flags from a matching Razer file."""
    import device_catalog
    obj = device_catalog.parse(body)
    if (not isinstance(obj, dict) or type(obj.get('productId')) is not int or
            obj['productId'] != pid or type(obj.get('vendorId')) is not int or
            obj['vendorId'] != 0x1532 or type(obj.get('editionId', edition)) is not int or
            obj.get('editionId', edition) != edition or not isinstance(obj.get('ledConfig'), dict)
            or not 1 <= len(obj['ledConfig']) <= 256):
        raise ValueError('lighting identity')
    grids = set()
    for entry in obj['ledConfig'].values():
        if not isinstance(entry, dict):
            continue
        if any(type(entry.get(k, v)) is not int or entry.get(k, v) != v
               for k, v in (('PID', pid), ('VID', 0x1532), ('EID', edition))):
            continue
        rows, cols = entry.get('MatrixMaxRow'), entry.get('MatrixMaxCol')
        if all(type(n) is int and 1 <= n <= 512 for n in (rows, cols)):
            grids.add((rows, cols))
    if not grids:
        raise ValueError('lighting dimensions')
    facts = ['Edition ' + str(edition), ' / '.join(f'{r} × {c}' for r,c in sorted(grids)[:12])]
    for field, title in (('isChromaStudioSupported', 'Chroma Studio'),
                         ('isWDLSupported', 'Windows Dynamic Lighting'),
                         ('supportRadiateEffect', 'Radiate effect')):
        if obj.get(field) is True:
            facts.append(title)
    return {'summary':' · '.join(facts), 'url':url, 'sha256':hashlib.sha256(body).hexdigest()}


def _supplement(inv):
    """Read only locally indexed, public, model-specific files. Never call a fetcher."""
    import device_catalog
    if not isinstance(inv.index, dict):
        return INDEX
    allowed = device_catalog.seeds(device_catalog.merge(device_catalog.parse(device_catalog.SEED.read_bytes())))
    candidates = []
    for url in sorted(allowed.intersection(inv.index)):
        if '/DeviceManifest_' not in url:
            continue
        m = re.search(r'/DeviceManifest_([0-9]+)_([0-9]+)\.json$', url)
        if not m:
            continue
        pid, edition = map(int, m.groups())
        key = f'{pid:04X}'
        if key in snapshot()['devices']:
            candidates.append((edition, key, url, pid))
    if not candidates:
        return INDEX
    # Prefer edition zero and bound both disk reads and parsed data per scan.
    remaining = 32 * 1024**2
    records = {}
    scanned = 0
    for edition, key, url, pid in sorted(candidates):
        item = inv.index[url]
        size = item.get('bytes') if isinstance(item,dict) else None
        if type(size) is not int or not 0 < size <= min(remaining, device_catalog.MAX_BYTES):
            continue
        if scanned >= 64:
            break
        remaining -= size
        scanned += 1
        try:
            state, raw = inv.body(url)
            if state != 'verified' or not isinstance(raw, bytes) or len(raw) != size:
                continue
            if hashlib.sha256(raw).hexdigest() != item.get('sha256') or item.get('source') != url:
                continue
            result = _lighting_summary(url, raw, pid, edition)
        except (OSError, ValueError, TypeError, OverflowError, RecursionError):
            continue
        records.setdefault(key, []).append(result)
    if not records or not inv.stable():
        return INDEX
    data = json.loads(INDEX)
    for key, values in records.items():
        row = data['devices'][key]
        row['lighting_manifests'] = values
        if not row['features']['lighting']:
            data['meta']['feature_counts']['lighting'] += 1
            row['features']['lighting'] = ['Locally verified lighting grid']
    data['meta']['lighting_manifests'] = sum(len(v) for v in records.values())
    return json.dumps(data, ensure_ascii=False, separators=(',',':')).encode('utf-8')


def reference_bytes():
    """One short-lived read-only view for the authenticated dashboard and container."""
    global _cache
    import graph_discovery as g
    index = g.a.PACKAGE_INDEX
    try:
        if index.is_symlink() or not index.is_file():
            return INDEX
        st = index.stat()
        if not 0 < st.st_size <= 32 * 1024**2:
            return INDEX
        stamp = (index, st.st_ino, st.st_size, st.st_mtime_ns)
        with _SCAN_LOCK:
            if _cache and _cache[0] == stamp and time.monotonic() < _cache[1]:
                return _cache[2]
            value = _supplement(g.Inventory())
            _cache = (stamp, time.monotonic() + 60, value)
            return value
    except (ValueError, TypeError, OSError, OverflowError, RecursionError):
        return INDEX


def package_info(digest, record):
    state = record.get('local_state')
    return (' | '.join((' + '.join(record['names']) or 'unnamed',record['kind'],device_archive.family(record),digest))
            + (' | '+state if state else '') + (' | local delivery' if record.get('delivery_urls') else ''))


def request_dates(row):
    return 'Last resource served ' + row['served'] if row.get('served') else 'Seen by this server'


def details(data, pid, row):
    lines = [f"{pid} ({int(pid,16)})  {row['name']}  |  {row['role']}  |  Model {row['model']}"]
    for key, value in row.get('details', {}).items():
        lines.append(f'  {key}  {value}')
    for alias, role in row.get('usb_search',{}).items():
        lines.append(f'  USB search only  {alias} · {role}')
    for label, value in row.get('connection_info', ()):
        lines.append(f'  {label}  {value}')
    if row.get('article'):
        lines.append('  Support article  '+row['article'])
    for label, value in row.get('unconfirmed', ()):
        lines.append(f'  Unconfirmed  {label} · {value}')
    if row.get('alternate_names'):
        lines.append('  Other names for this ID  '+' / '.join(row['alternate_names']))
    if row.get('catalogs'):
        lines.append('  Product catalogs  '+' / '.join(row['catalogs']))
    if row['related']:
        lines.append('  Related IDs  ' + ' | '.join(k+' '+data['devices'][k]['role'] for k in row['related']))
    if row['note']:
        lines.append('  '+row['note'])
    if row['non_chroma']:
        lines.append('  The model is listed as non-Chroma.')
    for key in FEATURES:
        values = row['features'][key]
        lines.append('  '+key.title()+'  '+(' | '.join(values) or 'No connection-specific entry'))
    for item in row.get('lighting_manifests', []):
        lines.extend(('  Local lighting · '+item['summary'], '    '+item['url'], '    '+item['sha256']))
    if pid in (data.get('server_models') or {}):
        lines.append('  Server requests  '+request_dates(data['server_models'][pid]))
    if row.get('source_role'):
        lines.append('  Extraction role  '+row['source_role'])
    if row.get('editions'):
        lines.append('  Edition IDs  '+', '.join(map(str,row['editions'])))
    for url in row.get('manifest_references', ()):
        lines.append('  Recorded manifest URL  '+url)
    if not row['packages']:
        lines.append('  No matching model field in the sampled driver packages.')
    for digest in row['packages']:
        p = data['files'][digest]
        lines.append('  '+package_info(digest,p)+'  |  Publisher signature unverified')
        for url in p['urls']:
            lines.append('    '+url)
        for loc in p.get('locations',()):
            for e in loc['entries']:
                lines.append('    '+e['store']+' index · '+('matching digest' if e['match'] else 'different revision'))
            if 'failures' in loc:
                lines.append('    Last recorded attempts · '+str(loc['failures'])+' · '+loc['reason'])
        for r in row['matches']:
            if r['package']==digest:
                lines.append(f"    {r['id']}  ·  {r['member']} line {r['line']}  ·  {r['architecture']}  ·  {r['version']}  ·  {r['cat']}  ·  {r['sys']}")
                for ref in r.get('companions',()):
                    n=ref['listed']
                    label=ref.get('origin',ref['kind'].upper())
                    count=f' · {n} entries at this path' if n>1 else ''
                    lines.append(f"      {label} · {ref['path']}{count}")
    for h in row.get('model_records', ()):
        if h in row['packages']:
            continue
        f=data['files'][h]
        scope='Product record' if h in row['direct_records'] else 'Related connection'
        lines.append('  '+scope+'  |  '+package_info(h,f))
        lines.extend('    '+url for url in f['urls'])
    for h in row.get('references', ()):
        lines.append('  Cross-reference only  |  '+package_info(h,data['files'][h]))
    return lines


def search_terms(r):
    fields = [r['name'], r['role'], r['note'], *r.get('details',{}).keys(), *r.get('details',{}).values()]
    for key in ('connection_info','unconfirmed'):
        fields.extend(x for entry in r.get(key,()) for x in entry)
    fields.extend(r.get('usb_search',{}).values())
    if r.get('article'):
        fields.append(r['article'])
    fields.extend(r.get('alternate_names', ()))
    fields.extend(r.get('manifest_references', ()))
    fields.extend(f for values in r['features'].values() for f in values)
    for m in r['matches']:
        fields.extend((m['id'],m['sha256'],m['member'],m['cat'],m['sys']))
        fields.extend(x['path'] for x in m.get('companions',()))
    for m in r.get('lighting_manifests', []):
        fields.extend(m.values())
    return re.sub(r'(?<=\d),(?=\d{3}\b)', '', ' '.join(fields).casefold())


def main(args=None, *, local=False):
    p = argparse.ArgumentParser(prog='razer devices',allow_abbrev=False,
        description='Find a PID, name, setting, filename, URL or SHA-256. Use dec:1234 for decimal IDs.')
    p.add_argument('query', nargs='*')
    p.add_argument('--json', action='store_true', help='Show the full inventory or matching records as JSON')
    p.add_argument('--feature', choices=FEATURES, help='Require documentation for this connection')
    p.add_argument('--drivers', action='store_true', help='Require an exact Windows INF model match')
    p.add_argument('--bluetooth', action='store_true', help='Require a BTHLEDEVICE declaration')
    p.add_argument('--observed', action='store_true', help='Show only server-observed model IDs and local dates')
    p.add_argument('--discovery', action='store_true', help='Summarize all devices, extraction, manifests and driver evidence')
    p.add_argument('--local',action='store_true',help='Include current resource index metadata from the container')
    p.add_argument('--family', choices=device_archive.KINDS,help='Filter archive records by resource family')
    p.add_argument('--audit',action='store_true',help='Recheck recorded hashes in five local stores while maintenance is idle')
    p.add_argument('--inspect',metavar='DIRECTORY',help='Review known archive objects in a local folder without importing them')
    p.add_argument('--compare',metavar='DIRECTORY',help='Compare known contents in a host directory with all five server stores without importing')
    p.add_argument('--preserve',metavar='DIRECTORY',help='Store eligible originals for verified delivery at their recorded URLs')
    p.add_argument('--serving',action='store_true',help='Show device files available at their original URLs')
    p.add_argument('--include-revisions',action='store_true',help='With --preserve, allow shared filenames only for distinct, unambiguous URLs')
    opt = p.parse_args(args)
    q = ' '.join(opt.query).strip()
    if opt.serving:
        if not local or any(value for key,value in vars(opt).items() if key not in ('serving','json') and value not in (False,None,[])):
            p.error('Use ./razerctl devices --serving alone or with --json.')
        from tools import device_delivery
        try:
            current=device_delivery.summary()
        except device_delivery._ERRORS:
            print('Unable to read local delivery status. Check the device store and active indexes.',file=sys.stderr)
            return 1
        if opt.json:
            print(json.dumps(current))
        else:
            print('Device resources  |  {stored} stored  |  {objects} available  |  {urls} original URLs'.format(**current))
            print('Other stored resources  |  {other}  |  Existing indexes and recovery records take priority.'.format(**current))
        return 0
    if opt.discovery:
        if any(value for key,value in vars(opt).items() if key not in ('discovery','json') and value not in (False,None,[])):
            p.error('Use --discovery alone or with --json.')
        data = json.loads(INDEX)
        device_catalogue.attach(data)
        if opt.json:
            print(json.dumps(dict(meta=data['meta'],discovery=data['discovery']),ensure_ascii=False))
        else:
            device_catalogue.report(data)
        return 0
    if opt.include_revisions and opt.preserve is None:
        p.error('Use --include-revisions only with --preserve DIRECTORY.')
    if opt.audit or opt.inspect is not None or opt.compare is not None or opt.preserve is not None:
        import contextlib, io, sqlite3
        if sum((opt.audit,opt.inspect is not None,opt.compare is not None,opt.preserve is not None))!=1 or opt.observed or opt.local or opt.feature or opt.drivers or opt.bluetooth or opt.family:
            p.error('Use a single review mode with an optional PID and --json.')
        if opt.audit and not local:
            p.error('Use ./razerctl devices --audit with an active deployment.')
        if opt.compare is not None and (local or not opt.compare.strip()):
            p.error('Use ./razerctl devices --compare DIRECTORY on the Docker host.')
        if opt.preserve is not None and (local or not opt.preserve.strip()):
            p.error('Use ./razerctl devices --preserve DIRECTORY on the Docker host.')
        if opt.inspect is not None and (local or not opt.inspect.strip()):
            p.error('Use ./razerctl devices --inspect DIRECTORY on the host.')
        if q and not normalize(q):
            p.error('A review takes a PID, for example 00AA or dec:678.')
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                if opt.preserve is not None:
                    from tools import device_preserve
                    result=device_preserve.preserve(json.loads(INDEX),normalize(q),opt.preserve,opt.include_revisions)
                elif opt.compare is not None:
                    result=device_archive.compare_folder(json.loads(INDEX),normalize(q),opt.compare)
                else:
                    result=device_archive.audit(json.loads(INDEX),normalize(q),opt.inspect)
        except (OSError,ValueError,RuntimeError,TypeError,AttributeError,KeyError,sqlite3.Error,RecursionError,OverflowError):
            if opt.preserve is not None:
                print('Preservation not confirmed. Check disk space, directory access and idle status. Run verify and --compare before retrying.',file=sys.stderr)
            else:
                print('Review unavailable. Check the PID, directory permissions and links. Retry a server audit while maintenance is idle.',file=sys.stderr)
            return 2
        if opt.json:
            print(json.dumps(result,ensure_ascii=False))
        elif opt.preserve is not None:
            device_preserve.report(result)
        elif opt.compare is not None:
            device_archive.comparison_report(result)
        else:
            device_archive.report(result)
        return 0
    if (opt.observed or opt.local) and not local:
        p.error('Use ./razerctl devices for server observations.')
    if opt.family and (opt.feature or opt.observed or opt.drivers or opt.bluetooth):
        p.error('Use --family with an optional PID or search term.')
    if opt.observed or opt.local:
        from tools.device_resources import dashboard_bytes
        raw=dashboard_bytes()
    else:
        raw=reference_bytes() if local else INDEX
    data = json.loads(raw)
    if 'discovery' not in data:
        device_catalogue.attach(data)
    if opt.observed:
        if data.get('server_models') is None:
            print('Server request history unavailable.',file=sys.stderr)
            return 2
        for key in data['server_models']:
            data['devices'].setdefault(key,dict(name='Unlisted Razer model',role='Model',model=key,
                packages=[],related=[],features={k:[] for k in FEATURES},matches=[],note='',non_chroma=False))
    if opt.family:
        code=normalize(q)
        selected=device_catalogue.records_for(data,code) if code in data['devices'] else data['files']
        files={h:r for h,r in selected.items() if device_archive.family(r)==opt.family and
               (not q or code in data['devices'] or q.casefold() in ' '.join([h]+r['names']+r['urls']+r['products']).casefold())}
        if opt.json:
            print(json.dumps({'family':opt.family,'files':files},ensure_ascii=False))
        else:
            for h,r in files.items():print(package_info(h,r))
            print(len(files),'archive records')
        return 0
    meta = data['meta']
    filtered = opt.feature or opt.drivers or opt.bluetooth or opt.observed
    if not q and not filtered:
        if opt.json:
            print(json.dumps(data,ensure_ascii=False,separators=(',',':')))
        else:
            print(meta['version']+'  |  '+meta['asof'])
            print(f"{meta['connections']} connection IDs  |  {meta['driver_ids']} driver IDs  |  {meta['bt_pids']} Bluetooth driver IDs")
            print('  |  '.join(f"{k.title()} {meta['feature_counts'][k]}" for k in FEATURES))
            print(f"{meta['packages']} driver packages  |  {meta['inf']} INF entries  |  {len(data['files'])} archive records")
            print('Try  razer devices --discovery   /   razer devices 00AB   /   razer devices --help')
        return 0
    code = normalize(q)
    query = re.sub(r'(?<=\d),(?=\d{3}\b)', '', q.casefold())
    selected, files = {}, {}
    if q and not code:
        for key,r in data['files'].items():
            if query in ' '.join([key]+r['names']+r['urls']+r['sources']+[v[k] for v in r.get('nested',()) for k in ('name','sha256')]).casefold():
                files[key]=r
    for pid,r in data['devices'].items():
        if opt.feature and not r['features'][opt.feature]:
            continue
        if opt.drivers and not r['matches']:
            continue
        if opt.bluetooth and not any(x['bus']=='BTHLEDEVICE' for x in r['matches']):
            continue
        if opt.observed and pid not in data['server_models']:
            continue
        if code and code!=pid and code not in r.get('usb_search',{}):
            continue
        if q and not code and query not in search_terms(r) and not files.keys() & set(r['packages']):
            continue
        selected[pid]=r
    if filtered:
        files.clear()
    if not selected and not files and not opt.observed:
        print('No matches in this view.', file=sys.stderr)
        return 1
    if opt.json:
        for r in selected.values():
            for h in r.get('model_records', r['packages']) + r.get('references', []):
                files[h]=data['files'][h]
        result=dict(meta=meta,devices=selected,files=files)
        if 'server_models' in data:
            result['server_models']={k:v for k,v in (data['server_models'] or {}).items() if k in selected}
        print(json.dumps(result,ensure_ascii=False))
        return 0
    if opt.observed and not q:
        print('Server-observed models · last 7 days · shared request history')
        history=data['server_models']
        for pid in sorted(sorted(selected),key=lambda k:history[k].get('served',''),reverse=True):
            print(f"{pid} ({int(pid,16)})  {selected[pid]['name']}  |  "+request_dates(history[pid]))
        print(f'{len(selected)} models')
        return 0
    print('Device reference · documented capabilities and driver declarations')
    for pid,row in selected.items():
        if len(selected)>12:
            values = row['features'][opt.feature] if opt.feature else [k.title() for k in FEATURES if row['features'][k]]
            print(f"{pid}  {row['name']}  |  {row['role']}  |  "+' · '.join(values or ['ID only']))
        else:
            print(*details(data,pid,row),sep='\n')
    for digest,item in files.items():
        print(package_info(digest,item))
        if len(files)<=12:
            print(*('  '+u for u in item['urls']),sep='\n')
    print(f'{len(selected)} IDs · {len(files)} direct file matches')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
