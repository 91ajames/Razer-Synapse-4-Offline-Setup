"""Public device model inventory and bounded catalog refresh; no client identifiers."""
import json
import hashlib
import os
from functools import lru_cache
import re
import time
from pathlib import Path

BASE = 'https://apps.razer.com/synapse/dashboard/'
NAMES = ('AvailableDevices.json', 'Windows10Devices.json', 'Synapse2Devices.json',
         'DualDongleCompatibleDevices.json', 'XboxDevices.json', 'XboxHeadsets.json',
         'inDevelopmentDevices.json')
CURRENT = NAMES[0]
DUAL = NAMES[3]
SEED = Path(__file__).with_suffix('.json')
CONTROL = Path(os.getenv('MIRROR_CONTROL_DIR', '/control'))
MAX_ROWS = 8192
MAX_BYTES = 2 * 1024**2
PREVIOUS_REVISIONS = 2
MODEL = re.compile(r'/synapse/products/([1-9][0-9]{0,7})/(ui|mw)/')
LIGHTING = re.compile(r'/synapse/lighting-engine/manifest/DeviceManifest_([1-9][0-9]{0,7})_([0-9]{1,8})\.json')
FIELDS = {'productId','catalogs','editionIds','dongleIds','bleIds','wiredIds','xBoxIds','monitorPortIds','psModeIds','nonChroma'}
ALIASES = {'dongleId':'dongleIds','bleId':'bleIds','wiredId':'wiredIds','xBoxId':'xBoxIds','monitorPortIds':'monitorPortIds','psModeIds':'psModeIds'}

def number(value, zero=False):
    if type(value) is not int or not (0 if zero else 1) <= value <= 99999999:
        raise ValueError('invalid public model selector')
    return value

def values(value):
    items = value if isinstance(value, list) else [value]
    if len(items)>128: raise ValueError('too many selectors')
    return {number(v) for v in items}

def pairs(rows):
    out={}
    for k,v in rows:
        if k in out: raise ValueError('duplicate JSON key')
        out[k]=v
    return out

def parse(raw):
    if not 0<len(raw)<=MAX_BYTES:raise ValueError('catalog size')
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite catalog')))

def entry(pid):
    return {'productId':pid,'catalogs':[],'editionIds':[],'nonChroma':False,
            **{field:[] for field in ALIASES.values()}}

def merge(*inventories):
    out={}
    for inventory in inventories:
        if not isinstance(inventory,list) or len(inventory)>MAX_ROWS:raise ValueError('inventory size')
        seen=set()
        for row in inventory:
            if not isinstance(row,dict) or set(row)!=FIELDS:raise ValueError('inventory schema')
            pid=number(row['productId'])
            if pid in seen:raise ValueError('duplicate product')
            seen.add(pid)
            target=out.setdefault(pid,entry(pid))
            sources=row['catalogs']
            if not isinstance(sources,list) or not sources or not set(sources)<=set(NAMES):raise ValueError('catalog source')
            if type(row['nonChroma']) is not bool:raise ValueError('Chroma flag')
            target['nonChroma'] |= row['nonChroma']
            target['catalogs']=sorted(set(target['catalogs'])|set(sources))
            for field in ('editionIds',*ALIASES.values()):
                seq=row[field]
                if not isinstance(seq,list) or len(seq)>128:raise ValueError('model metadata')
                target[field]=sorted(set(target[field])|{number(n,field=='editionIds') for n in seq})
                if len(target[field])>128:raise ValueError('model metadata limit')
    if len(out)>MAX_ROWS:raise ValueError('inventory limit')
    return [out[k] for k in sorted(out)]

def normalize(name, data, existing=()):
    if name not in NAMES:raise ValueError('catalog name')
    out={}
    if name==DUAL:
        if not isinstance(data,dict) or set(data)!={'Precondition','Devices'}:raise ValueError('dongle catalog')
        rows=data['Devices']
        if not isinstance(rows,list) or len(rows)>MAX_ROWS:raise ValueError('dongle rows')
        by_dongle={}
        for model in existing:
            if CURRENT in model['catalogs']:
                for dd in set(model['dongleIds'])|{model['productId']}:
                    by_dongle.setdefault(dd,set()).add(model['productId'])
        for row in rows:
            if not isinstance(row,dict):raise ValueError('dongle row')
            pid=number(row['DeviceDonglePid'])
            matched=by_dongle.get(pid,set())
            infos=row['ProductInfo']
            if not isinstance(infos,list) or len(infos)>128:raise ValueError('edition list')
            editions={number(i['EID'],True) for i in infos}
            if len(matched)!=1:continue
            model=next(iter(matched)); target=out.setdefault(model,entry(model))
            target['catalogs']=[DUAL];target['editionIds']=sorted(set(target['editionIds'])|editions)
        return merge(list(out.values()))
    if not isinstance(data,list) or len(data)>MAX_ROWS or (name==CURRENT and not data):raise ValueError('catalog rows')
    for row in data:
        if not isinstance(row,dict):raise ValueError('catalog row')
        pid=number(row['productId'])
        target=out.setdefault(pid,entry(pid));target['catalogs']=[name]
        if name==CURRENT and 'isNotChromaDevice' in row:
            if type(row['isNotChromaDevice']) is not bool:raise ValueError('Chroma flag')
            target['nonChroma'] |= row['isNotChromaDevice']
        if 'editionId' in row:
            target['editionIds']=sorted(set(target['editionIds'])|{number(row['editionId'],True)})
        for key,field in ALIASES.items():
            if key in row:target[field]=sorted(set(target[field])|values(row[key]))
    return merge(list(out.values()))

def load(control=CONTROL):
    seed=merge(parse(SEED.read_bytes()))
    path=control/'device_catalog.json'
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_BYTES: return seed
        return merge(seed,parse(path.read_bytes()))
    except (OSError,ValueError,TypeError,KeyError):return seed

def models(inventory):
    return {row['productId']:row for row in inventory if CURRENT in row['catalogs']}

@lru_cache(maxsize=4)
def _cached_models(control, stamp):
    return models(load(control))

def model_index(control=CONTROL):
    try:
        st=(control/'device_catalog.json').lstat()
        stamp=(st.st_ino,st.st_size,st.st_mtime_ns)
    except OSError:stamp=None
    return _cached_models(control,stamp)

def path_allowed(path, inventory=None):
    known=model_index() if inventory is None else models(inventory)
    match=MODEL.match(path)
    if match:
        row=known.get(int(match[1]))
        if not row:return False
        lighting=re.fullmatch(r'DeviceManifest_([1-9][0-9]{0,7})_([0-9]{1,8})\.json',path.rsplit('/',1)[-1])
        return not lighting or (int(lighting[1])==row['productId'] and not row['nonChroma'] and int(lighting[2]) in set(row['editionIds'])|{0})
    match=LIGHTING.fullmatch(path)
    if not match:return False
    row=known.get(int(match[1]))
    return bool(row and not row['nonChroma'] and int(match[2]) in set(row['editionIds'])|{0})

def seeds(inventory):
    """Bounded candidates from observed UI/MW layouts, not verified URL claims."""
    out=set()
    for pid,row in models(inventory).items():
        base=f'https://apps.razer.com/synapse/products/{pid}/'
        for branch in ('ui','mw'):
            out.update(base+branch+'/'+name for name in ('index.html','manifest.json','service-worker.js','installer-manifest.json'))
        if not row['nonChroma']:
            for eid in set(row['editionIds'])|{0}:
                name=f'DeviceManifest_{pid}_{eid}.json'
                out.add(base+'mw/lighting-manifests/'+name)
                out.add('https://apps.razer.com/synapse/lighting-engine/manifest/'+name)
    return out

def validate_resource(url,body):
    """Require matching selectors for public lighting manifests, not arbitrary JSON."""
    from urllib.parse import urlsplit
    path=urlsplit(url).path
    match=re.fullmatch(r'/synapse/products/([1-9][0-9]{0,7})/mw/lighting-manifests/DeviceManifest_([1-9][0-9]{0,7})_([0-9]{1,8})\.json',path)
    if match and match[1]!=match[2]:raise ValueError('lighting model mismatch')
    engine=LIGHTING.fullmatch(path)
    if match or engine:
        pid,eid=(int(match[2]),int(match[3])) if match else (int(engine[1]),int(engine[2]))
        obj=parse(body)
        if not isinstance(obj,dict) or obj.get('vendorId')!=5426 or obj.get('productId')!=pid or ('editionId' in obj and obj['editionId']!=eid) or not isinstance(obj.get('ledConfig'),dict) or not obj['ledConfig']:
            raise ValueError('lighting manifest identity')

def retain_revision(folder, raw):
    """Publish one atomic revision list before retiring a proven older catalog body."""
    import refresh as r
    from operation import reserve
    r.ensure_dir(folder)
    index=folder/'revisions.json'
    ids=[]
    if index.exists() or index.is_symlink():
        state=r.read_json(index,4096)
        ids=state['revisions']
        if set(state)!={'revisions'} or not isinstance(ids,list) or len(ids)>1+PREVIOUS_REVISIONS or len(set(ids))!=len(ids) or not all(isinstance(x,str) and re.fullmatch('[a-f0-9]{64}',x) for x in ids):
            raise ValueError('catalog revision index')
        for gid in ids:
            path=folder/(gid+'.json')
            if not r.regular(path) or path.stat().st_size>MAX_BYTES or hashlib.sha256(path.read_bytes()).hexdigest()!=gid:raise ValueError('catalog revision integrity')
    gid=hashlib.sha256(raw).hexdigest()
    if ids and ids[0]==gid:return False
    target=folder/(gid+'.json')
    reserve(folder,len(raw)+4096)
    if target.exists() or target.is_symlink():
        if not r.regular(target) or target.read_bytes()!=raw:raise ValueError('catalog object conflict')
    else:r.atomic(target,raw)
    next_ids=([gid]+[x for x in ids if x!=gid])[:1+PREVIOUS_REVISIONS]
    r.atomic(index,r.encode({'revisions':next_ids}))
    for old in set(ids)-set(next_ids):
        path=folder/(old+'.json')
        if r.regular(path) and path.stat().st_size<=MAX_BYTES and hashlib.sha256(path.read_bytes()).hexdigest()==old:
            path.unlink()
    return True

def update(control=CONTROL, transport=None):
    """Refresh fixed public catalogs; archive vendor revisions, never client request data."""
    import graph_discovery as g
    import refresh as r
    from operation import reserve
    from log_display import message
    transport=transport or g.fetch
    inventory=load(control); checked=0; changed=0
    # Small public metadata catalogs are refreshed during regular maintenance
    # independently of the models selected for actual component acquisition.
    names=NAMES
    known={BASE+n for n in NAMES}
    history=control/'device_catalog_revisions'
    r.ensure_dir(history)
    deadline=time.monotonic()+90
    for name in names:
        if time.monotonic()>=deadline:break
        try:
            status,body=transport(BASE+name,known,deadline)
            if status!=200:continue
            rows=normalize(name,parse(body),inventory)
            next_inventory=merge(inventory,rows)
            raw=r.encode(next_inventory)
            reserve(control,len(raw)+len(body))
            r.atomic(control/'device_catalog.json',raw)
            inventory=next_inventory;checked+=1
            # Exact original vendor bytes, never a client body or authenticated request.
            changed+=retain_revision(history/name,body)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):continue
    message('ACQUISITION',f'Device catalog | models={len(models(inventory))} | inventory={len(inventory)} | refreshed={checked}/{len(names)} | changed={changed}')
    return inventory
