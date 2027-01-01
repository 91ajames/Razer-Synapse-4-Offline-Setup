"""Read a local storage inventory and remove only a confirmed, current set of optional files."""
from collections import defaultdict
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import fcntl
import stat
import tempfile
import threading
import time
import sqlite3
from urllib.parse import urlsplit

import acquisition
import operation
import orchestrator
import recovery
import usage
from tools import device_archive, device_catalogue, device_guides as guides
from tools import device_inventory, device_preserve as archive, device_resources

_gate = threading.Lock()


def mounts():
    return (('Resources', acquisition.ROOT), ('Recovery', recovery.ROOT),
            ('Guides & drivers', archive.BASE.parent), ('Updates', Path('/refresh')),
            ('Graph', Path('/graph')), ('Activity & settings', usage.control()),
            ('Feedback', Path('/feedback')), ('CA', Path('/ca')), ('TLS', Path('/tls')))


def disk_usage():
    """Use allocated blocks for project data and statvfs for each backing filesystem."""
    disks, seen, parts = {}, set(), []
    incomplete = False
    def missed(exc):
        nonlocal incomplete
        incomplete = True
    for label, root in mounts():
        try:
            info = root.lstat()
            if not stat.S_ISDIR(info.st_mode):
                incomplete = True
                continue
            if info.st_dev not in disks:
                s = os.statvfs(root)
                unit = s.f_frsize or s.f_bsize
                disks[info.st_dev] = dict(labels=[], total=s.f_blocks*unit, used=(s.f_blocks-s.f_bfree)*unit,
                    available=s.f_bavail*unit, reserved=max(0,s.f_bfree-s.f_bavail)*unit)
            disks[info.st_dev]['labels'].append(label)
        except OSError as exc:
            missed(exc)
            continue
        size = 0
        try:
            for _, dirs, names, fd in os.fwalk(root, follow_symlinks=False, onerror=missed):
                current = os.fstat(fd)
                identity = current.st_dev, current.st_ino
                if identity in seen or current.st_dev != info.st_dev:
                    dirs.clear()
                    continue
                seen.add(identity)
                size += current.st_blocks * 512
                for name in names:
                    try:
                        item = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        missed(exc)
                        continue
                    identity = item.st_dev, item.st_ino
                    if stat.S_ISREG(item.st_mode) and identity not in seen:
                        seen.add(identity)
                        size += item.st_blocks * 512
        except OSError as exc:
            missed(exc)
        if size:
            parts.append(dict(label=label, size=size))
    parts.sort(key=lambda item: -item['size'])
    return dict(volumes=list(disks.values()), docker=dict(parts=parts,
                total=sum(p['size'] for p in parts), partial=incomplete))


def _owners(data):
    owners, urls = defaultdict(set), defaultdict(set)
    dev = data['devices']
    def model(key):
        return dev.get(key,{}).get('model',key)
    for h,row in data['files'].items():
        owners[h].update(model(k) for k in row['products']+row.get('referenced_by',[]))
        for url in row['urls']+row.get('sources',[]):
            pid = usage.model_id(url)
            if pid:owners[h].add(model(f'{int(pid):04X}'))
    for key,r in dev.items():
        for h in r['packages']:owners[h].add(model(key))
    for manifest,_,package,*_ in device_catalogue.DECLARATIONS:
        if manifest in owners and package in owners:owners[package].update(owners[manifest])
    for h,row in data['files'].items():
        for url in row['urls']:urls[url].update(owners[h])
    return owners,urls


def _recovered(data,owners,urls):
    """An object is removable only if every referencing record agrees on the model."""
    root = recovery.ROOT
    folder = root/'records'
    if root.is_symlink() or folder.is_symlink() or (root/'objects').is_symlink():
        raise ValueError('Unsafe recovery store')
    if not folder.exists():return
    objects = defaultdict(list)
    for path in folder.iterdir():
        if not path.name.endswith('.json'):continue
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>16384:
            raise ValueError('Review recovery records')
        record = json.loads(path.read_bytes(),object_pairs_hook=recovery.d.unique_pairs)
        url, sha = record['source'],record['sha256']
        if (not isinstance(url,str) or not archive.HEX.fullmatch(sha) or
                path!=recovery.record_path(root,url)):
            raise ValueError('Review recovery identity')
        objects[sha].append(url)
    for sha,links in objects.items():
        associated = set(owners.get(sha,()))
        for url in links:
            pid = usage.model_id(url)
            if pid and len(pid)<=8:
                key=f'{int(pid):04X}'
                associated.add(data['devices'].get(key,{}).get('model',key))
            elif not urls.get(url):
                associated.add(None)
            associated.update(urls.get(url,()))
        if not associated or None in associated:continue
        paths = []
        for url in links:
            match = recovery.read_record(root,url)
            if not match or match[1]['sha256']!=sha:break
            obj = match[0]
            paths.append(recovery.record_path(root,url))
        else:
            info=obj.lstat()
            if stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size==match[1]['bytes']:
                names=sorted({Path(urlsplit(u).path).name for u in links})
                yield associated,sha,info.st_size,names,[obj,*sorted(paths)]


def _inventory():
    data=json.loads(device_inventory.reference_bytes())
    devices=data['devices']
    active,_=device_resources.server_activity(history=True)
    groups={}
    targets={}
    def group(key,title,kind):
        return groups.setdefault(key,dict(title=title,kind=kind,files=[],size=0,shared=0))
    def add(key,sha,size,names,paths,shared=False):
        g=groups[key]
        if shared:
            g['shared']+=1
            return
        g['size']+=size
        g['files'].append(dict(names=names,size=size,sha=sha))
        targets.setdefault(key,{})[sha]=paths
    with guides.database() as db:
        if db is not None:
            for url,sha,size,refs in db.execute('SELECT url,sha,length(body),(SELECT count(*) FROM guides g WHERE g.sha=pdf.sha) FROM guides JOIN pdf USING(sha) ORDER BY url'):
                path=guides.files.from_url(url)
                guides.require(guides.files.pdf_path(path))
                pid=guides.GUIDE_IDS.get(path)
                key='guide-'+(pid or hashlib.sha256(url.encode()).hexdigest())
                group(key,devices.get(pid,{}).get('name',Path(path).name),'guide')
                add(key,sha,size if refs==1 else 0,[url],[url])
    for path,sha,size in guides.files.inventory():
        key='download-'+guides.files.key(path)
        group(key,Path(path).name,'download')
        add(key,sha,size,[guides.files.original(path)],[path])
    history=recovery.device_history(recovery.ROOT)['history']
    observed={devices.get(k,{}).get('model',k) for k in active}
    expired=observed-{devices.get(k,{}).get('model',k) for k,r in active.items() if not r.get('expired')}
    observed.update(r['model'] for r in history)
    for model in sorted(observed):
        title=devices.get(model,{}).get('name','Device')+' · '+model
        for kind in ('archive','recovery'):
            group(kind+'-'+model,title,kind).update(model=model,expired=model in expired)
    owners,urls=_owners(data)
    for h,path in archive.inventory(archive.BASE,data['files']).items():
        row=data['files'][h]
        for model in observed & owners[h]:
            add('archive-'+model,h,row['bytes'],row['names'],[path],len(owners[h])!=1 or bool(row.get('role_review')))
    if observed:
        for related,h,size,names,paths in _recovered(data,owners,urls):
            for model in observed & related:
                add('recovery-'+model,h,size,names,paths,len(related)!=1)
    for record in history:
        key=record['kind']+'-'+record['model']
        groups[key].setdefault('history',[]).append(dict(names=record['names'],size=record['size'],sha=record['sha'],when=record['when'],sources=record.get('sources',[])))
    plans={}
    for key,g in groups.items():
        g['files'].sort(key=lambda row:row['names'])
        if key in targets:
            # Bind consent to the whole displayed group, including aliases and object identities.
            encoded=json.dumps([key,g,targets[key]],sort_keys=True,default=str).encode()
            token=hashlib.sha256(encoded).hexdigest()
            g['token']=token
            plans[token]=(g,targets[key])
    return dict(groups=list(groups.values())),plans


def _drop_guide(files):
    (sha,(url,)),=files.items()
    with guides.database(True) as db:
        if db.execute('DELETE FROM guides WHERE url=? AND sha=?',(url,sha)).rowcount!=1:
            raise BlockingIOError()
        db.execute('DELETE FROM pdf WHERE sha=? AND NOT EXISTS (SELECT 1 FROM guides WHERE sha=?)',(sha,sha))
        db.commit()
        db.execute('VACUUM')


def _drop_archive(files):
    """Rebuild checksummed batches in staging. One exchange publishes the verified remainder."""
    root=archive.BASE
    items=device_inventory.snapshot()['files']
    existing=archive.inventory(root,items,True)
    if not files.keys()<=existing.keys():raise BlockingIOError()
    keep=existing.keys()-files.keys()
    by_batch=defaultdict(list)
    for h in keep:by_batch[existing[h].parent].append(h)
    with tempfile.TemporaryDirectory(dir=root.parent,prefix='.storage-') as temp:
        new=Path(temp)
        for hashes in by_batch.values():
            batch=new/archive.key_for(hashes)
            batch.mkdir(mode=0o700)
            for h in hashes:
                with device_archive.checked_file(existing[h],device_archive.stamp(existing[h].lstat())) as src:
                    with (batch/h).open('xb') as dst:
                        os.fchmod(dst.fileno(),0o600)
                        try:fcntl.ioctl(dst.fileno(),0x40049409,src.fileno())  # Linux FICLONE
                        except OSError:shutil.copyfileobj(src,dst,1024**2)
                        dst.flush()
                        os.fsync(dst.fileno())
            recovery.refresh.syncdir(batch)
        if set(archive.inventory(new,items,True))!=keep:raise ValueError('Invalid staging')
        recovery.refresh.syncdir(new)
        exchange=ctypes.CDLL(None,use_errno=True).renameat2
        exchange.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        if exchange(-100,os.fsencode(root),-100,os.fsencode(new),2)!=0:
            raise OSError(ctypes.get_errno(),'Storage exchange unavailable')
        recovery.refresh.syncdir(root.parent)


def _drop_recovery(files):
    for sha,(obj,*_) in files.items():
        if recovery.digest(obj)['sha256']!=sha:raise ValueError('Object changed')
    # Users cannot submit a path. Withdraw records before the last copy of their object.
    with tempfile.TemporaryDirectory(dir=recovery.ROOT,prefix='.storage-') as tmp:
        moved=[]
        try:
            for obj,*records in files.values():
                for path in [*records,obj]:
                    target=Path(tmp)/path.name
                    os.replace(path,target)
                    moved.append((target,path))
        except BaseException:
            for target,path in reversed(moved):os.replace(target,path)
            raise


def inspect():
    if not _gate.acquire(False):raise BlockingIOError()
    try:
        with recovery.commit_guard(recovery.ROOT):
            report = _inventory()[0]
        report.update(disk_usage())
        return report
    finally:_gate.release()


def _retire(group,files):
    """Retain file facts separately from the live serving index. Never trust history as a download source."""
    kind=group['kind']
    path=recovery.ROOT/'device-on-demand.json'
    state=recovery.device_history(recovery.ROOT)
    original=recovery.refresh.encode(state)
    held=set(state['keys'])
    rows={(r['model'],r['kind'],r['sha']):r for r in state['history']}
    now=int(time.time())
    for entry in group['files']:
        h=entry['sha']
        if h not in files:continue
        if kind=='archive':
            urls=device_inventory.snapshot()['files'][h]['urls']
            keys=[recovery.record_path(recovery.ROOT,u).stem for u in urls]
        else:
            keys=[p.stem for p in files[h][1:]]
            urls=[recovery.refresh.read_json(p,16384)['source'] for p in files[h][1:]]
        held.update(keys)
        identity=(group['model'],kind,h)
        prior=rows.get(identity,{})
        sources={u for u in urls if recovery.safe_url(u)}
        rows[identity]=dict(entry,model=group['model'],kind=kind,when=now,
                            keys=sorted(set(keys)|set(prior.get('keys',()))),
                            sources=sorted(sources|set(prior.get('sources',()))))
    body=recovery.refresh.encode(dict(keys=sorted(held),history=list(rows.values())))
    if len(body)>32*1024**2:raise ValueError('Device history full')
    recovery.refresh.atomic(path,body)
    try:
        if kind=='archive':_drop_archive(files)
        else:_drop_recovery(files)
    except BaseException:
        recovery.refresh.atomic(path,original)
        raise


def expire_devices():
    if (os.getenv('MIRROR_RECOVERY_MODE')=='offline' or usage.read_settings()['acquisition']!='automatic'
            or not (usage.control()/usage.DB).is_file()):return 0
    try:return _change(None,automatic=True)
    except sqlite3.Error as exc:raise BlockingIOError() from exc


def remove(token):
    if not token:raise BlockingIOError()
    return _change(token)


def _change(token,*,automatic=False):
    if not _gate.acquire(False):raise BlockingIOError()
    try:
        with operation.exclusive(usage.control()/'.cycle.lock'),orchestrator.freeze_acquisition(), \
                operation.exclusive(archive.BASE.parent/'.discovery.lock'),recovery.commit_guard(recovery.ROOT,writing=True),guides.LOCK:
            if os.getenv('MIRROR_RECOVERY_MODE')!='offline' or (usage.control()/'maintenance_status.json').exists():
                try:device_archive.idle()
                except (OSError,ValueError) as err:raise BlockingIOError() from err
            if guides.FLIGHTS:raise BlockingIOError()
            plans=_inventory()[1]
            if automatic:
                from tools.device_links import pins
                eligible={sha for sha,_ in pins().values()}
                removed=0
                for group,files in plans.values():
                    if not group.get('expired'):continue
                    if group['kind']=='archive':
                        files={h:p for h,p in files.items() if h in eligible}
                    if not files:continue
                    # Recheck every related connection after the inventory scan.
                    current,_=device_resources.server_activity(history=True)
                    devices=device_inventory.snapshot()['devices']
                    related=[r for k,r in current.items() if devices.get(k,{}).get('model',k)==group['model']]
                    if related and all(r.get('expired') for r in related):
                        _retire(group,files)
                        removed+=len(files)
                return removed
            if token not in plans:raise BlockingIOError()
            group,files=plans[token]
            if group['kind']=='download':
                (sha,(path,)),=files.items()
                guides.files.remove(path,sha)
            elif group['kind']=='guide':_drop_guide(files)
            else:_retire(group,files)
    except (operation.Busy,operation.DiskReserve) as exc:
        raise BlockingIOError() from exc
    finally:_gate.release()
