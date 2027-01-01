"""Opt-in storage of known device objects in the discovery volume.

The host sends only approved digests and original bytes. A completed batch
is published by one rename. Local delivery checks original URLs separately.
"""
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile

from tools import device_archive as archive
from tools.device_snapshot import INDEX

BASE=Path('/discovery/device-archive')
HEX=re.compile('[a-f0-9]{64}')
COMMIT=b'\nCOMMIT\n'
MAX_BATCH=1024**3


def require(ok,why):
    if not ok:
        raise ValueError(why)


def key_for(keys):
    return hashlib.sha256(''.join(sorted(keys)).encode('ascii')).hexdigest()


def inventory(root,items,verify=False):
    """Only accept complete, content-addressed batches. No file data is returned to the UI."""
    require(not root.parent.is_symlink() and not root.is_symlink(),'Unsafe archive path')
    if not root.exists():
        return {}
    require(root.is_dir(),'Invalid archive')
    result={}
    for batch in root.iterdir():
        require(not batch.is_symlink() and batch.is_dir(),'Invalid batch')
        if batch.name.startswith('.incoming-'):
            require(not verify,'Unfinished archive batch')
            continue
        require(HEX.fullmatch(batch.name),'Invalid batch name')
        paths=list(batch.iterdir())
        require(0<len(paths)<=len(items) and all(HEX.fullmatch(p.name) for p in paths)
                and key_for(p.name for p in paths)==batch.name,'Incomplete archive batch')
        for path in paths:
            h=path.name
            st=path.lstat()
            require(h in items and h not in result and stat.S_ISREG(st.st_mode) and st.st_nlink==1
                    and st.st_size==items[h]['bytes'],'Unknown or invalid device copy')
            if verify:
                with archive.checked_file(path,archive.stamp(st)) as stream:
                    require(archive.file_hash(stream)==h and archive.stamp(os.fstat(stream.fileno()))==archive.stamp(st)
                            and archive.stamp(path.lstat())==archive.stamp(st),'Device archive integrity')
            result[h]=path
    return result


def check():
    items=json.loads(INDEX)['files']
    found=inventory(BASE,items,True)
    return {'verified':len(found),'object_bytes':sum(items[h]['bytes'] for h in found)}


def choose(data,comparison,include_revisions=False):
    """Never resolve ambiguity by filename. A URL shared by two hashes stays on hold."""
    refs=data['files']
    urls=Counter(url for r in refs.values() for url in set(r['urls']))
    choices=[]
    for h,row in comparison['records'].items():
        ref=refs[h]
        decision=row['decision']
        if decision!='review_only' and not (include_revisions and decision=='name_collision'):
            continue
        if (ref['kind'] not in ('manifest','manufacturer') or ref.get('role_review')
                or not ref['urls'] or not row['source_matched'] or row['matching_stores']
                or not 0<ref['bytes']<=MAX_BATCH or not HEX.fullmatch(h)):
            continue
        if any(urls[u]!=1 or not u.startswith(('https://apps.razer.com/','https://app-assets.razer.com/'))
               or '?' in u or '#' in u for u in ref['urls']):
            continue
        entries=row['index']
        if (sorted(x['url'] for x in entries)!=sorted(ref['urls']) or
            any(x.get('entries') or x.get('declaration_mismatch') or x.get('scope')=='declaration conflict'
                or x.get('state')=='suspended' or x.get('failures',0)>=3 for x in entries)):
            continue
        choices.append(h)
    return sorted(choices)


def request(data,keys,pid,revisions):
    require(type(revisions) is bool and type(keys) is list and 0<len(keys)<=len(data['files'])
            and all(type(h) is str and HEX.fullmatch(h) and h in data['files'] for h in keys)
            and keys==sorted(set(keys)),'Invalid batch request')
    require(pid is None or (type(pid) is str and pid in data['devices']),'Invalid model')
    size=sum(data['files'][h]['bytes'] for h in keys)
    require(0<size<=MAX_BATCH,'Batch size limit')
    return {'catalog':hashlib.sha256(INDEX).hexdigest(),'pid':pid,'revisions':revisions,
            'keys':keys,'bytes':size,'batch':key_for(keys)}


def transmit(stream,header,locations,items):
    stream.write(json.dumps(header,separators=(',',':')).encode('ascii')+b'\n')
    for h in header['keys']:
        path,stamp=locations[h]
        with archive.checked_file(path,stamp) as f:
            digest=hashlib.sha256()
            left=items[h]['bytes']
            while left:
                part=f.read(min(left,1024**2))
                require(part,'Truncated source')
                stream.write(part)
                digest.update(part)
                left-=len(part)
            require(digest.hexdigest()==h and not f.read(1) and archive.stamp(os.fstat(f.fileno()))==stamp
                    and archive.stamp(path.lstat())==stamp,'Source changed')
    stream.write(COMMIT)
    stream.flush()


def store(stream,root,header,items,final_check):
    from operation import reserve,sync_directory
    import recovery
    require(root.parent.is_dir() and not root.parent.is_symlink() and not root.is_symlink(),'Missing discovery mount')
    reserve(root.parent,header['bytes']+4*1024**2)
    root.mkdir(mode=0o700,exist_ok=True)
    target=root/header['batch']
    require(not target.is_symlink() and not target.exists(),'Batch already present')
    stage=Path(tempfile.mkdtemp(prefix='.incoming-',dir=root))
    try:
        for h in header['keys']:
            left=items[h]['bytes']
            dest=stage/h
            digest=hashlib.sha256()
            with dest.open('xb') as f:
                while left:
                    part=stream.read(min(left,1024**2))
                    require(part,'Incomplete payload')
                    digest.update(part)
                    f.write(part)
                    left-=len(part)
                f.flush()
                os.fchmod(f.fileno(),0o400)
                os.fsync(f.fileno())
            require(h==digest.hexdigest(),'Mismatched payload')
            with archive.checked_file(dest,archive.stamp(dest.lstat())) as f:
                require(archive.file_hash(f)==h,'Staged byte mismatch')
        require(stream.read(len(COMMIT))==COMMIT and not stream.read(1),'Uncommitted stream')
        sync_directory(stage)
        with recovery.commit_guard(recovery.ROOT):
            final_check()
            require(not target.is_symlink() and not target.exists(),'Duplicate batch')
            stage.rename(target)
        sync_directory(root)
        sync_directory(root.parent)
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def receive(stream):
    from operation import exclusive
    import orchestrator
    import usage
    data=json.loads(INDEX)
    raw=stream.readline(65537)
    require(raw.endswith(b'\n') and len(raw)<=65536,'Oversized request')
    header=json.loads(raw)
    keys,pid,revisions=header['keys'],header['pid'],header['revisions']
    expected=request(data,keys,pid,revisions)
    require(header==expected,'Catalog mismatch')
    # The locks use the same order as the normal maintenance pass.
    with exclusive(usage.control()/'.cycle.lock'),orchestrator.freeze_acquisition(),exclusive(BASE.parent/'.discovery.lock'):
        ticket=archive.idle()
        already=inventory(BASE,data['files'],True)
        require(not set(keys).intersection(already),'Object already preserved')
        items=archive.select(data,pid)
        server=archive.audit(data,pid)
        review=archive.compare(items,server,dict.fromkeys(keys,True))
        require(choose(data,review,revisions)==keys,'Server inventory changed')
        def stable():
            require(ticket==archive.idle(),'Maintenance changed')
            # A resource may have arrived from a client while the stream was in flight.
            live=archive.audit(json.loads(INDEX),pid)
            now=archive.compare(items,live,dict.fromkeys(keys,True))
            require(choose(data,now,revisions)==keys and ticket==archive.idle(),'Server inventory changed')
        store(stream,BASE,expected,items,stable)
    return {'batch':expected['batch'],'added':len(keys),'bytes':expected['bytes']}


def send(header,locations,items):
    import host
    cmd=['docker','exec','-i',host.NAME,'python','-B','-m','tools.device_preserve']
    with subprocess.Popen(cmd,cwd=host.ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
        try:
            with proc.stdin as stream:
                transmit(stream,header,locations,items)
            reply=proc.stdout.read(4097)
            require(proc.wait()==0 and len(reply)<=4096,'Archive interrupted')
            answer=json.loads(reply)
            require(answer=={'batch':header['batch'],'added':len(header['keys']),'bytes':header['bytes']},
                    'Check the archive before retrying')
            return answer
        except BaseException:
            if proc.poll() is None:
                proc.terminate()
            raise


def preserve(data,pid,folder,revisions):
    import host,management
    with management.lock(host.STATE/'command.lock'):
        return _preserve(data,pid,folder,revisions)


def _preserve(data,pid,folder,revisions):
    locations={}
    result=archive.compare_folder(data,pid,folder,locations)
    keys=choose(data,result,revisions)
    response={'added':0,'bytes':0,'batch':None}
    if keys:
        header=request(data,keys,pid,revisions)
        response=send(header,locations,data['files'])
    return dict(response,selected=keys,decisions=result['counts'],model=pid,source_matched=result['source_matched'],
                server_matched_before=result['server_matched'],includes_revisions=revisions)


def report(result):
    print('Device resources  |  Matched in source',result['source_matched'],' |  Present before',result['server_matched_before'])
    print('  |  '.join(k+' '+str(v) for k,v in sorted(result['decisions'].items())))
    print(f"Preserved {result['added']} new objects  |  {result['bytes']:,} bytes")
    if result['batch']:
        print('Batch',result['batch'])
    print('Existing resources and retries unchanged. Use devices --serving to verify local delivery.')


if __name__=='__main__':
    try:
        with redirect_stdout(io.StringIO()):
            result=receive(sys.stdin.buffer)
        print(json.dumps(result,separators=(',',':')))
    except (OSError,ValueError,RuntimeError,sqlite3.Error,TypeError,AttributeError,KeyError,OverflowError,RecursionError):
        print('Archive not confirmed. Check maintenance, storage, source integrity and the live catalog.',file=sys.stderr)
        sys.exit(2)
