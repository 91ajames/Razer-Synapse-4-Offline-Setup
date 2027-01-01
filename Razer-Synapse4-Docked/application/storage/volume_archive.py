"""Quiescent volume archive estimation, streaming backup and safe restore."""
import argparse, hashlib, io, os, stat, sys, tarfile
from pathlib import Path, PurePosixPath

def entries(root,tar):
    for p in sorted(root.rglob('*')):
        mode=p.lstat().st_mode
        if stat.S_ISSOCK(mode):continue
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):raise ValueError('unsupported volume entry')
        info=tar.gettarinfo(str(p),arcname=p.relative_to(root).as_posix())
        if not (info.isfile() or info.isdir()):raise ValueError('unsupported archive entry')
        yield p,info

def estimate(root):
    total=1024
    with tarfile.open(fileobj=io.BytesIO(),mode='w',format=tarfile.PAX_FORMAT,dereference=True) as t:
        for _,info in entries(root,t):total+=len(info.tobuf(format=tarfile.PAX_FORMAT,encoding=t.encoding,errors=t.errors))+((info.size+511)//512)*512
    return ((total+tarfile.RECORDSIZE-1)//tarfile.RECORDSIZE)*tarfile.RECORDSIZE

def backup(root,output):
    with tarfile.open(fileobj=output,mode='w|',format=tarfile.PAX_FORMAT,dereference=True) as t:
        for p,info in entries(root,t):
            if info.isfile():
                with p.open('rb') as f:t.addfile(info,f)
            else:t.addfile(info)

def member_path(member,seen):
    path=PurePosixPath(member.name)
    if (not member.name or path.is_absolute() or '..' in path.parts or not path.parts or
        '\\' in member.name or str(path) in seen or not (member.isfile() or member.isdir())):
        raise ValueError('unsafe or duplicate archive entry')
    seen.add(str(path))
    return str(path)

def restore(root, source):
    if any(root.iterdir()): raise ValueError('restore target is not empty')
    seen=set()
    with tarfile.open(fileobj=source, mode='r|*') as tar:
        for member in tar:
            member_path(member,seen)
            # Reject links, devices, escapes and permission escalation; do not restore ownership.
            member=member.replace(uid=None,gid=None,uname=None,gname=None,
                                  mode=0o700 if member.isdir() else 0o600,deep=False)
            tar.extract(member,root,filter='data',set_attrs=True)


def stream_digest(stream):
    digest=hashlib.sha256()
    while chunk:=stream.read(1024*1024):digest.update(chunk)
    return digest.digest()

def verify(root,source):
    # Quiescent, read-only restored volume. No private filenames or hashes printed.
    actual={}
    for p in root.rglob('*'):
        mode=p.lstat().st_mode
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):raise ValueError('unexpected restored volume entry type')
        actual[p.relative_to(root).as_posix()]=(p,mode)
    seen=set();files=dirs=total=0
    with tarfile.open(fileobj=source,mode='r|*') as tar:
        for member in tar:
            name=member_path(member,seen)
            if name not in actual:raise ValueError('restored volume entry missing')
            p,mode=actual[name]
            if member.isdir():
                if not stat.S_ISDIR(mode):raise ValueError('restored volume entry type differs')
                dirs+=1
            else:
                if not stat.S_ISREG(mode) or p.stat().st_size!=member.size:raise ValueError('restored volume file size or type differs')
                with tar.extractfile(member) as expected,p.open('rb') as current:
                    if stream_digest(expected)!=stream_digest(current):raise ValueError('restored volume file digest differs')
                files+=1;total+=member.size
    if seen!=set(actual):raise ValueError('unexpected restored volume entries')
    return {'files':files,'directories':dirs,'bytes':total}

def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['estimate','backup','restore','verify']);p.add_argument('--root',type=Path,default=Path('/state'));a=p.parse_args();os.umask(0o077)
    if a.action=='estimate':print(estimate(a.root))
    elif a.action=='backup':backup(a.root,sys.stdout.buffer)
    elif a.action=='restore':restore(a.root,sys.stdin.buffer)
    else:
        import json
        print(json.dumps(verify(a.root,sys.stdin.buffer)))
if __name__=='__main__':main()
