"""Shared Linux runtime safeguards."""
import contextlib
import fcntl
import os
import re
import stat
import shutil
import signal
from pathlib import Path

def sync_directory(path):
    """Flush directory entries after filesystem publication."""
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

class DiskReserve(SystemExit):
    def __init__(self): super().__init__(74)

class Busy(SystemExit):
    def __init__(self): super().__init__(75)

def reserve(path, extra=0):
    minimum=int(os.environ.get('MIRROR_MIN_FREE_BYTES',str(2*1024**3)))
    if minimum < 0: raise ValueError('negative reserve')
    if shutil.disk_usage(path).free < minimum + extra:
        print('DISK | reserve threshold reached; deferring acquisition',flush=True)
        raise DiskReserve()

@contextlib.contextmanager
def exclusive(path):
    with Path(path).open('a+b') as f:
        try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise Busy()
        yield

def graceful_signals():
    def stop(signum,frame): raise SystemExit(128+signum)
    signal.signal(signal.SIGTERM,stop)
    signal.signal(signal.SIGINT,stop)


def require_current_state(control=Path('/control'), discovery=Path('/discovery')):
    """Refuse incompatible state without renaming or deleting any files."""
    for root,names in ((control,('maintenance_status.json','maintenance.request')),
                       (discovery,('optional_domains.json','.optional-domains.lock'))):
        root=Path(root)
        if root.is_symlink() or not root.is_dir():raise RuntimeError('unsafe state volume')
        if any(re.match(r'\.?phase[0-9]+[a-z0-9]*[-_]',p.name) for p in root.iterdir()):
            raise RuntimeError('incompatible state layout; use a matching source release')
        for name in names:
            try: st=(root/name).lstat()
            except FileNotFoundError:continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:
                raise RuntimeError('unsafe state file: '+name)
