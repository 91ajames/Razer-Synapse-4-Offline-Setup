"""One acquisition pass; no listener or Windows integration."""
import datetime
import logging
import os
import re
import stat
import tempfile
import time
from pathlib import Path
from operation import Busy, exclusive, sync_directory
import acquisition as a
import resource_history as recovery
import dynamic_compatibility as dynamic
import device_catalog
from log_display import STAGE_LABELS, message

LOG_RETENTION_DAYS = 14
LOG_CHECK_INTERVAL = 3600
LOG_RETRY_INTERVAL = 1
_LOG_TIMESTAMP = re.compile(rb"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}) \| ")

def _log_paths(path):
    # Include only the five recognized rotated log filenames.
    paths = []
    for p in [*(path.with_name(f"{path.name}.{i}") for i in range(5, 0, -1)), path]:
        try: info = p.lstat()
        except FileNotFoundError: continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("unsafe acquisition log")
        paths.append(p)
    return paths

def _open_log(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        os.close(fd)
        raise ValueError("unsafe acquisition log")
    return os.fdopen(fd, "rb")

def _retained_lines(path, cutoff):
    keep = True
    with _open_log(path) as source:
        for line in source:
            match = _LOG_TIMESTAMP.match(line)
            if match: keep = match[1] > cutoff
            if keep: yield line

def prune_log(path, now=None):
    """Called under the acquisition lock; publish retained records before removing legacy rotations."""
    path = Path(path)
    cutoff = (datetime.datetime.fromtimestamp(time.time() if now is None else now, datetime.timezone.utc)
              - datetime.timedelta(days=LOG_RETENTION_DAYS)).strftime("%Y-%m-%d %H:%M:%S,%f")[:23].encode("ascii")
    paths = _log_paths(path)
    if not paths: return False
    legacy = [p for p in paths if p != path]
    if not legacy:
        with _open_log(path) as source:
            if not any((match := _LOG_TIMESTAMP.match(line)) and match[1] <= cutoff for line in source):
                return False
    fd, temporary = tempfile.mkstemp(prefix=".log-retention-", dir=path.parent)
    temporary = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as output:
            for p in paths:
                for line in _retained_lines(p, cutoff): output.write(line)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
        for p in legacy: p.unlink()
        if legacy: sync_directory(path.parent)
        return True
    finally:
        temporary.unlink(missing_ok=True)

def next_log_expiry(path):
    """Find the oldest remaining timestamp once, not on every supervisor tick."""
    try:
        with _open_log(path) as source:
            oldest = min((m[1] for line in source if (m := _LOG_TIMESTAMP.match(line))), default=None)
    except FileNotFoundError:
        return None
    if oldest is None:
        return None
    stamp = datetime.datetime.strptime(oldest.decode("ascii"), "%Y-%m-%d %H:%M:%S,%f")
    return (stamp.replace(tzinfo=datetime.timezone.utc) + datetime.timedelta(days=LOG_RETENTION_DAYS)).timestamp()


def log_retention_check():
    """Return the next UTC deadline; defer rather than compete with an acquisition writer."""
    try:
        with exclusive(a.ROOT / ".acquisition.lock"):
            prune_log(a.LOG)
            expiry = next_log_expiry(a.LOG)
        now = time.time()
        # Batch expirations at most once per second; refresh the schedule periodically.
        return max(now + LOG_RETRY_INTERVAL, min(now + LOG_CHECK_INTERVAL, expiry or float("inf")))
    except Busy:
        return time.time() + LOG_RETRY_INTERVAL
    except (OSError, ValueError) as exc:
        message("LOGGING", "Acquisition log retention deferred | " + type(exc).__name__, "WARNING")
        return time.time() + 60

def main():
    a.initialize_project()
    prune_log(a.LOG)
    a.logger.setLevel(logging.INFO)
    a.logger.propagate = False
    fmt = logging.Formatter('%(asctime)s | %(message)s')
    fmt.converter = time.gmtime
    console_fmt = a.ConsoleResourceFormatter('%(asctime)s UTC | %(levelname)s | %(message)s', datefmt='%Y-%m-%d %H:%M:%S')
    console_fmt.converter = time.gmtime
    for handler in (logging.StreamHandler(), logging.FileHandler(a.LOG, encoding='utf-8')):
        handler.setFormatter(console_fmt if type(handler) is logging.StreamHandler else fmt)
        a.logger.addHandler(handler)
    a.logger.info('Docker v0.20 | ACQUISITION | Resource preservation pass | data=%s', a.ROOT, extra={'console_resource_message': f'ACQUISITION | Resource preservation pass | data={a.ROOT}'})
    for stage in (a.preload_dynamic_package_records,a.load_resource_queues,a.initialize_catalog,recovery.register_expected,recovery.import_local_history,a.preserve_visuals,a.preserve_packages,a.preserve_manifests,a.preserve_static,a.preserve_packages,a.preserve_apis,device_catalog.update,recovery.report_coverage,dynamic.publish):
        a.logger.info('STAGE | %s', stage.__name__, extra={'console_resource_message': 'ACQUISITION | '+STAGE_LABELS.get(stage.__name__,stage.__name__)})
        stage()
        if stage is a.initialize_catalog:
            a.register_primary_installers(a.EXPECTED.keys())
    a.logger.info('PASS FINISHED | Review missing/deferred entries; completion does not establish completeness.', extra={'console_resource_message': 'ACQUISITION | PASS FINISHED | Review missing/deferred entries; completion does not establish completeness.'})

if __name__ == '__main__':
    from operation import reserve, graceful_signals
    graceful_signals()
    a.initialize_project()
    with exclusive(a.ROOT / '.acquisition.lock'):
        reserve(a.ROOT)
        main()
