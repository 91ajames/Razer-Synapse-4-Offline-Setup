"""Maintain the dashboard certificate and report snapshots during acquisition."""
import os, signal, threading, time
from pathlib import Path
import data_farm, scheduler, vault
from home_tls import tls_context
from operation import Busy
from vault_reports import numbered_reports

READY=Path('/control/vault-ready.json')

def main():
    os.umask(0o077);r=vault.settings() if vault.configured() else None
    # The existing renewal worker can take the shared CA lock immediately at startup.
    deadline=time.monotonic()+20
    while True:
        try:tls_context();break
        except Busy:
            if time.monotonic()>=deadline:raise RuntimeError('dashboard CA lock busy')
            time.sleep(.25)
    if r is not None:numbered_reports()
    # Keep periodic reporting and certificate maintenance supervised before
    # initial acquisition completes. Only hosting.py accepts web connections.
    stop=threading.Event()
    for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,lambda *_:stop.set())
    stats=threading.Thread(target=data_farm.run_reports,args=(stop,),daemon=True)
    stats.start()
    scheduler.status(READY,{'pid':os.getpid()})
    try:
        while not stop.wait(60):
            if not stats.is_alive():
                data_farm.warning()
                stats=threading.Thread(target=data_farm.run_reports,args=(stop,),daemon=True)
                stats.start()
            try:tls_context()
            except Busy:pass
    finally:
        stop.set();READY.unlink(missing_ok=True);stats.join(timeout=3);data_farm.flush()
    return 0
if __name__=='__main__':raise SystemExit(main())
