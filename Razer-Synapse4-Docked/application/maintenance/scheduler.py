"""Sequential child process scheduling; persistent bounded status, no Docker socket."""
from log_display import message
import datetime
import json
import os
import signal
import subprocess
import tempfile
import threading
from pathlib import Path
from operation import exclusive

STOP=threading.Event()
def timestamp(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def status(path, record):
    fd,tmp=tempfile.mkstemp(prefix='.status-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f: json.dump(record,f,indent=2); f.write('\n')
        os.replace(tmp,path)
    finally:
        Path(tmp).unlink(missing_ok=True)

def run_child(command, stop=STOP):
    with subprocess.Popen(command,start_new_session=True) as child:
        while child.poll() is None:
            if stop.wait(.25):
                try: os.killpg(child.pid,signal.SIGTERM)
                except ProcessLookupError: pass
                try: return child.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    try: os.killpg(child.pid,signal.SIGKILL)
                    except ProcessLookupError: pass
                    return child.wait()
        return child.returncode

def schedule(kind, root, interval, retry, stop=STOP, command=None, once=False):
    if not command: raise ValueError("explicit supervised worker command required")
    root=Path(root); root.mkdir(parents=True,exist_ok=True)
    path=root/f'{kind}_status.json'
    with exclusive(root/f'.{kind}_scheduler.lock'):
        try: history=json.loads(path.read_text()).get('history',[])[-99:]
        except (OSError,ValueError,AttributeError): history=[]
        failures=0
        while not stop.is_set():
            entry={'started':timestamp()}
            status(path,{'state':'running','current':entry,'history':history})
            code=run_child(command,stop)
            entry.update(finished=timestamp(),exit_code=code, result='interrupted' if stop.is_set() else 'pass_finished' if code==0 else 'deferred' if code in (74,75) else 'failed')
            history=(history+[entry])[-100:]
            failures=0 if code==0 else failures+1
            delay=interval if code==0 else min(interval,retry*2**min(failures-1,8))
            result=entry['result']
            label='External certificate check' if kind=='external-certificates' else kind
            message('SCHEDULER',f'{label} | {result.replace("_"," ").upper()} | exit={code} | next_delay={delay}s','ERROR' if result=='failed' else 'INFO' if result=='pass_finished' else 'WARNING')
            status(path,{'state':'stopped' if stop.is_set() else 'idle','next_delay_seconds':delay,'history':history})
            if once: return code
            stop.wait(delay)
        return 0

if __name__ == "__main__":
    raise SystemExit("Use the supervised maintenance or certificate worker (razerctl up).")
