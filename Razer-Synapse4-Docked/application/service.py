"""Unified supervisor, worker lifecycle, maintenance scheduling and readiness."""
from log_display import message, report_record
import argparse, contextlib, json, os, signal, socket, subprocess, sys, threading, time
from pathlib import Path
import scheduler
import data_farm
import farm_maintenance
import usage
from operation import exclusive, require_current_state

STATE=Path('/tmp/supervisor-status.json')
READY=Path('/tmp/hosting-ready.json')
VOLUMES=tuple(map(Path,('/data','/ca','/tls','/feedback','/discovery','/refresh','/graph','/control','/recovery')))
INDEXES=('api_integrity.json','package_integrity.json','visual_integrity.json')
STOP=threading.Event()
MAINTENANCE=Path('/control/maintenance_status.json')
REQUEST=Path('/control/maintenance.request')

def settings():
    mode=os.getenv('MIRROR_RECOVERY_MODE','automatic')
    if mode not in ('automatic','offline','discovery','bypass'): raise ValueError('invalid mode')
    for key in ('MIRROR_FEEDBACK_ENABLED','MIRROR_AUTO_ACTIVATE','MIRROR_DIAGNOSTICS_ENABLED'):
        if os.getenv(key,'0') not in ('0','1'): raise ValueError('invalid toggle '+key)
    delay=int(os.getenv('MIRROR_MAINTENANCE_DELAY','3600'))
    interval=int(os.getenv('MIRROR_MAINTENANCE_INTERVAL','86400'))
    retry=int(os.getenv('MIRROR_RETRY_INTERVAL','300'))
    if delay<0 or min(interval,retry)<1: raise ValueError('invalid intervals')
    return mode,delay,interval,retry

def indexes_present(data=Path('/data')):
    flags=[(data/'Resources'/name).is_file() for name in INDEXES]
    if all(flags): return True
    # Never initialize over a partially populated existing mirror.
    resource=data/'Resources'
    if any(flags) or (resource.exists() and any(resource.iterdir())):
        raise RuntimeError('partial mirror: restore or repair before startup')
    return False

def integrity_report():
    import acquisition as a
    from integrity import inventory_summary as inventory_audit, audit_recovery as recovery_audit
    import recovery as r
    summary=inventory_audit(a.RESOURCE_ROOT,a)
    recovered=recovery_audit(r.ROOT)
    counts=(summary['indexes'].get('verified',0),summary['archives'].get('verified',0),recovered['counts']['verified'])
    farm_maintenance.add('checked',sum(counts))
    for key,value in zip(('verified_indexes','verified_archives','verified_recovery'),counts):
        farm_maintenance.add(key,value)
    if summary['invalid'] or recovered['counts']['failed'] or recovered['counts']['orphan_objects']:
        raise RuntimeError('resource integrity audit failed; no automatic overwrite')
    return {'event':'integrity','original':summary,'recovery':recovered['counts']}

def audit(console_report=False):
    report=integrity_report()
    if console_report: report_record('INTEGRITY',report)
    else: print(json.dumps(report,sort_keys=True),flush=True)
    return report['original']

def child_command(*args): return [sys.executable,'-B',*args]

def execute(*args):
    if STOP.is_set(): return 130
    return scheduler.run_child(child_command(*args),STOP)

def require(*args):
    code=execute(*args)
    if code: raise RuntimeError(f'{args[0]} failed: {code}')

@contextlib.contextmanager
def review_scope(*, bootstrap=False):
    prefs=usage.read_settings()
    initial=bootstrap or (not usage.sweep()['complete'] and prefs['acquisition']=='automatic')
    changes={'MIRROR_REVIEW_SCOPE':prefs['scope'],'MIRROR_INITIAL_ACQUISITION':'1' if initial else '0'}
    old={key:os.environ.get(key) for key in changes}
    os.environ.update(changes)
    usage.requested_scope.cache_clear()
    try:yield
    finally:
        for key,value in old.items():
            if value is None:os.environ.pop(key,None)
            else:os.environ[key]=value


def maintenance_core():
    if settings()[0]=='offline':return 0
    with review_scope():return maintenance_core_scoped()

def maintenance_core_scoped():
    # One writer sequence, using each existing module's own lock and atomic writes.
    for label,cmd in [('Preserve resources',('download.py',)),('Check upstream resources',('graph_discovery.py','--console-report'))]:
        message('MAINTENANCE',label)
        code=execute(*cmd)
        if code: return code
    # Initial acquisition stays in the normal cycle. Once complete, independent
    # retry windows handle missing resources without repeating regular updates.
    if not usage.sweep()['complete'] and usage.read_settings()['acquisition']=='automatic':
        message('MAINTENANCE','Process eligible recovery resources')
        try: code=execute('recovery.py','maintenance')
        except OSError: code=75
        if STOP.is_set(): return 130
        if code: message('RECOVERY','Maintenance recovery deferred | exit='+str(code),'WARNING')
    message('MAINTENANCE','Review and activate eligible resource updates')
    code=execute('orchestrator.py','cycle','--console-report')
    if code: return code
    message('MAINTENANCE','Verify preserved resources and recovery integrity')
    code=execute('service.py','audit','--console-report')
    if not code and not STOP.is_set():
        from tools import device_firmware
        try:
            result=device_firmware.scheduled()
            if result and 'failed' in result:
                message('MAINTENANCE','Firmware listing unavailable | previous results kept','WARNING')
        except (OSError, ValueError, TypeError, KeyError):
            message('MAINTENANCE','Firmware review deferred','WARNING')
    return code

def maintenance(core=None):
    if core is None:core=maintenance_core
    code=core()
    if code or STOP.is_set():return code
    # Optional discovery cannot invalidate a successful core maintenance cycle.
    try:code=execute('optional_domains.py','scan-quiet')
    except OSError:code='launch_error'
    if code:message('DISCOVERY','Optional domain scan deferred | exit='+str(code),'WARNING')
    return 0


def read_state(path):
    try: return json.loads(path.read_text())
    except (OSError,ValueError,TypeError): return {}

def request_maintenance():
    if settings()[0]=='offline': raise RuntimeError('offline mode: maintenance disabled')
    if health(): raise RuntimeError('unified service not ready')
    # O_EXCL makes requests idempotent. Scheduler alone executes the cycle.
    try:
        fd=os.open(REQUEST,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    except FileExistsError:
        print('Maintenance already queued',flush=True);return 0
    os.close(fd);print('Maintenance queued',flush=True);return 0

def wait_due(due,recovery_due=None):
    next_scope_check=0
    while not STOP.is_set():
        if REQUEST.exists():
            REQUEST.unlink(missing_ok=True);return 'manual'
        now=time.time()
        if now>=due:return 'scheduled'
        if recovery_due is not None and now>=recovery_due:return 'recovery'
        if recovery_due is not None and now>=next_scope_check:
            next_scope_check=now+5
            # A newly learned model can reopen its acquisition without waiting
            # for tomorrow's retry timer. This checks local metadata only.
            try:
                if usage.read_settings()['acquisition']=='automatic' and usage.sweep()['stop']=='scope_changed':
                    recovery_due=min(recovery_due,now+2)
            except (OSError,ValueError):pass
        STOP.wait(min(1,max(0,min(due,recovery_due if recovery_due is not None else due)-now)))
    return None

def recovery_continuation():
    prefs=usage.read_settings();state=usage.sweep()
    return (prefs['acquisition']=='automatic' and not state['complete'] and
            state['stop'] in ('window','limit','maintenance_limit','maintenance_wait','maintenance_error','scope_changed'))

def recovery_only():
    if not recovery_continuation():return 0
    message('MAINTENANCE','Continue initial resource acquisition')
    code=execute('recovery.py','maintenance')
    if code:return code
    return execute('service.py','audit','--console-report')

def retry_only():
    if not usage.sweep()['complete']:return 0
    message('MAINTENANCE','Retry eligible requested recovery resources')
    code=execute('recovery.py','maintenance')
    if code:return code
    return execute('service.py','audit','--console-report')

def next_retry_delay(now=None):
    # A cycle may finish just before a failed URL's 24-hour cooldown expires.
    # Wake for the next future requested failure instead of postponing it a day.
    import recovery
    import retry_state
    import sqlite3
    now=time.time() if now is None else now
    usage.requested_scope.cache_clear()
    try:
        scope=usage.read_settings()['scope']
        future=[row[2]+retry_state.INTERVAL-now for url,row in retry_state.rows(recovery.ROOT).items()
                if row[1]<retry_state.LIMIT and row[2]+retry_state.INTERVAL>now
                and recovery.safe_url(url) and usage.wanted(url,scope)]
        return max(60,min([retry_state.INTERVAL,*future]))
    except (OSError,ValueError,TypeError,sqlite3.Error):return retry_state.INTERVAL

def schedule_maintenance():
    mode,delay,interval,retry=settings()
    if mode=='offline': return 0
    with exclusive(Path('/control/.unified-maintenance_scheduler.lock')):
        previous=read_state(MAINTENANCE);history=previous.get('history',[])[-99:]
        # Preserve an interrupted cycle as evidence. Enforce startup delay even
        # when the previous schedule is already due, to allow readiness and verification checks.
        if previous.get('state')=='running':
            entry=dict(previous.get('current',{}));entry.update(finished=scheduler.timestamp(),result='interrupted_restart',exit_code=None);history=(history+[entry])[-100:]
            farm_maintenance.record(entry)
        due=max(time.time()+delay,float(previous.get('next_due_epoch') or 0))
        failures=previous.get('full_failures')
        if type(failures) is not int or failures<0:
            failures=0
            for old in reversed(history):
                if old.get('trigger') in ('manual','scheduled'):
                    if old.get('result') not in ('failed','deferred'):break
                    failures+=1
        if not usage.sweep()['complete'] and usage.read_settings()['acquisition']=='automatic':
            due=min(due,time.time()+delay)
        recovery_due=max(time.time()+min(delay,60),float(previous.get('next_retry_epoch') or 0)) if usage.sweep()['complete'] else None
        while not STOP.is_set():
            scheduler.status(MAINTENANCE,{'full_failures':failures,'state':'idle','history':history,'next_due_epoch':due,'next_retry_epoch':recovery_due,'next_delay_seconds':max(0,round(due-time.time()))})
            trigger=wait_due(due,recovery_due)
            if not trigger:break
            if trigger=='recovery' and usage.sweep()['complete']:trigger='retry'
            entry={'started':scheduler.timestamp(),'trigger':trigger}
            scheduler.status(MAINTENANCE,{'full_failures':failures,'state':'running','current':entry,'history':history,'next_due_epoch':due,'next_retry_epoch':recovery_due})
            label='Full maintenance retry' if failures and trigger=='scheduled' else trigger.capitalize()+' maintenance'
            message('MAINTENANCE',label+' started')
            farm_maintenance.record(entry)
            with farm_maintenance.children(entry):
                code=recovery_only() if trigger=='recovery' else retry_only() if trigger=='retry' else maintenance()
            entry.update(finished=scheduler.timestamp(),exit_code=code,result='interrupted' if STOP.is_set() else 'pass_finished' if code==0 else 'deferred' if code in (74,75) else 'failed')
            farm_maintenance.record(entry)
            history=(history+[entry])[-100:]
            if trigger not in ('recovery','retry'):
                failures=0 if code==0 else failures+1
                delay=interval if code==0 else min(interval,retry*2**min(failures-1,8));due=time.time()+delay
            else:delay=max(0,round(due-time.time()))
            # Time-window continuation is separate from the daily timer.
            if recovery_continuation():
                recovery_due=time.time()+(retry if code or usage.sweep()['stop']=='maintenance_error' else 60)
            elif usage.sweep()['complete']:
                # Ordinary maintenance never resets the independent retry timer.
                if trigger=='retry':
                    recovery_due=time.time()+(retry if code else 60 if usage.sweep()['stop'] in ('window','limit','maintenance_limit') else next_retry_delay())
                elif recovery_due is None or trigger=='recovery':
                    recovery_due=time.time()+60
            else:recovery_due=None
            scheduler.status(MAINTENANCE,{'full_failures':failures,'state':'stopped' if STOP.is_set() else 'idle','history':history,'next_due_epoch':due,'next_retry_epoch':recovery_due,'next_delay_seconds':delay})
            report_record('MAINTENANCE',{'event':'maintenance',**entry,'next_delay_seconds':delay})
            if not code and trigger in ('scheduled','manual') and not STOP.is_set():
                from tools import storage_panel
                try:
                    removed=storage_panel.expire_devices()
                    if removed:message('MAINTENANCE',f'Removed {removed} inactive device files')
                except (OSError,ValueError,TypeError,KeyError,RuntimeError):
                    message('MAINTENANCE','Device cleanup deferred','WARNING')
        return 0

class _WorkerSupervisor:
    def __init__(self): self.children={}
    def spawn(self,name,*args):
        if STOP.is_set(): raise RuntimeError('shutdown in progress')
        p=subprocess.Popen(child_command(*args),start_new_session=True)
        self.children[name]=p
        message('SUPERVISOR',f'{name.capitalize()} worker started')
        return p
    def check(self):
        for name,p in self.children.items():
            if p.poll() is not None: raise RuntimeError(f'worker exited: {name} ({p.returncode})')
    def publish(self,ready,mode):
        scheduler.status(STATE,{'ready':ready,'mode':mode,'pid':os.getpid(),'workers':{name:p.pid for name,p in self.children.items()}})
    def stop(self):
        for p in self.children.values():
            if p.poll() is None:
                try: os.killpg(p.pid,signal.SIGTERM)
                except ProcessLookupError: pass
        deadline=time.monotonic()+55
        while any(p.poll() is None for p in self.children.values()) and time.monotonic()<deadline: time.sleep(.1)
        for p in self.children.values():
            if p.poll() is None:
                try: os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError: pass
            p.wait()

class Supervisor(_WorkerSupervisor):
    def start_dashboard(self):
        ready=Path('/control/vault-ready.json')
        ready.unlink(missing_ok=True)
        p=self.spawn('vault','dashboard_worker.py')
        deadline=time.monotonic()+45
        while not STOP.is_set():
            self.check()
            try:
                if json.loads(ready.read_text())['pid']==p.pid:return
            except (OSError,ValueError,KeyError):pass
            if time.monotonic()>deadline:raise RuntimeError('dashboard readiness timeout')
            STOP.wait(.25)


def health():
    try:
        state=json.loads(STATE.read_text()); ready=json.loads(READY.read_text())
        if not state['ready'] or ready['pid']!=state['workers']['hosting']: return 1
        for pid in [state['pid'],*state['workers'].values()]:
            os.kill(pid,0)
            if Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()[0]=='Z': return 1
        return 0
    except (OSError,ValueError,KeyError,TypeError): return 1

def supervise():
    mode,_,_,_=settings(); os.umask(0o077)
    for p in VOLUMES:
        if p.is_symlink() or not p.is_dir() or not os.access(p,os.W_OK|os.X_OK): raise RuntimeError('missing/unwritable volume '+str(p))
    # Hold the exclusive supervisor lock for the lifetime of the service.
    with exclusive(Path('/control/.unified.lock')):
        require_current_state()
        s=Supervisor(); STATE.unlink(missing_ok=True); READY.unlink(missing_ok=True)
        try:
            s.publish(False,mode)
            usage.resume_devices(data_farm.BASE, int(time.time()))
            data_farm.start()
            from download import LOG_CHECK_INTERVAL, log_retention_check
            next_log_check=log_retention_check()
            require('external_tls.py','cert')
            s.start_dashboard()
            if not indexes_present():
                if mode=='offline': raise RuntimeError('offline mode requires an existing resource inventory')
                # A direct Compose launch can bypass the interactive host launcher.
                import vault
                if not vault.configured():
                    message('SUPERVISOR','Waiting for razer dashboard password before initial downloads')
                    while not vault.configured():
                        if STOP.wait(1):return 0
                        s.check()
                vault.settings()
                with review_scope(bootstrap=True):require('download.py')
            require('service.py','audit','--console-report')
            if STOP.is_set(): return 0
            s.spawn('renewal','external_tls.py','renew')
            if mode!='offline':
                s.spawn('recovery','recovery.py')
                deadline=time.monotonic()+90
                while not STOP.is_set():
                    s.check()
                    try:
                        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
                            probe.settimeout(1);probe.connect('/recovery/worker.sock')
                        break
                    except OSError: pass
                    if time.monotonic()>deadline: raise RuntimeError('recovery readiness timeout')
                    STOP.wait(.25)
                if STOP.is_set(): return 0
            s.spawn('hosting','hosting.py')
            deadline=time.monotonic()+90
            while not STOP.is_set():
                s.check()
                try:
                    if json.loads(READY.read_text())['pid']==s.children['hosting'].pid: break
                except (OSError,ValueError,KeyError): pass
                if time.monotonic()>deadline: raise RuntimeError('hosting readiness timeout')
                STOP.wait(.25)
            if STOP.is_set(): return 0
            if mode!='offline': s.spawn('maintenance','service.py','schedule')
            s.publish(True,mode); message('SUPERVISOR','READY | Unified hosting and workers started')
            next_log_refresh=time.monotonic()+LOG_CHECK_INTERVAL
            while not STOP.wait(.5):
                s.check()
                if time.time()>=next_log_check or time.monotonic()>=next_log_refresh:
                    next_log_check=log_retention_check()
                    next_log_refresh=time.monotonic()+LOG_CHECK_INTERVAL
            return 0
        finally:
            s.publish(False,mode); s.stop(); READY.unlink(missing_ok=True)
            data_farm.export(stopping=True)

def status_report():
    return {'supervisor':read_state(STATE),'maintenance':read_state(MAINTENANCE),'queued':REQUEST.exists()}

def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=('serve','audit','health','schedule','status','maintenance'),default='serve',nargs='?');p.add_argument('--console-report',action='store_true');args=p.parse_args()
    for sig in (signal.SIGTERM,signal.SIGINT): signal.signal(sig,lambda *_:STOP.set())
    if args.action=='health': return health()
    if args.action=='maintenance': return request_maintenance()
    if args.action=='status':
        print(json.dumps(status_report(),indent=2));return health()
    if args.action=='audit': audit(console_report=args.console_report);return 0
    if args.action=='schedule': return schedule_maintenance()
    return supervise()
if __name__=='__main__':
    try: sys.exit(main())
    except Exception as exc:
        message('SUPERVISOR',type(exc).__name__+' | '+str(exc),'ERROR');sys.exit(1)
