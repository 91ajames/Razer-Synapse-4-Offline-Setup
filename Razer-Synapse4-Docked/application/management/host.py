"""Host Docker operations and deployment management."""
import hashlib, json, os, re, subprocess, time
from pathlib import Path

SOURCE_DIR=Path(__file__).resolve().parent
ROOT=SOURCE_DIR.parent.parent if SOURCE_DIR.name=="management" else SOURCE_DIR.parent
PROJECT="razer-synapse4-docked"
NAME="Razer-Synapse4-Docked"
IMAGE=PROJECT+":0.20"
ROLES={'resources':'/data','external_ca':'/ca','external_tls':'/tls','feedback':'/feedback','control':'/control','refresh':'/refresh','recovery':'/recovery','graph':'/graph','discovery':'/discovery'}
DEFAULTS={
    'MIRROR_RECOVERY_MODE':'automatic',
    'MIRROR_FEEDBACK_ENABLED':'0',
    'MIRROR_DIAGNOSTICS_ENABLED':'0',
    'MIRROR_AUTO_ACTIVATE':'1',
    'MIRROR_MAINTENANCE_DELAY':'3600',
    'MIRROR_MAINTENANCE_INTERVAL':'86400',
    'MIRROR_RETRY_INTERVAL':'300',
}
KEYS=('MIRROR_VOLUME_PREFIX',*DEFAULTS)
SUITES=(('validation.certificates.ExternalTLS', 'validation.certificates.ProbeTests', 'validation.hosting.ServerDelivery', 'validation.certificates.TLS', 'validation.recovery.THXMediaRecordCompatibility', 'validation.diagnostics.RuntimeDiagnostics', 'validation.diagnostics.SummaryTests', 'validation.diagnostics.CompatibilityAuditTests', 'validation.diagnostics.UnresolvedObservations', 'validation.recovery.Serving', 'validation.recovery.RecoveryMissCache', 'validation.recovery.Worker', 'validation.recovery.RecoveryCache', 'validation.recovery.BackgroundRecovery', 'validation.recovery.RetryPolicy', 'validation.compatibility.DeviceCompatibility', 'validation.compatibility.ReleaseNavigation', 'validation.hosting.Cookies', 'validation.hosting.TLSStage', 'validation.hosting.TypedServing', 'validation.hosting.TypedWorker', 'validation.hosting.WifiLayout'), ('validation.acquisition.Operations', 'validation.acquisition.ResourceAcquisition', 'validation.acquisition.ObservedDeviceAcquisition', 'validation.acquisition.ObservedUIAcquisition', 'validation.acquisition.ReleaseNotesAcquisition', 'validation.acquisition.StaticResourceReuse', 'validation.acquisition.AssetIndex', 'validation.acquisition.ResourceHistory', 'validation.compatibility.CompatibilityTests', 'validation.compatibility.ExtendedTests', 'validation.compatibility.DynamicTests', 'validation.feedback.FeedbackTests', 'validation.discovery.Discovery', 'validation.discovery.RefreshTests', 'validation.discovery.GraphDiscovery', 'validation.discovery.Integration', 'validation.discovery.Orchestration', 'validation.discovery.StaticRevisionReview'), ('validation.runtime.SupervisorTests', 'validation.runtime.FeedbackTLS'), ('validation.runtime.Logging', 'validation.runtime.PublicLogging', 'validation.runtime.Scheduling', 'validation.runtime.Diagnostics', 'validation.runtime.CompactReportLogging', 'validation.runtime.DiagnosticPresentation', 'validation.runtime.LeanDiagnosticTests', 'validation.runtime.ConsolidatedRecoveryIntegrity', 'validation.runtime.HostingConsolidation', 'validation.runtime.BypassTests', 'validation.runtime.TLSFallbackTests', 'validation.runtime.CanonicalSummary'), ('validation.storage.Configuration', 'validation.storage.ArchiveSafety', 'validation.storage.BypassIsolation'))
STATE=ROOT/'State'; CFG=ROOT/'.env'; EVIDENCE=ROOT/'TestResults'/'Release'

def require(condition,msg):
    if not condition: raise RuntimeError(msg)

def validate(c):
    require(set(KEYS)<=set(c)<=set(KEYS)|{'MIRROR_PORTAL_PORT','TZ','MIRROR_BIND_IP','MIRROR_LAUNCH'},'unexpected or missing config key')
    if 'MIRROR_PORTAL_PORT' in c:require(bool(re.fullmatch(r'[1-9][0-9]{0,4}',c['MIRROR_PORTAL_PORT'])) and 1024<=int(c['MIRROR_PORTAL_PORT'])<=65535,'invalid portal port')
    import deployment
    deployment.validate_site({k:c[k] for k in deployment.SITE_KEYS if k in c})
    require(c.get('MIRROR_LAUNCH','compose') in ('compose','run'),'invalid launcher')
    for k in KEYS: require(isinstance(c[k],str),'invalid config type')
    require(bool(re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}',c['MIRROR_VOLUME_PREFIX'])),'invalid volume prefix')
    require(c['MIRROR_RECOVERY_MODE'] in ('automatic','offline','discovery','bypass'),'invalid mode')
    for k in ('MIRROR_FEEDBACK_ENABLED','MIRROR_DIAGNOSTICS_ENABLED','MIRROR_AUTO_ACTIVATE'): require(c[k] in ('0','1'),'invalid toggle '+k)
    for k in ('MIRROR_MAINTENANCE_DELAY','MIRROR_MAINTENANCE_INTERVAL','MIRROR_RETRY_INTERVAL'):
        require(bool(re.fullmatch(r'[0-9]{1,9}',c[k])) and int(c[k])>=(600 if k.endswith('DELAY') else 1),'invalid interval '+k)
    return c

def read_config(path=None):
    if path is None:path=CFG
    c={}
    for line in path.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith('#'): continue
        k,sep,v=line.partition('=');require(sep and k not in c,'invalid or duplicate configuration line');c[k]=v
    return validate(c)

def write_new(path, data):
    with path.open('x',encoding='utf-8') as f:f.write(data)

def call(*args, capture=False, check=True, env=None, cwd=None, **kw):
    return subprocess.run(['docker',*map(str,args)],cwd=ROOT if cwd is None else cwd,check=check,env=env,**({'stdout':subprocess.PIPE,'text':True} if capture else {}),**kw)

def log_check(tail):
    """Docker CLI demultiplexes stdout/stderr before we inspect any bytes."""
    result=call('logs','--tail',tail,NAME,check=False,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    require(result.returncode==0,'Docker could not read the container log')
    lines=result.stdout.split(b'\n')
    if lines and not lines[-1]:lines.pop()
    controls=[n for n,b in enumerate(lines,1) if re.search(rb'[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f]',b)]
    partial=[n for n,b in enumerate(lines,1) if re.search(rb'^\d{1,2} \d\d:\d\d:\d\d\b',b)]
    print('Docker log lines',len(lines),'| blank',sum(not b.strip() for b in lines))
    for name,rows in [('Control bytes',controls),('Partial dates',partial)]:
        print(name,len(rows),'| first line numbers',','.join(map(str,rows[:10])) or 'none')
    return int(bool(controls or partial))


def out(*args): return call(*args,capture=True).stdout.strip()

def inspect(name):
    p=call('inspect',name,capture=True,check=False,stderr=subprocess.DEVNULL)
    return json.loads(p.stdout)[0] if p.returncode==0 else None

def volume_exists(name): return call('volume','inspect',name,check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0

def vol(c,role): return c['MIRROR_VOLUME_PREFIX']+'_'+role

def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def assert_prepared():
    verify_sources();require((STATE/'prepared').is_file(),'run prepare first')
    require(out('image','inspect','--format','{{.Id}}',IMAGE)==(STATE/'prepared').read_text().strip(),'prepared image changed')

def users(c):
    ids=set()
    for role in ROLES:ids.update(out('ps','-q','--no-trunc','--filter','volume='+vol(c,role)).splitlines())
    return ids

def quiet(c): require(not users(c),'a running container is using the target volumes')

def wait_ready(name=None,timeout=240):
    if name is None:name=NAME
    d=inspect(name);require(d is not None,'container missing');restart=d['RestartCount'];deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        d=inspect(name);require(d and d['State']['Running'] and d['RestartCount']==restart,'container stopped or restarted during readiness')
        if call('exec',name,'python','-B','service.py','health',check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:return
        time.sleep(2)
    raise RuntimeError('readiness timed out; inspect logs')

def helper(c,roles,cmd,*args,ro=True,**kwargs):
    mounts=[]
    for role in roles:
        name=vol(c,role);require(volume_exists(name),'missing volume '+name)
        mounts+=['-v',name+':'+ROLES[role]+(':ro' if ro else '')]
    return call('run','--rm','--log-driver=none','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',*mounts,*cmd,IMAGE,*args,**kwargs)

def certificate_identity(tls=Path('/tls')):
    import external_tls as tls_policy
    ca,leaf,key=tls/'ca.crt',tls/'server.crt',tls/'server.key'
    result=subprocess.check_output(['openssl','x509','-in',str(leaf),'-noout','-ext','subjectAltName'],text=True)
    sans=sorted(x.strip() for x in result.split('\n',1)[1].replace('\n','').split(',') if x.strip())
    return {'ca':digest(ca),'leaf':digest(leaf),'sans':sans,
            'verified':tls_policy.verify_leaf(leaf,ca) and tls_policy.c.matching_pair(leaf,key)}

def snapshot(c,label):
    dest=EVIDENCE/label;dest.mkdir(parents=True,exist_ok=False)
    for filename,script in [('Resources.sha256','find /data/Resources -type f -exec sha256sum {} + | sort'),('Certificates.sha256','sha256sum /tls/ca.crt /tls/server.crt'),('Recovery.json','python -B integrity.py recovery'),('Integrity.json','python -B service.py audit'),('Certificate_Identity.json','python -B -c "import host,json; print(json.dumps(host.certificate_identity(),sort_keys=True))"')]:
        with (dest/filename).open('wb') as f:helper(c,('resources','external_tls','recovery'),['--entrypoint','bash'],'-c','set -euo pipefail; '+script,stdout=f)
    return dest

def compare(a,b):
    for name in ('Resources.sha256','Certificates.sha256','Recovery.json','Integrity.json'):
        require((a/name).read_bytes()==(b/name).read_bytes(),'integrity snapshot changed: '+name)
    return False

def idle(name,*,wait=0):
    deadline=time.monotonic()+wait
    announced=False
    while True:
        r=json.loads(out('exec',name,'python','-B','service.py','status'))
        if r['maintenance'].get('state')!='running' and not r['queued']:return
        remaining=deadline-time.monotonic()
        require(remaining>0,'maintenance running or queued')
        if not announced:
            print(f'Waiting up to {wait}s for maintenance to finish safely.',flush=True)
            announced=True
        time.sleep(min(3,remaining))

def image_id(tag):return out('image','inspect','--format','{{.Id}}',tag)

def mounts_ok(d,c):return {x.get('Name'):x['Destination'] for x in d['Mounts'] if x['Type']=='volume'}=={vol(c,k):v for k,v in ROLES.items()}

def check_config(d,c):
    require(mounts_ok(d,c),'volume mapping differs');env=dict(x.split('=',1) for x in d['Config']['Env'] if '=' in x)
    require(all(env.get(k)==v for k,v in c.items() if k not in ('MIRROR_VOLUME_PREFIX','MIRROR_BIND_IP','MIRROR_LAUNCH','TZ')),'running configuration differs from .env')

def verify_sources():
    # Verify the installed source and paths using the same reader as rollback.
    from lifecycle import manifest
    return manifest(ROOT)

def compose(c,*args,site=None):
    # All volumes are external in the canonical file. Only explicit up/restore creates them.
    import deployment
    if site is None:site=deployment.settings(c)
    if c.get('MIRROR_LAUNCH')=='run':return deployment.direct(c,site,args)
    env={**os.environ,**c,**site,'MIRROR_IMAGE':IMAGE}
    if 'MIRROR_BIND_IP' not in site:env['MIRROR_BIND_IP']=''
    # Use the installed Compose file's default, also during a rollback.
    if 'MIRROR_PORTAL_PORT' not in c:env.pop('MIRROR_PORTAL_PORT',None)
    extra=[]
    for overlay in deployment.overlays(site):
        extra.extend(['-f',ROOT/'docs'/overlay])
    command=('compose','--project-name',PROJECT,'--project-directory',ROOT,'--env-file',CFG,'-f',ROOT/'compose.yaml',*extra)
    if extra and args[0]=='config':
        result=call(*command,'config','--format','json',capture=True,env=env)
        deployment.check_compose(json.loads(result.stdout),site)
        return result
    return call(*command,*args,env=env)

def actual_config(d,c):
    check_config(d,c)
    require(all(x['Type']=='volume' or (x['Type']=='tmpfs' and x['Destination']=='/tmp') for x in d['Mounts']),'unexpected non-volume mount')
    import deployment
    require(deployment.owned(d,c),'unexpected Compose ownership')
    require(d['Image']==image_id(d['Config']['Image']),'running image tag changed')

def active(c):
    d=inspect(NAME)
    require(d and d['State']['Running'] and d['Config']['Image']==IMAGE,'expected v0.20 container not running')
    actual_config(d,c)
    require(users(c)=={d['Id']},'unexpected volume users')
    return d
