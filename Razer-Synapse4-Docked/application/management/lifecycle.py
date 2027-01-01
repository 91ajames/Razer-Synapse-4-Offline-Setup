"""Host-only compatible-source upgrades. Never copy runtime state or delete volumes."""
import json, os, re, shutil, subprocess, sys, tempfile, uuid
from pathlib import Path
import host as core
from log_display import suite_label
from source_layout import (DEVICE_TOOLS, ROOT_FILES, CANONICAL_REQUIRED, VALIDATION_REQUIRED,
                           DEVICE_CATALOG_FILES, TOOLS_REQUIRED, CURRENT_REQUIRED,
                           GROUPED_FILES, CURRENT_APPLICATION, BRIDGE_APPLICATION, PREVIOUS_APPLICATION, relocation_set)

CANONICAL=core.IMAGE
CANDIDATE=CANONICAL+'-candidate'
PREVIOUS=CANONICAL+'-previous-'
def previous_tag(txid):return PREVIOUS+txid

def recorded_tag(m,rec):
    candidate=record_dir(m)/rec['transaction']/'candidate'
    manifest(candidate)
    core.require(core.digest(candidate/'SOURCE_SHA256.txt')==rec['new_manifest'],'recorded candidate manifest changed')
    return previous_tag(rec['transaction'])

def checked_container(d,c,images):
    core.require(d['Config']['Image']==core.IMAGE and d['Image'] in images,'unexpected container image')
    core.check_config(d,c)
    import deployment
    core.require(deployment.owned(d,c),'unexpected Compose ownership')
    core.require(all(x['Type']=='volume' or (x['Type']=='tmpfs' and x['Destination']=='/tmp') for x in d['Mounts']),'unexpected mount')

def atomic(p,body,mode=0o600):
    p.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.'+p.name+'-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode);f.write(body);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:Path(tmp).unlink(missing_ok=True)

def manifest(root):
    rows={};mf=root/'SOURCE_SHA256.txt'
    core.require(mf.is_file() and not mf.is_symlink(),'source manifest missing')
    for line in mf.read_text().splitlines():
        h,n=line.split('  ',1);p=Path(n)
        core.require(re.fullmatch('[a-f0-9]{64}',h) and n==p.as_posix() and not p.is_absolute() and '..' not in p.parts and n not in rows,'invalid source manifest')
        core.require(n in ROOT_FILES or (len(p.parts)>1 and p.parts[0] in ('docs','application','validation','tools') and not any(x.startswith('.') for x in p.parts)),'non-source path in manifest')
        if p.parts[0]=='application':
            core.require((len(p.parts)==2 and (p.suffix in ('.py','.json') or p.name=='mirror')) or n in CURRENT_APPLICATION,'non-source application path')
        if p.parts[0]=='tools':
            core.require(len(p.parts)==2 and re.fullmatch(r'[a-z][a-z0-9_]*\.py|__init__\.py',p.name),'non-source tools path')
        if p.parts[0]=='validation':
            core.require(len(p.parts)==2 and p.suffix=='.py' and re.fullmatch(r'[a-z][a-z0-9_]*\.py|__init__\.py',p.name),'non-source validation path')
        q=root/p;core.require(q.is_file() and not q.is_symlink() and all(not a.is_symlink() for a in q.parents if a!=root and root in a.parents),'unsafe source path: '+n)
        core.require(core.digest(q)==h,'source mismatch: '+n);rows[n]=h
    core.require({'Dockerfile','compose.yaml','.dockerignore','razerctl','razerctl.py'}<=set(rows),'incomplete source manifest')
    if DEVICE_TOOLS.intersection(rows):
        core.require(DEVICE_TOOLS<=set(rows),'incomplete device reference tools')
    if GROUPED_FILES.intersection(rows):
        application={n for n in rows if n.startswith('application/')}
        core.require(application in (CURRENT_APPLICATION,BRIDGE_APPLICATION) or (application==PREVIOUS_APPLICATION and rows['compose.yaml'] in SHARED_HTTPS),'incomplete or mixed application layout')
    else:
        core.require(CANONICAL_REQUIRED<=set(rows),'incomplete application layout')
        core.require(not (DEVICE_CATALOG_FILES & set(rows)) or DEVICE_CATALOG_FILES <= set(rows),'incomplete device catalog layout')
    core.require(VALIDATION_REQUIRED<=set(rows),'incomplete validation layout')
    if any(n.startswith('tools/') for n in rows):
        core.require(TOOLS_REQUIRED<=set(rows),'incomplete tools layout')
    return rows

def copy_source(src,dst):
    rows=manifest(src);dst.mkdir(parents=True,exist_ok=False)
    for n in rows:
        p=dst/n;p.parent.mkdir(parents=True,exist_ok=True)
        # Fresh timestamps prevent stale Docker build-context metadata.
        shutil.copy(src/n,p)
    shutil.copy(src/'SOURCE_SHA256.txt',dst/'SOURCE_SHA256.txt');manifest(dst)


def destination(root,n):
    p=Path(n)
    core.require(n==p.as_posix() and not p.is_absolute() and '..' not in p.parts,'unsafe destination path: '+n)
    q=root/p
    core.require(not root.is_symlink() and not q.is_symlink() and all(not a.is_symlink() and (not a.exists() or a.is_dir()) for a in q.parents if a!=root and root in a.parents),'unsafe destination path: '+n)
    core.require(not q.exists() or q.is_file(),'non-file destination: '+n)
    return q

# Only this reviewed pair changes published ports. Both sides retain the
# service, image, resource listeners and all nine named volume mappings.
SHARED_HTTPS = ('77819737bf8f2f376dd2dcde549bc13802da663bcab216e382c055b316fcfd48',
                'c82008b0dce997d2e38d35a03ea5979d11f6178ef47aa534d7ac5d3aabc84716')

SITE_COMPOSE='8187d3fe4c59c4726e5f5eeaf7d5d755fecbfc180458d1e10176fd60781cd0b7'

def compatible_compose(oldrows,newrows):
    pair=oldrows['compose.yaml'],newrows['compose.yaml']
    return pair[0]==pair[1] or pair==SHARED_HTTPS or (pair[0] in SHARED_HTTPS and pair[1]==SITE_COMPOSE)

def source_delta(root,source,oldrows=None,newrows=None,*,approved_removals=()):
    """Check a trusted candidate against the exact current managed source set. No writes."""
    if oldrows is None:oldrows=manifest(root)
    if newrows is None:newrows=manifest(source)
    removed=set(oldrows)-set(newrows);added=set(newrows)-set(oldrows)
    core.require(compatible_compose(oldrows,newrows),'Compose contract changed; separate deployment required')
    core.require(removed==set(approved_removals),'upgrade cannot remove managed source paths: '+', '.join(sorted(removed)))
    for n in sorted(added):
        q=destination(root,n);core.require(not q.exists(),'unmanaged source destination: '+n)
    return {'added':sorted(added),'removed':sorted(removed),'changed':sorted(n for n in set(oldrows)&set(newrows) if oldrows[n]!=newrows[n])}

def preflight_install(rows,dst,prior,remove,restoring=False):
    core.require(set(remove)==set(prior)-set(rows),'invalid removal set')
    destination(dst,'SOURCE_SHA256.txt')
    for n in sorted(set(rows)|set(prior)):
        q=destination(dst,n)
        if not q.exists():
            core.require(restoring or n not in prior,'managed source missing: '+n)
            continue
        allowed={prior[n]} if n in prior else set()
        if restoring and n in rows:allowed.add(rows[n])
        core.require(bool(allowed),'unmanaged source destination: '+n)
        core.require(core.digest(q) in allowed,'managed source changed: '+n)

def install_source(src,dst,remove=(),*,prior=None,restoring=False,approved_removals=()):
    rows=manifest(src)
    if prior is None:prior=manifest(dst)
    core.require(restoring or set(remove)==set(approved_removals),'upgrade cannot remove managed source paths')
    preflight_install(rows,dst,prior,remove,restoring)
    for n in rows:
        p=src/n;atomic(dst/n,p.read_bytes(),0o755 if n in ('razerctl','application/mirror') else 0o644)
    for n in sorted(remove):
        q=destination(dst,n)
        if q.exists():
            core.require(core.digest(q)==prior[n],'managed source changed before removal: '+n);q.unlink()
    # Remove only empty ancestors of removed managed files.
    parents={q for n in remove for q in (dst/n).parents if q!=dst and dst in q.parents}
    for q in sorted(parents,key=lambda p:len(p.parts),reverse=True):
        if q.is_dir() and not q.is_symlink() and not any(q.iterdir()):q.rmdir()
    atomic(dst/'SOURCE_SHA256.txt',(src/'SOURCE_SHA256.txt').read_bytes(),0o644);manifest(dst)

def image(tag,missing=False):
    p=core.call('image','inspect','--format','{{.Id}}',tag,capture=True,check=False,stderr=subprocess.DEVNULL)
    if p.returncode:
        if missing:return None
        raise RuntimeError('image unavailable: '+tag)
    ident=p.stdout.strip();core.require(re.fullmatch('sha256:[a-f0-9]{64}',ident),'invalid Docker image ID');return ident

def image_sources(rows):
    """Map the canonical Dockerfile's COPY destinations to verified source hashes."""
    expected={}
    for name,digest in rows.items():
        if name=='application/mirror':path='/usr/local/bin/razer'
        elif name in GROUPED_FILES:path='/app/'+Path(name).name
        elif name.startswith('application/'):path='/app/'+name.removeprefix('application/')
        elif name.startswith(('validation/','tools/')):path='/app/'+name
        else:continue
        core.require(path not in expected,'duplicate image source destination')
        expected[path]=digest
    core.require(expected and '/app/service.py' in expected,'canonical image source layout required')
    return expected


def image_source_mismatches(ident,expected):
    # Verify immutable image contents without volumes, networking or app imports.
    script="""import hashlib,json,sys
from pathlib import Path
out={}
for name in json.loads(sys.argv[1]):
    p=Path(name)
    try:
        with p.open('rb') as f: out[name]=hashlib.file_digest(f,'sha256').hexdigest()
    except OSError: out[name]=None
print(json.dumps(out,sort_keys=True))
"""
    result=core.call('run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','-e','MIRROR_ATOMIC_LOGGING=0','--entrypoint','python',ident,'-S','-B','-c',script,json.dumps(sorted(expected)),capture=True)
    actual=json.loads(result.stdout)
    core.require(isinstance(actual,dict) and set(actual)==set(expected),'invalid image source checksum report')
    return sorted(name for name in expected if actual[name]!=expected[name])


def build(source,tag,suites,log):
    rows=manifest(source);core.require(tag!=CANONICAL,'candidate must not be canonical')
    core.require(CURRENT_REQUIRED<=set(rows),'incomplete current release layout: '+', '.join(sorted(CURRENT_REQUIRED-set(rows))))
    expected=image_sources(rows)
    log.parent.mkdir(parents=True,exist_ok=True)
    with log.open('wb') as f:
        with tempfile.TemporaryDirectory(prefix='razer-build-',dir='/tmp') as folder:
            context=Path(folder)/'source'
            root=core.ROOT.resolve();core.require(root not in context.parents and root!=context,'build context must be outside active installation')
            copy_source(source,context)
            core.require(manifest(context)==rows,'build context source mismatch')
            for attempt in range(2):
                env=dict(os.environ)
                env.setdefault('BUILDKIT_PROGRESS','quiet')
                core.call('build',*(['--no-cache'] if attempt else []),'-t',tag,'.',cwd=context,env=env)
                ident=image(tag)
                mismatches=image_source_mismatches(ident,expected)
                core.require(manifest(context)==rows and manifest(source)==rows,'source changed during image build')
                if not mismatches:
                    line='PASS: '+str(len(expected))+' image source checksums verified.'
                    print(line,flush=True);f.write((line+'\n').encode());f.flush();break
                line='Image source checksum mismatch: '+', '.join(mismatches)
                print(line,flush=True);f.write((line+'\n').encode());f.flush()
                core.require(attempt==0,'candidate image source mismatch after uncached rebuild')
                print('Retrying candidate build without cache.',flush=True)
        for i,suite in enumerate(suites,1):
            print(f'Regression suite {i}/{len(suites)}: {suite_label(suite)}',flush=True)
            f.write(('Suite '+str(i)+': '+', '.join(suite)+'\n').encode()); f.flush()
            try:
                core.call('run','--rm','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges:true','-e','MIRROR_ATOMIC_LOGGING=0','--entrypoint','python',ident,'-B','-m','unittest',*suite,'-v',stdout=f,stderr=subprocess.STDOUT)
            except subprocess.CalledProcessError:
                f.flush()
                print(f'Test log: {log}',file=sys.stderr)
                with log.open('rb') as saved:
                    saved.seek(max(0,f.tell()-32768))
                    failures=[line for line in saved.read().decode('utf-8','replace').splitlines()
                              if line.startswith(('FAIL: ','ERROR: ','AssertionError: ','FAILED ('))]
                for line in failures[-12:]:print(line[:360],file=sys.stderr)
                raise
    mounts=[a for p in core.ROLES.values() for a in ('-v',p)]
    core.call('run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',*mounts,'--entrypoint','python',ident,'-B','-c','import os,pwd,service,vault,lifecycle; assert pwd.getpwuid(os.getuid()).pw_name=="razer"; assert all(os.access(p,os.W_OK|os.X_OK) for p in service.VOLUMES); print("PASS: fresh volume permissions and non-root imports")')
    core.call('run','--rm','--network','none','--read-only','--cap-drop','ALL','--entrypoint','razer',ident,'help')
    core.require(image(tag)==ident,'candidate image changed during validation')
    return ident

def vault_ready(c):
    # Read credentials only inside a network-disabled, read-only helper. Never print them.
    core.call('run','--rm','--network','none','--read-only','--cap-drop','ALL','-v',core.vol(c,'feedback')+':/feedback:ro','--entrypoint','python',core.IMAGE,'-B','-c','import vault; vault.settings()')

def launch(m,c):
    # Force recreation even if image configuration hashes match.
    import deployment
    m.compose(c,'config','-q');m.compose(c,'up','-d','--no-build','--force-recreate')
    core.wait_ready()
    current=m.active(c)
    deployment.check_running(current,deployment.settings(c))
    return current

def record_dir(m):return m.STATE/'Lifecycle'

def record(path):
    core.require(path.is_file() and not path.is_symlink() and path.stat().st_size<=16384,'invalid rollback record')
    rec=json.loads(path.read_text())
    core.require(set(rec)=={'schema','transaction','previous','candidate','config_sha256','old_manifest','new_manifest','state'} and rec.get('schema')==1 and re.fullmatch('[a-f0-9]{32}',rec.get('transaction','')) and all(re.fullmatch('sha256:[a-f0-9]{64}',rec.get(k,'')) for k in ('previous','candidate')),'invalid rollback record')
    return rec

def read_record(m):
    rec=record(record_dir(m)/'current.json')
    return rec,record_dir(m)/rec['transaction']

def prior_record(m,rec):
    path=record_dir(m)/rec['transaction']/'prior.json'
    if not path.exists() and not path.is_symlink():return None
    prior=record(path)
    core.require(prior['state']=='active' and prior['candidate']==rec['previous']
                 and prior['new_manifest']==rec['old_manifest']
                 and prior['config_sha256']==rec['config_sha256']
                 and prior['transaction']!=rec['transaction'],'noncontiguous rollback history')
    return prior

def rollback_chain(m,rec):
    rows=[rec];seen={rec['transaction']}
    while (prior:=prior_record(m,rows[-1])) is not None:
        core.require(prior['transaction'] not in seen and len(rows)<512,'invalid rollback history')
        rows.append(prior);seen.add(prior['transaction'])
    return rows

def retain_two(m,rec):
    """Retire linked predecessors beyond two, oldest first; preserve evidence."""
    chain=rollback_chain(m,rec)
    for i in range(len(chain)-1,1,-1):
        older=chain[i]
        tag=recorded_tag(m,older)
        old=record_dir(m)/older['transaction']/'previous'
        manifest(old)
        core.require(core.digest(old/'SOURCE_SHA256.txt')==older['old_manifest'],'recorded previous manifest changed')
        link=record_dir(m)/chain[i-1]['transaction']/'prior.json'
        core.require(not link.is_symlink(),'unsafe rollback link')
        ident=image(tag,missing=True)
        if ident!=older['previous']:
            raise RuntimeError('older rollback tag missing or changed; retention deferred')
        result=core.call('image','rm',tag,check=False,capture=True)
        if result.returncode:
            print('NOTICE: older rollback image tag retained by Docker; no forced removal.',file=sys.stderr)
            break
        link.unlink()

def retention_report(m):
    """Read-only inventory of linked rollback images; leave unlinked tags alone."""
    path=record_dir(m)/'current.json'
    if not path.exists():return
    try:
        rec=record(path)
        if rec['state']!='active':
            print('Rollback chain: no active completed transaction; historical tags unchanged.');return
        for i,row in enumerate(rollback_chain(m,rec)):
            tag=recorded_tag(m,row)
            status='verified tag' if image(tag,missing=True)==row['previous'] else 'missing or changed tag'
            print(f"Rollback predecessor {i+1}: {tag} | {status}" + (' | retirement deferred' if i>=2 else ' | retained'))
        print('Other historical image tags are not linked to this active chain; no automatic removal.')
    except (OSError,RuntimeError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        print('Rollback chain could not be verified; no images removed.')

def rollback(m,c,failed=False):
    rec,txn=read_record(m)
    core.require(rec['state'] in ('prepared','active'),'no active rollback transaction');old=txn/'previous';new=txn/'candidate';oldrows=manifest(old);newrows=manifest(new)
    core.require(compatible_compose(oldrows,newrows),'incompatible Compose transaction; use its matching manager')
    import deployment
    deployment.compatible_site(deployment.settings(c),oldrows)
    if oldrows['compose.yaml'] in SHARED_HTTPS:
        core.require(not deployment.settings(c).get('MIRROR_BIND_IP'),
                     'The previous build only supports all interfaces. Review your firewall and port assignments before using network --bind-ip all.')
    prior=prior_record(m,rec)
    core.require(rec['config_sha256']==core.digest(m.CFG) and (txn/'env.original').read_bytes()==m.CFG.read_bytes(),'configuration changed; rollback refused')
    core.require(core.digest(old/'SOURCE_SHA256.txt')==rec['old_manifest'] and core.digest(new/'SOURCE_SHA256.txt')==rec['new_manifest'],'recorded source snapshot changed')
    core.require(image(recorded_tag(m,rec))==rec['previous'],'previous image missing or changed')
    root=m.ROOT.resolve();remove=set(newrows)-set(oldrows)
    live_manifest=destination(root,'SOURCE_SHA256.txt')
    core.require(live_manifest.is_file() and core.digest(live_manifest) in (rec['old_manifest'],rec['new_manifest']),'active source manifest changed; rollback refused')
    if rec['state']=='active' and not failed:
        core.require(core.digest(live_manifest)==rec['new_manifest'] and manifest(root)==newrows,'active source changed; rollback refused')
    preflight_install(oldrows,root,newrows,remove,restoring=True)
    # Validate container ownership before any stop or source replacement.
    d=core.inspect(core.NAME)
    if d:
        checked_container(d,c,(rec['previous'],rec['candidate']))
        if d['State']['Running']:
            core.require(core.users(c)=={d['Id']},'unexpected volume users')
            if not failed:core.idle(core.NAME)
            core.call('stop','-t','90',d['Id'])
    core.quiet(c)
    install_source(old,root,remove,prior=newrows,restoring=True)
    core.call('tag',rec['previous'],core.IMAGE)
    atomic(m.STATE/'prepared',(rec['previous']+'\n').encode())
    launch(m,c)
    atomic(record_dir(m)/'current.json',json.dumps(prior or {**rec,'state':'rolled_back'},indent=2).encode())

    print('PASS: recorded previous image and source restored; shared volume changes are not reverted.')

def upgrade(m,c,source,suites,*,approved_removals=()):
    import deployment
    core.assert_prepared();d=m.active(c);core.idle(core.NAME,wait=900)
    site=deployment.settings(c)
    deployment.compatible_site(site,manifest(source))
    if deployment.custom(site):
        deployment.ensure_network(site)
        deployment.check_running(d,site)

    source=source.resolve();root=m.ROOT.resolve()
    core.require(source!=root and root not in source.parents,'stage source outside active installation')
    oldrows=manifest(root);newrows=manifest(source)
    approved_removals=frozenset(approved_removals)|relocation_set(oldrows,newrows)
    delta=source_delta(root,source,oldrows,newrows,approved_removals=approved_removals)
    txid=uuid.uuid4().hex;txn=record_dir(m)/txid;txn.mkdir(parents=True,mode=0o700)
    copy_source(root,txn/'previous');copy_source(source,txn/'candidate');atomic(txn/'env.original',m.CFG.read_bytes())
    candidate=build(txn/'candidate',CANDIDATE,suites,txn/'Unit_Tests.log')
    core.require(core.digest(root/'SOURCE_SHA256.txt')==core.digest(txn/'previous'/'SOURCE_SHA256.txt') and manifest(root)==oldrows,'active source changed while preparing')
    core.require(source_delta(root,txn/'candidate',oldrows,manifest(txn/'candidate'),approved_removals=approved_removals)==delta,'candidate source changed while preparing')
    core.require(manifest(txn/'candidate')==newrows,'candidate source changed while preparing')
    # Refuse concurrent changes to the running deployment.
    core.idle(core.NAME,wait=900)
    core.assert_prepared();current=m.active(c);core.require(current['Id']==d['Id'] and current['Image']==d['Image'] and m.CFG.read_bytes()==(txn/'env.original').read_bytes(),'production changed while preparing');core.idle(core.NAME)
    core.require(site==deployment.settings(c),'Network settings changed while preparing')
    if deployment.lan.IP in site:deployment.ensure_network(site)
    # Documentation is excluded from the build context; only those exact kinds
    # of changes may legitimately produce the same image identity.
    documentation_only=(not delta['added'] and not delta['removed'] and bool(delta['changed'])
                        and all(n in ('README.md',) or (n.startswith('docs/') and n.endswith('.md')) for n in delta['changed']))
    core.require(candidate!=d['Image'] or documentation_only,'candidate equals current image')
    if c['MIRROR_FEEDBACK_ENABLED']=='1':vault_ready(c)
    old_record=record_dir(m)/'current.json'
    if old_record.exists() or old_record.is_symlink():
        prior=record(old_record)
        core.require(prior['state']!='prepared','an interrupted transaction must be recovered before a new upgrade')
        if prior['state']=='active' and prior['candidate']==d['Image'] and prior['new_manifest']==core.digest(root/'SOURCE_SHA256.txt') and prior['config_sha256']==core.digest(m.CFG):
            atomic(txn/'prior.json',json.dumps(prior,indent=2).encode())
    core.call('tag',d['Image'],previous_tag(txid))
    rec={'schema':1,'transaction':txid,'previous':d['Image'],'candidate':candidate,'config_sha256':core.digest(m.CFG),'old_manifest':core.digest(txn/'previous'/'SOURCE_SHA256.txt'),'new_manifest':core.digest(txn/'candidate'/'SOURCE_SHA256.txt'),'state':'prepared'}
    atomic(record_dir(m)/'current.json',json.dumps(rec,indent=2).encode())
    stamp=m.stamp();stopped=False
    try:
        core.call('stop','-t','90',d['Id']);stopped=True;core.quiet(c)
        before=core.snapshot(c,'Before_Upgrade_'+stamp)
        core.require(core.digest(root/'SOURCE_SHA256.txt')==rec['old_manifest'] and core.digest(txn/'candidate'/'SOURCE_SHA256.txt')==rec['new_manifest'] and manifest(txn/'candidate')==newrows,'source changed during cutover')
        install_source(txn/'candidate',root,delta['removed'],prior=oldrows,approved_removals=approved_removals);core.require(image(CANDIDATE)==candidate,'candidate image changed');core.call('tag',candidate,CANONICAL);atomic(m.STATE/'prepared',(candidate+'\n').encode())
        launch(m,c);after=core.snapshot(c,'After_Upgrade_'+stamp);core.compare(before,after)
        atomic(record_dir(m)/'current.json',json.dumps({**rec,'state':'active'},indent=2).encode())
        print('PASS: candidate active; four integrity snapshots unchanged; immediate predecessor retained.')
    except BaseException:
        if stopped:
            print('Cutover failed; attempting recorded rollback.',file=sys.stderr);rollback(m,c,failed=True)
        raise
    try:
        retain_two(m,rec)
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError):
        print('NOTICE: rollback retention deferred; existing images unchanged.',file=sys.stderr)

def password(m,c):
    m.active(c)
    core.call('exec','-it',core.NAME,'razer','dashboard','password')
