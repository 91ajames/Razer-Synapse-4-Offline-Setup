"""Host storage operations: preflight, atomic backup publication, verification and restore."""
import json, os, re, shutil, sys, time, uuid
import host as m

NAME=m.NAME
RESERVE=2*1024**3

def archive_helper(c,role,action,**kw):
    # Explicit unique name permits targeted cleanup after a failed stream.
    token=uuid.uuid4().hex;name=m.PROJECT+'-backup-'+token
    try:return m.helper(c,[role],['--name',name,'--label','org.razer.mirror.backup='+token,'--entrypoint','python'],'-B','volume_archive.py',action,'--root',m.ROLES[role],**kw)
    finally:
        d=m.inspect(name)
        if d and (d.get('Config',{}).get('Labels') or {}).get('org.razer.mirror.backup')==token:m.call('rm','-f',d['Id'])

def free_parent(dest):
    p=dest.parent
    while not p.exists():p=p.parent
    m.require(p.is_dir(),'backup parent is not a directory');return shutil.disk_usage(p).free

def preflight(c,dest,display=True):
    m.require(not dest.exists() and not dest.is_symlink(),'backup destination already exists')
    sizes={role:int(archive_helper(c,role,'estimate',capture=True).stdout.strip()) for role in m.ROLES}
    required=sum(sizes.values())+RESERVE;free=free_parent(dest)
    result={'archive_bytes':sum(sizes.values()),'reserve_bytes':RESERVE,'required_bytes':required,'available_bytes':free,'sufficient':free>=required,'volumes':sizes}
    if display:print(json.dumps(result,indent=2),flush=True)
    m.require(result['sufficient'],'insufficient destination space; backup not started');return result

def export_archives(c,dest):
    # No final backup path is published until all streams and hashes complete.
    dest.parent.mkdir(parents=True,exist_ok=True);stage=dest.parent/('.'+dest.name+'.incomplete-'+uuid.uuid4().hex[:12]);stage.mkdir(mode=0o700)
    try:
        for i,role in enumerate(m.ROLES,1):
            m.quiet(c);print(f'Backup {i}/{len(m.ROLES)}: {role}',flush=True)
            fd=os.open(stage/(role+'.tar'),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as f:archive_helper(c,role,'backup',stdout=f);f.flush();os.fsync(f.fileno())
        m.quiet(c);m.write_new(stage/'SHA256.txt',''.join(f'{m.digest(stage/(r+".tar"))}  {r}.tar\n' for r in m.ROLES));(stage/'SHA256.txt').chmod(0o600)
        m.require(not dest.exists(),'destination appeared during backup');stage.rename(dest);print('Backup complete. Private keys and feedback may be included; protect this directory.')
    except BaseException:
        print('INCOMPLETE backup retained at '+str(stage)+'; do not restore it.',file=sys.stderr,flush=True);raise

def backup(c,dest):
    m.assert_prepared();d=m.inspect(NAME);running=bool(d and d['State']['Running'])
    if running:m.active(c);m.require(m.users(c)=={d['Id']},'unexpected volume users');m.idle(NAME)
    else:m.quiet(c)
    preflight(c,dest) # before any interruption
    stopped=False
    try:
        if running:
            m.idle(NAME);m.require(m.users(c)=={d['Id']},'unexpected volume users');m.call('stop','-t','90',d['Id']);stopped=True
        m.quiet(c);preflight(c,dest);snap=m.snapshot(c,'Backup_'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime()));preflight(c,dest,False);export_archives(c,dest);print('Quiescent backup integrity evidence: '+str(snap))
    finally:
        if stopped:
            m.quiet(c);m.call('start',d['Id']);m.wait_ready();print('Original running service resumed.')

def storage():
    print('READ-ONLY storage audit; no objects removed.',flush=True)
    m.call('system','df')
    m.call('ps','-a','--filter','name='+m.NAME,'--format','table {{.Names}}\t{{.Image}}\t{{.Status}}')
    m.call('image','ls','--filter','reference='+m.PROJECT+':*','--format','table {{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}')
    m.call('volume','ls','--filter','name='+m.PROJECT,'--format','table {{.Name}}\t{{.Driver}}')

def backup_verify(path):
    m.require(path.is_dir() and '.incomplete-' not in path.name,'completed backup required')
    manifest=path/'SHA256.txt'
    m.require(manifest.is_file() and not manifest.is_symlink(),'missing or unsafe backup manifest')
    expected={r+'.tar' for r in m.ROLES};rows={}
    for line in manifest.read_text().splitlines():
        h,sep,n=line.partition('  ')
        m.require(sep and re.fullmatch(r'[a-f0-9]{64}',h) and n in expected,'invalid backup manifest entry')
        m.require(n not in rows,'duplicate archive');rows[n]=h
    m.require(set(rows)==expected,'backup manifest incomplete')
    for n,h in rows.items():
        p=path/n;m.require(p.is_file() and not p.is_symlink() and m.digest(p)==h,'backup digest mismatch: '+n);print(n+': OK')
    print('PASS: all nine archive hashes; restore still requires validation.')

def restore(c,src):
    m.assert_prepared();m.require(m.inspect(NAME) is None,'restore requires separate fresh deployment')
    m.require(not any(m.volume_exists(m.vol(c,r)) for r in m.ROLES),'restore target volumes must not exist')
    # All restore callers must pass the same checks before creating volumes.
    backup_verify(src)
    created=[]
    try:
        for role in m.ROLES:
            name=m.vol(c,role);m.call('volume','create',name);created.append(name)
            with (src/(role+'.tar')).open('rb') as f:m.helper(c,[role],['-i','--entrypoint','python'],'-B','volume_archive.py','restore','--root',m.ROLES[role],ro=False,stdin=f)
        # Independently stream each input TAR into a read-only helper after extraction.
        # Compare every regular file and directory, including non-resource volumes.
        for role in m.ROLES:
            m.quiet(c)
            with (src/(role+'.tar')).open('rb') as f:
                result=m.helper(c,[role],['-i','--entrypoint','python'],'-B','volume_archive.py','verify','--root',m.ROLES[role],stdin=f,capture=True)
            counts=json.loads(result.stdout)
            m.require(set(counts)=={'files','directories','bytes'} and all(type(v) is int and v>=0 for v in counts.values()),'invalid restore verification result')
            print(f"PASS: restored {role}: {counts['files']} files, {counts['directories']} directories, {counts['bytes']} bytes")
        # Refuse incompatible state layouts without rewriting restored files.
        m.quiet(c)
        m.helper(c,('control','discovery'),['--entrypoint','python'],'-B','-c',
                 'from operation import require_current_state; require_current_state()',ro=True)
        m.snapshot(c,'Restored');m.write_new(m.STATE/'restored','verified\n')
    except BaseException:
        for name in created:m.call('volume','rm',name,check=False)
        raise
    print('PASS: all nine restored volume trees matched the backup. Compare Restored integrity evidence with the original backup snapshot before running up.')
