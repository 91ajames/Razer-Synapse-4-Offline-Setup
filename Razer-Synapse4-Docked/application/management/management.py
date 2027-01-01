"""Stable host command dispatcher using canonical Docker, storage and lifecycle modules."""
import argparse, datetime, json, os, subprocess, sys, tempfile
import lifecycle, deployment
import macvlan as lan
from management_display import DISPLAY_COMMANDS
from pathlib import Path
from contextlib import contextmanager
import host as core
import storage as archive

ROOT=core.ROOT; STATE=core.STATE; EVIDENCE=core.EVIDENCE; CFG=core.CFG
NAME=core.NAME; IMAGE=core.IMAGE
SUITES=(*core.SUITES, *(('validation.storage.Console', 'validation.storage.ArchiveEstimation', 'validation.storage.Backup', 'validation.storage.Client'), ('validation.discovery.Domains','validation.firmware.FirmwareTest','validation.firmware.RoutingTest'), ('validation.management.Management', 'validation.management.HumanPresentation', 'validation.management.CanonicalHost', 'validation.management.Lifecycle', 'validation.management.ApplicationLayout', 'validation.management.ValidationLayout'), ('validation.vault.Storage', 'validation.vault.PortalTests')))
CONSOLE=('status','health','maintenance','verify','catalog','coverage-list','config','url','dashboard')
req=core.require

verify_sources=core.verify_sources
compose=core.compose
actual_config=core.actual_config
active=core.active
backup_verify=archive.backup_verify

def config():
    c=core.read_config(CFG);req(c['MIRROR_VOLUME_PREFIX'].startswith(core.PROJECT),'v0.20 requires a dedicated volume prefix');return c
def stamp():return datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')

def write_config(c):
    core.write_new(CFG,''.join(f'{k}={c[k]}\n' for k in c));CFG.chmod(0o600)

def configure(a):
    req(core.inspect(NAME) is None,'existing container detected; use upgrade')
    c=core.validate({'MIRROR_VOLUME_PREFIX':a.prefix,**core.DEFAULTS,**({'MIRROR_RECOVERY_MODE':'bypass'} if getattr(a,'bypass',False) else {})})
    req(c['MIRROR_VOLUME_PREFIX'].startswith(core.PROJECT),'fresh installations require the dedicated '+core.PROJECT+' volume prefix')
    req(not any(core.volume_exists(core.vol(c,k)) for k in core.ROLES),'target volumes already exist')
    c['TZ']=getattr(a,'timezone',None) or deployment.host_zone()
    if getattr(a,'bind_ip',None):c['MIRROR_BIND_IP']=a.bind_ip
    if getattr(a,'docker_run',False):c['MIRROR_LAUNCH']='run'
    core.validate(c)
    site=deployment.network_settings({k:c[k] for k in deployment.SITE_KEYS if k in c},
            getattr(a,'docker_ip',None),getattr(a,'via',None),macvlan=lan_options(a),dns=getattr(a,'upstream_dns',None))
    req(not CFG.exists() and not (STATE/'site.json').exists(),'Existing site settings. Check paths first.')
    if deployment.custom(site):
        verify_sources()
        deployment.check_ports(site)
        deployment.ensure_network(site,create=True,create_lan=getattr(a,'create',False))
        lifecycle.atomic(STATE/'site.json',json.dumps(site).encode())
    if lan.IP in site:lan.describe(site)
    elif deployment.BRIDGE in site:print('Time zone',c['TZ'],'| Docker IP',site[deployment.BRIDGE])
    else:print('Time zone',c['TZ'],'| Bind address',c.get('MIRROR_BIND_IP','all interfaces'))
    write_config(c);print('Configuration created. Run prepare, then up.')

def prepare(c):
    # Fresh-only: never retag a deployed service, even if its container is stopped.
    req(core.inspect(NAME) is None,'existing container detected; use upgrade SOURCE')
    core.quiet(c);verify_sources();deployment.ensure_network(deployment.settings(c),create=True);compose(c,'config','-q')
    # Build from verified source only; exclude runtime data.
    with tempfile.TemporaryDirectory(dir=STATE,prefix='prepare-') as folder:
        source=Path(folder)/'source';lifecycle.copy_source(ROOT,source)
        candidate=lifecycle.build(source,lifecycle.CANDIDATE,SUITES,EVIDENCE/'Unit_Tests.log')
    req(core.inspect(NAME) is None,'container appeared during prepare');core.quiet(c)
    req(lifecycle.image(lifecycle.CANDIDATE)==candidate,'candidate changed')
    core.call('tag',candidate,IMAGE);lifecycle.atomic(STATE/'prepared',(candidate+'\n').encode())
    print('PASS: fresh image prepared; see TestResults/Release/Unit_Tests.log')

def upgrade(c,source):return lifecycle.upgrade(sys.modules[__name__],c,source,SUITES)
def rollback(c):return lifecycle.rollback(sys.modules[__name__],c)

def up(c):
    core.assert_prepared();d=core.inspect(NAME);users=core.users(c)
    req(not users or (d and users=={d['Id']}),'another container uses the volumes')
    if d:
        req(d['Config']['Image']==IMAGE,'unexpected image; use upgrade or rollback');actual_config(d,c)
    if d is None or not d['State']['Running']:
        site=deployment.settings(c)
        deployment.check_ports(site)
        deployment.ensure_network(site,create=True)
    exists=[core.volume_exists(core.vol(c,k)) for k in core.ROLES]
    req(all(exists) or not any(exists),'partial volume set; investigate before startup')
    req(c['MIRROR_RECOVERY_MODE']!='offline' or all(exists),'offline requires existing volumes')
    if not any(exists):
        for role in core.ROLES:core.call('volume','create',core.vol(c,role))
    if d is None:
        # No service container yet. A cancelled first run may already have volumes.
        # Bind only the feedback volume. The helper skips a validated existing password.
        tty = ('-it',) if sys.stdin.isatty() and sys.stdout.isatty() else ()
        core.call('run','--rm',*tty,'--network','none','--read-only','--cap-drop','ALL',
                  '--security-opt','no-new-privileges:true','-v',core.vol(c,'feedback')+':/feedback',
                  '--entrypoint','python',IMAGE,'-B','-c',
                  'import vault; raise SystemExit(vault.prompt_password(first_start=True))')
    site=deployment.settings(c)
    if deployment.custom(site):compose(c,'config','-q')
    compose(c,'up','-d','--no-build')
    if deployment.custom(site):deployment.check_running(core.active(c),site,probe=False)
    print('Started; use status/logs for readiness (fresh acquisition may take time).')

@contextmanager
def lock(path):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    try:
        os.write(fd,(str(os.getpid())+'\n').encode());os.close(fd);yield
    finally:path.unlink(missing_ok=True)

def lan_options(a):
    name=getattr(a,'macvlan',None)
    keys=('ip','create','parent','subnet','gateway','stack')
    if name is None:
        req(not any(getattr(a,k,None) for k in keys),'--ip, --create, --parent, --subnet and --gateway require --macvlan NAME')
        return None
    selected=lan.plan(name,a.ip,create=a.create,parent=a.parent,subnet=a.subnet,gateway=a.gateway)
    lan.stack_addresses(a.stack,a.ip)
    return selected


def preview(a):
    req(a.macvlan and a.ip,'Preview a Macvlan using --macvlan NAME --ip RESERVED_IPV4 --check')
    c=config() if CFG.is_file() else None
    current=deployment.settings(c) if c else {'TZ':deployment.host_zone()}
    site=deployment.network_settings(current,via=a.via,macvlan=lan_options(a),dns=a.upstream_dns)
    if a.timezone:deployment.timezone(a.timezone)
    deployment.ensure_network(site,create_lan=a.create,preview=True)
    if c:compose(c,'config','-q',site=site)
    lan.describe(site)
    print('Upstream DNS',site.get(lan.UPSTREAM,'Docker default'))
    print('Preview passed. No network, container or settings changed.')
    print('Confirm the address is reserved outside DHCP and any saved static allocations. LAN reachability requires a client test.')


def client_dns(c,a):
    site=deployment.settings(c)
    if a.check:
        req(not a.ipv4,'The upstream check uses the container resolver')
        return core.call('exec',NAME,'python','-B','-c',
            'import dns_lists; raise SystemExit(dns_lists.check_upstream())',check=False).returncode
    target=a.ipv4 or site.get(lan.IP) or site.get(deployment.BRIDGE) or site.get('MIRROR_BIND_IP')
    req(target,'Supply your reachable server IPv4, for example ./razerctl dns 192.168.1.50')
    lan.private_ip(target)
    return core.call('exec',NAME,'python','-B','-c',
        'import dns_lists,sys; raise SystemExit(dns_lists.export_records(*sys.argv[1:]))',
        target,a.scope,check=False).returncode


def stack_option(q):
    q.add_argument('--stack',action='append',default=[],type=Path,metavar='COMPOSE_FILE',
                   help='Check saved static IPs in a trusted Compose project, even when stopped')


def network_options(q,fresh=False):
    stack_option(q)
    group=q.add_mutually_exclusive_group()
    group.add_argument('--bind-ip',help='Assigned host IPv4 address'+('' if fresh else ', or all'))
    group.add_argument('--docker-ip',nargs='?',const=deployment.DEFAULT_IP,help='Use a fixed Docker IP (default 172.30.220.2) on a dedicated bridge')
    group.add_argument('--macvlan',metavar='NAME',help='Use a dedicated LAN address on this Docker Macvlan')
    q.add_argument('--ip',metavar='RESERVED_IPV4',help='Static client-facing address on the Macvlan')
    q.add_argument('--create',action='store_true',help='Create a dedicated Macvlan using --parent')
    q.add_argument('--parent',metavar='INTERFACE',help='Active Linux interface for a new Macvlan')
    q.add_argument('--subnet',metavar='CIDR',help='Override automatic subnet detection with --gateway')
    q.add_argument('--gateway',help='Gateway for a new LAN when --subnet is specified')
    q.add_argument('--upstream-dns',metavar='IP|auto',help='Independent container DNS resolver or Docker default')
    if not fresh:q.add_argument('--check',action='store_true',help='Preview the Macvlan without changing the installation')
    if not fresh:group.add_argument('--host-ports',action='store_true',help='Restore the previous host binding on 80/443')
    q.add_argument('--via',help='Linux host address on the trusted client interface')
    q.add_argument('--timezone',help='IANA time zone (default is the Docker host zone)')


def main(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if argv[:1] in (['firmware'],['settings']):
        core.active(config())
        return core.call('exec',NAME,'razer',*argv,check=False).returncode
    if argv[:1]==['devices']:
        from tools import device_inventory
        if not {'-h','--help'}.intersection(argv) and any(flag in argv[1:] for flag in ('--observed','--audit','--local','--serving')):
            core.active(config())
            return core.call('exec',NAME,'razer','devices',*argv[1:],check=False).returncode
        return device_inventory.main(argv[1:])
    p=argparse.ArgumentParser(prog='./razerctl',description='Razer Synapse 4 Offline — Docker v0.20 host management');sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('settings',help='HOSTS, certificates and optional DNS lists. Run ./razerctl settings --help')
    sub.add_parser('firmware',help='Read a firmware listing, check Razer or configure the optional proxy')
    sub.add_parser('devices',help='Search connections and settings. Run ./razerctl devices --help')
    q=sub.add_parser('configure',help='Create fresh configuration');q.add_argument('--prefix',default=core.PROJECT);q.add_argument('--encrypt',dest='bypass',action='store_true',help='Enable Secure and Online services with automatic public-resource maintenance')
    q.add_argument('--bypass',action='store_true',help=argparse.SUPPRESS)
    q.add_argument('--docker-run',action='store_true',help='Launch directly with Docker without invoking Compose')
    network_options(q,fresh=True)
    network_options(sub.add_parser('network',help='Choose host ports, Macvlan, routed Docker IP, DNS or time zone'))
    stack_option(sub.add_parser('networks',help='List active IPv4 interfaces and Docker Macvlans'))
    q=sub.add_parser('dns',help='Print exact local DNS records for Pi-hole or AdGuard Home')
    q.add_argument('ipv4',nargs='?',help='Reachable server address when using host ports')
    dns_group=q.add_mutually_exclusive_group()
    q.set_defaults(scope='resources')
    dns_group.add_argument('--dashboard-only',dest='scope',action='store_const',const='home',help='Print just the dashboard record')
    dns_group.add_argument('--policy',dest='scope',action='store_const',const='policy',
                           help='Include all covered Network Activity hosts and Secure routes')
    dns_group.add_argument('--blocked',dest='scope',action='store_const',const='blocked',help='Print the additional names blocked locally by default')
    dns_group.add_argument('--diagnostics',dest='scope',action='store_const',const='diagnostics',help='Print the two Razer diagnostic names and covered additional local blocks')
    dns_group.add_argument('--check',action='store_true',help='Check container DNS for broken public resource lookups')
    sub.add_parser('paths',help='Show project, time zone, bind address and Docker volume paths')
    q=sub.add_parser('staging',help='Review old /opt source extractions or quarantine verified copies')
    action=q.add_mutually_exclusive_group()
    action.add_argument('--quarantine',action='store_true')
    action.add_argument('--remove-empty',action='store_true',help='Only remove verified empty staging directories')
    action.add_argument('--purge-reviewed',action='store_true')
    q=sub.add_parser('upgrade-zip',help='Verify and install a release ZIP in a temporary directory')
    q.add_argument('archive',type=Path);q.add_argument('sha256')
    sub.add_parser('upgrade',help='Build and apply a compatible standalone source directory').add_argument('source',type=Path)
    for k in ('prepare','rollback','up','dashboard-password','stop','storage','ca',*CONSOLE):
        q=sub.add_parser(k)
        if k=='url':q.add_argument('ipv4',nargs='?',help='Display-only reachable Docker host IPv4 address')
    q=sub.add_parser('recovery',help='Review missing files or set recovery scope requested|full');q.add_argument('options',nargs='*')
    q=sub.add_parser('logs');q.add_argument('--tail',default='100',help='Docker tail value: number of lines or all')
    q.add_argument('--check',action='store_true',help='Check Docker log framing without printing log contents')
    for k in ('backup-check','backup','backup-verify','restore'):sub.add_parser(k).add_argument('directory',type=Path)
    a=p.parse_args(argv);os.umask(0o077)
    if a.action=='networks':
        lan.discover()
        return lan.stack_addresses(a.stack)
    if a.action=='network' and a.check:return preview(a)
    if a.action=='upgrade-zip':return deployment.upgrade_zip(a.archive,a.sha256)
    STATE.mkdir(parents=True,exist_ok=True);EVIDENCE.mkdir(parents=True,exist_ok=True)
    with lock(STATE/'command.lock'):
        if a.action=='storage':
            archive.storage();lifecycle.retention_report(sys.modules[__name__]);return 0
        if a.action=='backup-verify':return backup_verify(a.directory.resolve())
        if a.action=='configure':return configure(a)
        c=config()
        if a.action=='paths':return deployment.paths(c)
        if a.action=='network':
            return deployment.reconfigure(c,a.bind_ip,a.timezone,a.docker_ip,a.via,a.host_ports,
                macvlan=lan_options(a),create_lan=a.create,dns=a.upstream_dns)
        if a.action=='staging':return deployment.staging(c,a)
        if a.action=='upgrade':return upgrade(c,a.source)
        if a.action in ('prepare','rollback','up'):return globals()[a.action](c)
        if a.action=='dashboard-password':return lifecycle.password(sys.modules[__name__],c)
        if a.action in ('backup-check','backup','restore'):
            dest=a.directory.resolve()
            if a.action=='backup-check':core.assert_prepared();archive.preflight(c,dest);return 0
            if a.action=='backup':return archive.backup(c,dest)
            return archive.restore(c,dest)
        active(c)
        if a.action=='dns':return client_dns(c,a)
        if a.action=='recovery':return core.call('exec',NAME,'razer','recovery',*a.options,check=False).returncode
        if a.action=='url':
            site=deployment.settings(c)
            addr=a.ipv4 or site.get(lan.IP) or site.get(deployment.BRIDGE) or site.get('MIRROR_BIND_IP')
            return core.call('exec',NAME,'razer','url',*([addr] if addr else []),check=False).returncode
        if a.action=='stop':core.idle(NAME);return core.call('stop','-t','90',NAME).returncode
        if a.action=='logs':
            if not (a.tail=='all' or a.tail.isdecimal()):raise ValueError('tail must be a nonnegative integer or all')
            if a.check:return core.log_check(a.tail)
            return core.call('logs','--tail',a.tail,NAME).returncode
        if a.action=='ca':
            dest=ROOT/'Razer_CA.crt';req(not dest.exists(),'public CA export exists');core.call('cp',NAME+':/tls/ca.crt',dest);print('Public CA exported: '+str(dest));print('Public CA SHA-256: '+core.digest(dest));return 0
        if a.action=='health':
            rc=core.call('exec',NAME,'python','-B','service.py','health',check=False).returncode
            print('Healthy' if rc==0 else 'Not ready');return rc
        if a.action in DISPLAY_COMMANDS:
            return core.call('exec',NAME,'razer',a.action,check=False).returncode
        return core.call('exec',NAME,'razer',a.action).returncode

def entry():
    try:return main() or 0
    except (OSError,RuntimeError,ValueError,KeyError,subprocess.CalledProcessError) as e:print('ERROR:',e,file=sys.stderr);return 1
