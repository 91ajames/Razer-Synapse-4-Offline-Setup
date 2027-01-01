"""Host settings and launch plans shared by Compose and direct Docker."""
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import host as core
import macvlan as lan
from macvlan import private_ip, ip_info

SITE_KEYS = ('TZ','MIRROR_BIND_IP')
DIRECT_LABEL = 'io.razer-synapse4-docked.owner'


def timezone(key):
    if not isinstance(key,str) or not re.fullmatch(r'[a-zA-Z0-9_+-]+(?:/[a-zA-Z0-9_+-]+)*',key):
        raise ValueError('Use an IANA time zone such as America/New_York')
    try:return ZoneInfo(key).key
    except ZoneInfoNotFoundError:raise ValueError('Unknown time zone '+key) from None


def host_zone():
    local=Path('/etc/localtime')
    choices=[str(local.resolve()).partition('/zoneinfo/')[2]]
    try:choices.append(Path('/etc/timezone').read_text().strip())
    except OSError:pass
    for key in choices:
        if key:
            try:return timezone(key)
            except ValueError:pass
    return 'UTC'


BRIDGE='MIRROR_BRIDGE_IP'
VIA='MIRROR_BRIDGE_VIA'
INTERFACE='MIRROR_BRIDGE_INTERFACE'
ROUTE_KEYS={BRIDGE,VIA,INTERFACE}
NETWORK=core.PROJECT+'-clients'
TRUSTED='com.docker.network.bridge.trusted_host_interfaces'
DEFAULT_IP='172.30.220.2'
PORTS=('127.0.0.1:18080:80/tcp','127.0.0.1:18443:443/tcp')


def overlays(site):
    if lan.IP in site:yield 'macvlan.yaml'
    elif BRIDGE in site:yield 'docker-ip.yaml'
    if lan.UPSTREAM in site:yield 'upstream-dns.yaml'


def custom(site):
    return bool({BRIDGE,lan.IP,lan.UPSTREAM}.intersection(site))


def compatible_site(site,rows):
    for name in overlays(site):
        if name=='docker-ip.yaml':action='switch to network --host-ports'
        elif name=='macvlan.yaml':action='restore a routed Docker IP or use network --host-ports'
        else:action='restore default DNS with network --upstream-dns auto'
        core.require('docs/'+name in rows,f'Release lacks {name}. First {action}.')


def bridge_subnet(ip):
    address=private_ip(ip)
    network=ipaddress.IPv4Network((address,28),strict=False)
    core.require(network[2]<=address<network.broadcast_address,'Choose a usable Docker address after the bridge gateway')
    return network


def validate_site(site):
    if type(site)!=dict or not set(site)<=set(SITE_KEYS)|ROUTE_KEYS|lan.KEYS|{lan.UPSTREAM}:raise ValueError('Invalid host settings')
    lan.validate(site)
    if ROUTE_KEYS.intersection(site):
        core.require(lan.IP not in site,'Conflicting LAN and routed Docker profiles')
        core.require(ROUTE_KEYS<=site.keys(),'Incomplete bridge configuration')
        core.require(private_ip(site[VIA]) not in bridge_subnet(site[BRIDGE]),'Use a Docker subnet separate from the host network')
        core.require(re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}',site[INTERFACE]) and site[INTERFACE]!='lo','Invalid client interface')
    if 'TZ' in site:timezone(site['TZ'])
    if 'MIRROR_BIND_IP' in site:
        ip=site['MIRROR_BIND_IP']
        if type(ip)!=str or str(ipaddress.IPv4Address(ip))!=ip or ipaddress.IPv4Address(ip).is_multicast or ip=='255.255.255.255':
            raise ValueError('Use an assigned host IPv4 address')
    return site


def settings(c):
    site={'TZ':c.get('TZ') or host_zone()}
    if 'MIRROR_BIND_IP' in c:site['MIRROR_BIND_IP']=c['MIRROR_BIND_IP']
    path=core.STATE/'site.json'
    if path.is_symlink():raise ValueError('Invalid site file')
    if path.exists():site=validate_site(json.loads(path.read_text()));timezone(site.get('TZ'))
    return validate_site(site)


def interface_for(via):
    private_ip(via)
    names={d['ifname'] for d in ip_info('address','show','up') for item in d.get('addr_info',[])
           if item.get('local')==via and item.get('scope')=='global'}
    core.require(len(names)==1,'--via must be the address of one active Linux host interface')
    return names.pop()


def network_settings(site,docker_ip=None,via=None,restore=False,*,macvlan=None,dns=None):
    plan=site.copy()
    core.require(sum(map(bool,(docker_ip,restore,macvlan)))<=1,'Choose one network profile')
    if restore or docker_ip or macvlan:
        for key in ROUTE_KEYS|lan.KEYS:plan.pop(key,None)
    if docker_ip:
        core.require(via,'Use --docker-ip with --via LINUX_HOST_IP')
        plan.update({BRIDGE:docker_ip,VIA:via,INTERFACE:interface_for(via)})
    elif via:raise ValueError('--via requires --docker-ip')
    if macvlan:plan.update(macvlan)
    if dns=='auto':plan.pop(lan.UPSTREAM,None)
    elif dns is not None:plan[lan.UPSTREAM]=dns
    core.require(lan.UPSTREAM not in plan or plan.get(BRIDGE)!=plan[lan.UPSTREAM],'Razer cannot be its own resolver')
    return validate_site(plan)


def ensure_network(site,*,create=False,create_lan=False,preview=False):
    if lan.IP in site:lan.ensure(site,create=create_lan,preview=preview)
    elif BRIDGE in site:ensure_bridge(site,create=create)


def owned_network(d,site,subnet):
    config=d.get('IPAM',{}).get('Config',[])
    options=d.get('Options') or {}
    return (d.get('Driver')=='bridge' and not d.get('Internal') and not d.get('EnableIPv6')
        and (d.get('Labels') or {}).get(DIRECT_LABEL)==core.PROJECT
        and options.get(TRUSTED)==site[INTERFACE]
        and options.get('com.docker.network.bridge.gateway_mode_ipv4','nat')=='nat'
        and len(config)==1 and config[0].get('Subnet')==str(subnet)
        and config[0].get('Gateway')==str(subnet[1])
        and all(x.get('Name')==core.NAME for x in (d.get('Containers') or {}).values()))


def ensure_bridge(site,create=False):
    if BRIDGE not in site:return
    validate_site(site)
    subnet=bridge_subnet(site[BRIDGE])
    version=core.out('version','--format','{{.Server.Version}}')
    core.require(tuple(map(int,version.split('.')[:2]))>=(28,2),'Docker Engine 28.2+ required for trusted bridge interfaces')
    core.require('rootless' not in core.out('info','--format','{{json .SecurityOptions}}'),'Docker IP mode needs rootful Linux Docker')
    core.require(Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()=='1','Linux IPv4 forwarding is disabled. Review Docker networking first.')
    core.require(interface_for(site[VIA])==site[INTERFACE],'Client interface changed. Check --via.')
    exists=NETWORK in core.out('network','ls','--format','{{.Name}}').splitlines()
    core.require(exists or create,'Managed bridge missing. Check Docker networks before starting.')
    if not exists:
        for route in ip_info('route','show','table','all'):
            dst=route.get('dst','default')
            if dst in ('default','0.0.0.0/0'):continue
            core.require(not subnet.overlaps(ipaddress.IPv4Network(dst,strict=False)),
                         f'{subnet} overlaps {dst}. Choose another private --docker-ip on an unused /28.')
        core.call('network','create','--driver','bridge','--label',DIRECT_LABEL+'='+core.PROJECT,
                  '--subnet',str(subnet),'--gateway',str(subnet[1]),'-o',TRUSTED+'='+site[INTERFACE],NETWORK)
    network=json.loads(core.out('network','inspect',NETWORK))[0]
    core.require(owned_network(network,site,subnet),'Docker network name, owner, clients, subnet or interface conflict. Existing network preserved.')


def check_compose(plan,site):
    """Inspect the resolved Compose plan before any service replacement."""
    service=plan['services']['mirror']
    if lan.UPSTREAM in site:
        core.require(service.get('dns')==[site[lan.UPSTREAM]],'Unexpected upstream DNS configuration')
    ports=service.get('ports') or []
    if lan.IP in site:
        core.require(not ports and not service.get('network_mode'),'Macvlan must have no host port bindings. Use Compose 2.24.4 or later.')
        key,name,profile=lan.IP,site[lan.NETWORK],'lan'
    elif BRIDGE in site:
        mapped={f"{p.get('host_ip')}:{p.get('published')}:{p.get('target')}/{p.get('protocol','tcp')}" for p in ports}
        core.require(len(ports)==2 and mapped==set(PORTS),'Unexpected Compose port merge. Use Compose 2.24.4 or later.')
        key,name,profile=BRIDGE,NETWORK,'clients'
    else:return
    nets=service['networks']
    core.require(set(nets)=={profile} and nets[profile].get('ipv4_address')==site[key]
        and plan['networks'][profile].get('name')==name and plan['networks'][profile].get('external')
        and service['environment'].get(key)==site[key]
        and str(service['sysctls'].get('net.ipv4.ip_unprivileged_port_start'))=='80',
        'Unexpected Compose network configuration')


def check_running(d,site,*,probe=True):
    if lan.UPSTREAM in site:
        core.require(d['HostConfig'].get('Dns')==[site[lan.UPSTREAM]],'Unexpected container DNS')
    if lan.IP in site:
        key,name=lan.IP,site[lan.NETWORK]
        expected={}
    elif BRIDGE in site:
        key,name=BRIDGE,NETWORK
        expected={f'{port}/tcp':[{'HostIp':'127.0.0.1','HostPort':str(host)}] for port,host in ((80,18080),(443,18443))}
    else:return
    network=d['NetworkSettings']['Networks']
    core.require(set(network)=={name} and network[name]['IPAddress']==site[key],'Unexpected container address')
    bindings=d['NetworkSettings'].get('Ports') or {}
    core.require({k:v for k,v in bindings.items() if v}==expected,'Unexpected published ports')
    core.require(key+'='+site[key] in d['Config']['Env'],'Missing Docker IP setting')
    if not probe:return
    if key==lan.IP:
        # Linux isolates the parent from its Macvlan child. Test both listeners inside that child.
        core.call('exec',d['Id'],'python','-B','-c',
                  'import macvlan,sys; macvlan.verify_listeners(sys.argv[1])',site[key])
    else:
        for port in (80,443):
            with socket.create_connection((site[key],port),timeout=4):pass


def check_ports(site):
    if lan.IP in site:return
    import errno
    probes=[(socket.AF_INET,site.get('MIRROR_BIND_IP','0.0.0.0'))]
    if BRIDGE in site:probes=[(socket.AF_INET,'127.0.0.1')]
    elif 'MIRROR_BIND_IP' not in site and socket.has_ipv6:probes.append((socket.AF_INET6,'::'))
    for family,address in probes:
        for port in ((18080,18443) if BRIDGE in site else (80,443)):
            try:
                with socket.socket(family,socket.SOCK_STREAM) as sock:
                    if family==socket.AF_INET6:sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                    sock.bind((address,port))
                    sock.listen(1)
            except PermissionError:
                # Docker may publish privileged ports for a non-root host user.
                continue
            except OSError as exc:
                if family==socket.AF_INET6 and exc.errno in (errno.EAFNOSUPPORT,errno.EADDRNOTAVAIL,errno.ENOPROTOOPT):continue
                raise RuntimeError(f'Cannot publish {address}:{port}/tcp ({exc.strerror}). Assign a free LAN address or move the competing listener.') from exc


def owned(d,c):
    labels=d['Config'].get('Labels') or {}
    if c.get('MIRROR_LAUNCH')=='run':
        return labels.get(DIRECT_LABEL)==c['MIRROR_VOLUME_PREFIX']
    return labels.get('com.docker.compose.project')==core.PROJECT and labels.get('com.docker.compose.service')=='mirror'


def run_args(c,site):
    ip=site.get('MIRROR_BIND_IP')
    prefix=(ip+':') if ip else ''
    args=['run','-d','--pull=never','--name',core.NAME,'--hostname','mirror','--init',
          '--label',DIRECT_LABEL+'='+c['MIRROR_VOLUME_PREFIX'],'--restart','unless-stopped',
          '--stop-timeout','90','--read-only','--cap-drop','ALL','--security-opt',
          'no-new-privileges:true','--tmpfs','/tmp:mode=1777,size=128m',
          '--log-driver','json-file','--log-opt','max-size=10m','--log-opt','max-file=5',
          '--health-cmd','python -B service.py health','--health-interval','15s',
          '--health-timeout','5s','--health-retries','4','--health-start-period','60m',
          ]
    env={k:c[k] for k in core.DEFAULTS}
    if ip:env['MIRROR_BIND_IP']=ip
    ports=(prefix+'80:8080/tcp',prefix+'443:8443/tcp')
    if lan.UPSTREAM in site:args.extend(['--dns',site[lan.UPSTREAM]])
    if lan.IP in site:
        args.extend(['--network',site[lan.NETWORK],'--ip',site[lan.IP],'--sysctl','net.ipv4.ip_unprivileged_port_start=80'])
        env[lan.IP]=site[lan.IP]
        ports=()
    elif BRIDGE in site:
        args.extend(['--network',NETWORK,'--ip',site[BRIDGE],'--sysctl','net.ipv4.ip_unprivileged_port_start=80'])
        env[BRIDGE]=site[BRIDGE]
        ports=PORTS
    for port in ports:args.extend(['-p',port])
    env.update(TZ=site['TZ'], MIRROR_PORTAL_PORT=c.get('MIRROR_PORTAL_PORT','443'),
               MIRROR_VAULT_REQUIRED='1',MIRROR_RUNTIME_DIAGNOSTICS='1',MIRROR_OVERLAY_ENABLED='1')
    for k,v in env.items():args.extend(['-e',k+'='+v])
    for role,dst in core.ROLES.items():
        args.extend(['--mount',f'type=volume,src={core.vol(c,role)},dst={dst}'])
    return [*args,core.IMAGE]


def direct(c,site,args):
    plan=run_args(c,site)
    if args[0]=='config':return
    core.require(args[0]=='up','Unsupported direct Docker action')
    old=core.inspect(core.NAME)
    if old:
        core.require(owned(old,c) and core.mounts_ok(old,c) and old['Config']['Image']==core.IMAGE,
                     'Refusing to replace another installation')
        if '--force-recreate' not in args:
            return None if old['State']['Running'] else core.call('start',old['Id'])
        core.require(not old['State']['Running'],'Stop the managed container before recreation')
        core.call('rm',old['Id'])
    core.require(all(core.volume_exists(core.vol(c,key)) for key in core.ROLES),'Missing volume')
    return core.call(*plan)


def paths(c):
    print('Project',core.ROOT)
    print('Launcher',c.get('MIRROR_LAUNCH','compose'))
    print('Configuration',core.CFG)
    site=settings(c)
    print('Time zone',site['TZ'])
    print('Upstream DNS',site.get(lan.UPSTREAM,'Docker default'))
    if lan.IP in site:
        lan.describe(site)
        print('Use ./razerctl dns for local DNS records')
    elif BRIDGE in site:
        print('Docker IP',site[BRIDGE],'| HTTP 80, HTTPS 443 |',site[INTERFACE])
        print('Windows route (Administrator)')
        print('route.exe /p ADD',site[BRIDGE],'MASK 255.255.255.255',site[VIA])
        print('Test-NetConnection',site[BRIDGE],'-Port 443')
        print('Use ./razerctl url for client mappings')
        print('Undo only the route you added')
        print('route.exe DELETE',site[BRIDGE],'MASK 255.255.255.255',site[VIA])
    else:print('Bind address',site.get('MIRROR_BIND_IP','all interfaces'))
    for role,dst in core.ROLES.items():
        name=core.vol(c,role)
        location=core.out('volume','inspect','--format','{{.Mountpoint}}',name) if core.volume_exists(name) else '(not created)'
        print(dst.ljust(12),location)


def reconfigure(c,ip,tz,docker_ip=None,via=None,restore=False,*,macvlan=None,create_lan=False,dns=None):
    import lifecycle
    current=core.active(c)
    core.assert_prepared()
    core.verify_sources()
    previous=settings(c)
    site=network_settings(previous,docker_ip,via,restore or bool(ip),macvlan=macvlan,dns=dns)
    if ip=='all':site.pop('MIRROR_BIND_IP',None)
    elif ip:site['MIRROR_BIND_IP']=ip
    if tz:site['TZ']=tz
    validate_site(site)
    if custom(site):core.compose(c,'config','-q',site=site)
    if BRIDGE in site and BRIDGE not in previous:check_ports(site)
    if not (BRIDGE in site or lan.IP in site):
        if BRIDGE in previous or lan.IP in previous:check_ports(site)
        if site.get('MIRROR_BIND_IP'):
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
                sock.bind((site['MIRROR_BIND_IP'],0))
    ensure_network(site,create=True,create_lan=create_lan)
    if site==previous:
        check_running(current,site)
        return paths(c)
    p=core.STATE/'site.json'
    old=p.read_bytes() if p.exists() else None
    def launch(expected):
        core.compose(c,'up','-d','--no-build','--force-recreate')
        core.wait_ready()
        check_running(core.active(c),expected)
    core.idle(core.NAME,wait=900)
    core.require(core.active(c)['Id']==current['Id'] and previous==settings(c),'Installation changed before network cutover')
    if lan.IP in site:ensure_network(site)
    core.call('stop','-t','90',current['Id'])
    try:
        core.quiet(c)
        check_ports(site)
        lifecycle.atomic(p,json.dumps(site).encode())
        core.compose(c,'config','-q')
        launch(site)
    except BaseException:
        print('Network change failed. Restoring the previous settings and service.')
        if old is None:p.unlink(missing_ok=True)
        else:lifecycle.atomic(p,old)
        failed=core.inspect(core.NAME)
        if failed and failed['State']['Running'] and owned(failed,c) and core.mounts_ok(failed,c):
            core.call('stop','-t','90',failed['Id'])
        launch(previous)
        raise
    paths(c)


STAGE=re.compile(r'Razer_(?:Docked|Docker_v020)_Stage\.[A-Za-z0-9]{6}')


def stage_digest(folder,protected):
    """Accept only an isolated, untouched source extraction or an empty directory."""
    import lifecycle
    import stat
    core.require(STAGE.fullmatch(folder.name) and not folder.is_symlink() and folder.is_dir()
                 and not folder.is_mount() and folder.stat().st_uid==os.geteuid()
                 and not folder.stat().st_mode&0o022,'unexpected path')
    core.require(not any(p==folder or p in folder.parents or folder in p.parents for p in protected),'in use')
    if not any(folder.iterdir()):return 'empty'
    source=folder/core.NAME
    core.require(list(folder.iterdir())==[source] and source.is_dir() and not source.is_symlink() and not source.is_mount() and source.stat().st_uid==os.geteuid() and not source.stat().st_mode&0o022,'extra content')
    for path in source.rglob('*'):
        item=path.lstat()
        core.require(item.st_uid==os.geteuid() and not item.st_mode&0o022 and not os.path.ismount(path) and (stat.S_ISDIR(item.st_mode) or
            (stat.S_ISREG(item.st_mode) and item.st_nlink==1 and item.st_size<=16*1024**2)),
            'mount, special file or link')
    rows=lifecycle.manifest(source)
    files={source/name for name in rows}|{source/'SOURCE_SHA256.txt'}
    entries=files|{p for f in files for p in f.parents if source in p.parents}
    core.require(set(source.rglob('*'))==entries,'untracked paths')
    return core.digest(source/'SOURCE_SHA256.txt')


def protected_paths():
    result={core.ROOT.resolve(),Path.cwd().resolve()}
    for ident in core.out('ps','-aq','--no-trunc').splitlines():
        data=core.inspect(ident)
        core.require(data and 'Mounts' in data,'Cannot inspect all containers')
        labels=data['Config'].get('Labels') or {}
        paths=[m.get('Source') for m in data['Mounts']]
        paths.append(labels.get('com.docker.compose.project.working_dir'))
        paths.extend(labels.get('com.docker.compose.project.config_files','').split(','))
        result.update(Path(s).resolve() for s in paths if s and s.startswith('/'))
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        dest=line.split()[4]
        if dest.startswith('/opt/'):result.add(Path(dest.replace(r'\040',' ')))
    return result


def staging(c,args):
    import lifecycle
    parent=Path('/opt')
    hold=parent/'Razer-Docked-Review'
    core.require(not parent.is_symlink() and not hold.is_symlink(),'Unexpected storage link')
    remove_empty=getattr(args,'remove_empty',False)
    if args.quarantine or args.purge_reviewed or remove_empty:
        core.assert_prepared()
        core.active(c)
        core.wait_ready()
        core.idle(core.NAME,wait=900)
    protected=protected_paths()
    if args.quarantine:hold.mkdir(mode=0o700,exist_ok=True)
    if hold.exists():
        st=hold.stat()
        core.require(hold.is_dir() and st.st_uid==os.geteuid() and not st.st_mode&0o077,'Review folder must be private')
    source=hold if args.purge_reviewed else parent
    if not source.is_dir():return
    for folder in sorted(source.iterdir()):
        if not STAGE.fullmatch(folder.name):continue
        try:
            digest=stage_digest(folder,protected)
        except (OSError,ValueError,RuntimeError,KeyError) as reason:
            print('KEEP  ',folder,'|',reason)
            continue
        receipt=hold/(folder.name+'.sha256')
        if remove_empty:
            if digest!='empty':
                print('KEEP  ',folder)
                continue
            folder.rmdir()
            print('REMOVED',folder)
        elif args.quarantine:
            target=hold/folder.name
            core.require(not target.exists() and not target.is_symlink(),'Review destination exists')
            core.write_new(receipt,digest)
            folder.rename(target)
            print('REVIEW',target)
        elif args.purge_reviewed:
            core.require(receipt.is_file() and not receipt.is_symlink() and receipt.read_text()==digest,
                         'Review receipt missing or changed')
            if digest!='empty':
                src=folder/core.NAME
                rows=lifecycle.manifest(src)
                for name in rows:(src/name).unlink()
                (src/'SOURCE_SHA256.txt').unlink()
                for path in sorted(src.rglob('*'),key=lambda p:-len(p.parts)):path.rmdir()
                src.rmdir()
            folder.rmdir();receipt.unlink()
            print('REMOVED',folder)
        else:print('CHECK ',folder,digest)


def upgrade_zip(archive,digest):
    """Run the authenticated release's own manager from an isolated temporary folder."""
    import hashlib,io,stat,subprocess,sys,tempfile,zipfile
    core.require(re.fullmatch('[a-fA-F0-9]{64}',digest),'Provide the release SHA-256')
    core.require(archive.is_file() and archive.stat().st_size<=32*1024**2,'Expected a source release ZIP')
    with archive.open('rb') as f:raw=f.read(32*1024**2+1)
    core.require(hashlib.sha256(raw).hexdigest()==digest.lower(),'Release SHA-256 mismatch')
    with tempfile.TemporaryDirectory(prefix='razer-upgrade-') as tmp,zipfile.ZipFile(io.BytesIO(raw)) as z:
        stage=Path(tmp)/core.NAME
        core.require(len(z.filelist)<=1024 and sum(f.file_size for f in z.filelist)<=64*1024**2,'Unexpected release size')
        for entry in z.filelist:
            path=Path(entry.filename)
            core.require(path.parts and path.parts[0]==core.NAME and '..' not in path.parts
                         and entry.orig_filename==path.as_posix() and '\\' not in entry.filename
                         and stat.S_IFMT(entry.external_attr>>16) in (0,stat.S_IFREG),'Invalid release path')
            target=Path(tmp)/path
            target.parent.mkdir(parents=True,exist_ok=True)
            with target.open('xb') as f:f.write(z.read(entry))
            if target in (stage/'razerctl',stage/'application/mirror'):target.chmod(0o755)
        core.require((stage/'razerctl.py').is_file() and (stage/'SOURCE_SHA256.txt').is_file(),'Incomplete release')
        subprocess.run([sys.executable,'-B',stage/'razerctl.py','upgrade-here'],cwd=core.ROOT,check=True)
