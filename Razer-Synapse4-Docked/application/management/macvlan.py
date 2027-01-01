"""Linux LAN profile. Inspect shared Docker networks without taking ownership."""
import ipaddress
import json
import re
import subprocess
import host as core

IP = 'MIRROR_LAN_IP'
NETWORK = 'MIRROR_LAN_NETWORK'
PARENT = 'MIRROR_LAN_PARENT'
SUBNET = 'MIRROR_LAN_SUBNET'
GATEWAY = 'MIRROR_LAN_GATEWAY'
KEYS = {IP, NETWORK, PARENT, SUBNET, GATEWAY}
OWNER = 'io.razer-synapse4-docked.lan'
UPSTREAM = 'MIRROR_UPSTREAM_DNS'
PRIVATE = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
require = core.require


def private_ip(value):
    addr = ipaddress.IPv4Address(value)
    if str(addr) != value or not any(addr in block for block in PRIVATE):
        raise ValueError('Expected a private IPv4 address')
    return addr


def ip_info(*args):
    return json.loads(subprocess.check_output(['ip', '-j', '-4', *args]))


def validate_name(name):
    require(isinstance(name, str) and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}', name)
            and name not in ('host', 'bridge', 'none'), 'Invalid Macvlan network name')


def validate_parent(name):
    require(isinstance(name, str) and re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}', name)
            and name != 'lo', 'Invalid LAN parent interface')


def validate(site):
    if UPSTREAM in site:
        value = site[UPSTREAM]
        addr = ipaddress.IPv4Address(value)
        require(str(addr) == value and not (addr.is_unspecified or addr.is_loopback or addr.is_multicast
                or addr.is_link_local or addr.is_reserved) and value != site.get(IP),
                'Choose a reachable DNS server independent of Razer and its client redirects')
    if not KEYS.intersection(site):
        return
    require(KEYS <= site.keys(), 'Incomplete Macvlan profile')
    validate_name(site[NETWORK])
    validate_parent(site[PARENT])
    subnet = ipaddress.IPv4Network(site[SUBNET])
    require(str(subnet) == site[SUBNET] and subnet.prefixlen <= 30 and
            any(subnet.subnet_of(block) for block in PRIVATE), 'Use a private IPv4 LAN subnet in CIDR form')
    addr, gateway = private_ip(site[IP]), private_ip(site[GATEWAY])
    require(addr != gateway and all(subnet.network_address < a < subnet.broadcast_address
            for a in (addr, gateway)), 'Choose a usable address inside the LAN subnet, distinct from the gateway')


def discover():
    """Only inspect local Linux settings and Docker network metadata."""
    print('Linux IPv4 interfaces')
    for name, nets in interfaces().items():
        if nets:
            print(' ', name, ' '.join(str(net) for net in nets))
    for route in ip_info('route', 'show', 'default'):
        if 'gateway' in route:
            print('Default gateway', route['gateway'], 'on', route.get('dev', '?'))
    print('Docker Macvlan networks')
    names = core.out('network', 'ls', '--filter', 'driver=macvlan', '--format', '{{.Name}}').splitlines()
    if not names:
        print('  None. To create a dedicated network, include --create --parent INTERFACE.')
    for name in names:
        obj = inspect(name)
        opts = obj.get('Options') or {}
        print(' ', name, '| parent', opts.get('parent', 'unknown'), '| mode', opts.get('macvlan_mode', 'bridge'))
        for pool in obj.get('IPAM', {}).get('Config') or []:
            print('    subnet', pool.get('Subnet'), '| gateway', pool.get('Gateway'),
                  '| automatic pool', pool.get('IPRange') or 'whole subnet')
        for endpoint in (obj.get('Containers') or {}).values():
            print('    attached', endpoint.get('Name'), endpoint.get('IPv4Address'))
    print('Preview with ./razerctl network --macvlan NAME --ip RESERVED_IPV4 --check')
    print('Check DHCP exclusions and saved static assignments, including stopped stacks.')


def interfaces():
    result = {}
    for device in ip_info('address', 'show', 'up'):
        result[device['ifname']] = [ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}")
            for a in device.get('addr_info', []) if a.get('scope') == 'global']
    return result


def inspect(name):
    rows = json.loads(core.out('network', 'inspect', name))
    require(len(rows) == 1 and rows[0].get('Name') == name, 'Ambiguous Docker network name')
    return rows[0]


def read_pool(obj):
    options = obj.get('Options') or {}
    require(obj.get('Driver') == 'macvlan' and options.get('macvlan_mode', 'bridge') == 'bridge'
            and not obj.get('Internal') and not obj.get('EnableIPv6') and obj.get('EnableIPv4', True)
            and obj.get('Scope') == 'local' and not obj.get('ConfigOnly'),
            'Use a local IPv4 Macvlan in bridge mode with an active parent')
    pools = obj.get('IPAM', {}).get('Config') or []
    require(len(pools) == 1 and all(pools[0].get(k) for k in ('Subnet', 'Gateway')),
            'Expected one IPv4 subnet and gateway on this Macvlan')
    pool = pools[0]
    return {PARENT: options.get('parent'), SUBNET: pool['Subnet'], GATEWAY: pool['Gateway']}, pool


def plan(name, address, *, create=False, parent=None, subnet=None, gateway=None):
    validate_name(name)
    require(address, 'Supply a reserved LAN IPv4 with --ip')
    private_ip(address)
    site = {NETWORK: name, IP: address}
    if create:
        require(parent, 'Choose an active Linux interface with --parent INTERFACE')
        validate_parent(parent)
        require(bool(subnet) == bool(gateway), 'Use --subnet and --gateway together')
        if not subnet:
            routes = {r['gateway'] for r in ip_info('route', 'show', 'default')
                      if r.get('dev') == parent and r.get('gateway')}
            require(len(routes) == 1, 'Specify --subnet and --gateway for this interface')
            gateway = routes.pop()
            nets = {a.network for a in interfaces().get(parent, []) if private_ip(gateway) in a.network}
            require(len(nets) == 1, 'Cannot infer one subnet. Supply --subnet and --gateway.')
            subnet = str(nets.pop())
        site.update({PARENT: parent, SUBNET: subnet, GATEWAY: gateway})
    else:
        require(not (parent or subnet or gateway), 'Existing Macvlan settings come from Docker. Use --create for a new network.')
        require(name in network_names(), 'Macvlan missing. Check ./razerctl networks or use --create --parent INTERFACE.')
        site.update(read_pool(inspect(name))[0])
    validate(site)
    return site


def network_names():
    return core.out('network', 'ls', '--format', '{{.Name}}').splitlines()


def check_pool(site, obj):
    saved, pool = read_pool(obj)
    require(all(site[key] == value for key, value in saved.items()),
            'Macvlan parent, subnet or gateway changed. Review ./razerctl networks.')
    ip = site[IP]
    for key in ('AuxiliaryAddresses', 'AuxAddress'):
        require(ip not in (pool.get(key) or {}).values(), 'Docker reserved this address for another device')
    if pool.get('IPRange'):
        dynamic = ipaddress.IPv4Network(pool['IPRange'])
        require(dynamic.subnet_of(ipaddress.IPv4Network(site[SUBNET])), 'Invalid Macvlan address pool')
        if (obj.get('Labels') or {}).get(OWNER) == core.PROJECT:
            require(dynamic == ipaddress.IPv4Network(ip+'/32'), 'This dedicated network belongs to another reserved IP')
        elif str(dynamic) != site[SUBNET]:
            require(private_ip(ip) not in dynamic, f'Choose an address outside the Docker automatic pool {dynamic}')
    for endpoint in (obj.get('Containers') or {}).values():
        if (endpoint.get('IPv4Address') or '').partition('/')[0] == ip:
            require(endpoint.get('Name') == core.NAME, 'Address already allocated by Docker')


def check_local(site):
    parent, ip = site[PARENT], site[IP]
    devices = interfaces()
    require(parent in devices, 'Parent interface is missing or down')
    assigned = {str(a.ip) for rows in devices.values() for a in rows}
    require(ip not in assigned, 'The proposed LAN address belongs to the Linux host')
    require(site.get(UPSTREAM) not in assigned, 'The Macvlan cannot reach a host-only DNS listener')
    require(site[GATEWAY] not in assigned, 'The Linux parent cannot act as this Macvlan gateway')
    require(any(str(a.network) == site[SUBNET] for a in devices[parent]),
            'Subnet does not match an active IPv4 subnet on the parent. Review the LAN and its prefix length.')
    for route in ip_info('route', 'show', 'default'):
        require(ip != route.get('gateway'), 'The proposed address is already a host gateway')
    neighbors = ip_info('neigh', 'show', 'dev', parent)
    require(not any(row.get('dst') == ip and row.get('lladdr') for row in neighbors),
            'Address is present in the Linux neighbor table. Confirm the reservation before switching.')


def ensure(site, *, create=False, preview=False):
    """Compare the saved topology. Create only after an explicit request."""
    validate(site)
    require(IP in site, 'Missing Macvlan settings')
    require(core.out('info', '--format', '{{.OSType}}') == 'linux' and
            'rootless' not in core.out('info', '--format', '{{json .SecurityOptions}}'),
            'Macvlan needs rootful Docker Engine on a Linux host')
    check_local(site)
    name = site[NETWORK]
    names = network_names()
    if name not in names:
        require(create, 'Saved Macvlan missing. Restore the network or select an existing LAN explicitly.')
        for other in core.out('network', 'ls', '--filter', 'driver=macvlan', '--format', '{{.Name}}').splitlines():
            require((inspect(other).get('Options') or {}).get('parent') != site[PARENT],
                    f'Parent is in use. Review existing network {other} with ./razerctl networks.')
        if preview:
            return
        core.call('network', 'create', '--driver', 'macvlan', '--label', OWNER+'='+core.PROJECT,
                  '--subnet', site[SUBNET], '--gateway', site[GATEWAY], '--ip-range', site[IP]+'/32',
                  '-o', 'parent='+site[PARENT], '-o', 'macvlan_mode=bridge', name)
    obj = inspect(name)
    if create:
        require((obj.get('Labels') or {}).get(OWNER) == core.PROJECT,
                'An external network already has this name. Omit --create to reuse it.')
    check_pool(site, obj)
    # Inspect only network settings, including static requests of stopped containers.
    ids = core.out('ps', '-aq', '--no-trunc').splitlines()
    for start in range(0, len(ids), 50):
        rows = core.out('container', 'inspect', '--format',
                        '{{.Name}} {{json .NetworkSettings.Networks}}', *ids[start:start+50])
        for line in rows.splitlines():
            owner, _, raw = line.partition(' ')
            if owner == '/'+core.NAME:
                continue
            endpoint = (json.loads(raw) or {}).get(name) or {}
            require(site[IP] not in (endpoint.get('IPAddress'), (endpoint.get('IPAMConfig') or {}).get('IPv4Address')),
                    'Another container has this address configured, including stopped containers')


def describe(site):
    print('Macvlan', site[NETWORK], '| parent', site[PARENT], '| subnet', site[SUBNET], '| gateway', site[GATEWAY])
    print('LAN IP', site[IP], '| TCP 80 and 443 | no published host ports')
    print('Use a LAN client to test https://razer.home.arpa/ after setting local DNS.')
    print('The Linux parent normally cannot connect to its Macvlan child directly.')


def stack_addresses(paths, target=None):
    """Read only fixed address assignments from explicitly supplied Compose projects."""
    for path in paths:
        require(path.is_file(), f'Cannot read Compose file {path}')
        project = path.resolve()
        result = core.call('compose', '--profile', '*', '-f', project, 'config', '--format', 'json',
                           cwd=project.parent, capture=True, check=False, stderr=subprocess.DEVNULL)
        require(result.returncode == 0, f'Could not resolve the supplied Compose project {path}')
        config = json.loads(result.stdout)
        for service, definition in config['services'].items():
            networks = definition.get('networks') or {}
            if not isinstance(networks, dict):continue
            for name, endpoint in networks.items():
                ip = (endpoint or {}).get('ipv4_address')
                if ip:
                    require(ip != target, f'Address reserved by {service} in {path}')
                    if target is None:
                        network = config.get('networks', {}).get(name) or {}
                        print('  Saved static address', service, ip, 'on', network.get('name', name))


def verify_listeners(address, *, ports=(80, 443), ca='/tls/ca.crt'):
    """Check local HTTP and certificate-verified dashboard HTTPS from inside the container."""
    import http.client
    import socket
    import ssl
    name = 'razer.home.arpa'
    def check(stream, expected):
        stream.sendall(b'HEAD / HTTP/1.1\r\nHost: razer.home.arpa\r\nConnection: close\r\n\r\n')
        with http.client.HTTPResponse(stream, method='HEAD') as reply:
            reply.begin()
            require(reply.status == expected, f'Unexpected Data Farm status {reply.status}')
            if expected == 302:
                require(reply.getheader('Location') == 'https://'+name+'/', 'Unexpected dashboard redirect')
    with socket.create_connection((address, ports[0]), timeout=5) as stream:
        check(stream, 302)
    ctx = ssl.create_default_context(cafile=str(ca))
    with socket.create_connection((address, ports[1]), timeout=5) as stream:
        with ctx.wrap_socket(stream, server_hostname=name) as secure:
            check(secure, 200)
