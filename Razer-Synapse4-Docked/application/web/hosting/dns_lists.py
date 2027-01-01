"""Publish exact DNS lists from the current policy without modifying the resolver."""
from types import MappingProxyType
from ipaddress import IPv4Address

from tools import resolvers
import bypass
import server
from bypass import AXON_HOSTS, TUNNEL_HOSTS
from log_display import TELEMETRY_PURPOSES, OFFLINE_HOSTS, DOWNLOAD_HOSTS
MIRRORS = frozenset(server.HOSTS) | DOWNLOAD_HOSTS

LOCAL_HOST = 'razer.home.arpa'
BASE = 'http://' + LOCAL_HOST
WHITELIST = frozenset(MIRRORS) | TUNNEL_HOSTS
BLOCKED = frozenset(TELEMETRY_PURPOSES) | OFFLINE_HOSTS
REDIRECT_PATH = '/redirect/razer-hosts.txt'
CORE_LINKS = MappingProxyType({
    '/blocklist/razer-pihole.txt': 'Pi-hole blocklist',
    '/blocklist/razer-adguard.txt': 'AdGuard blocklist',
    '/whitelist/razer-pihole.txt': 'Pi-hole allowlist',
    '/whitelist/razer-adguard.txt': 'AdGuard allowlist',
})
LINKS = MappingProxyType({**CORE_LINKS, REDIRECT_PATH:'Client HOSTS records'})


def activity_names():
    return [LOCAL_HOST, *sorted(MIRRORS), *sorted(TUNNEL_HOSTS),
            *sorted(TELEMETRY_PURPOSES), *sorted(OFFLINE_HOSTS)]


def ipv4_host(host):
    """A literal IPv4 Host value, never a DNS lookup or forwarding target."""
    try:
        return isinstance(host,str) and len(host)<=15 and str(IPv4Address(host))==host
    except ValueError:
        return False

def list_host(host):
    return host==LOCAL_HOST or ipv4_host(host)


def redirect_template(ip=None):
    if ip is not None and not ipv4_host(ip):
        raise ValueError('Expected a literal Docker host IPv4 address')
    prefix = ip+' ' if ip else ''
    return ''.join(prefix+host+'\n' for host in activity_names())


def filter_hosts():
    """Take one snapshot so the two Axon names move together across all four lists."""
    if bypass.axon_enabled():
        return WHITELIST, BLOCKED
    return WHITELIST - AXON_HOSTS, BLOCKED | AXON_HOSTS


def render(path,*,policy=None):
    if path == REDIRECT_PATH:
        return redirect_template().encode()
    if path not in CORE_LINKS:
        return None
    allow = path.startswith('/whitelist/')
    allowed, blocked = policy or filter_hosts()
    hosts = allowed if allow else blocked
    pattern = ('@@|{}|' if allow else '|{}|') if path.endswith('adguard.txt') else '{}'
    return ''.join(pattern.format(host)+'\n' for host in sorted(hosts)).encode()


def handle(handler, host):
    """Only fixed local HTTP lists, by hostname or literal IPv4."""
    # Docker NAT can make the host's published IPv4 differ from getsockname().
    # The hosting worker handles the dashboard first. This list
    # handler accepts IPv4 only for the explicitly enumerated static files.
    if not list_host(host) or (host!=LOCAL_HOST and handler.path not in LINKS):
        return False
    handler.close_connection = True
    headers = handler.headers
    if handler.command not in ('GET','HEAD'):
        handler.reply(405, [('Allow','GET, HEAD'), ('Connection','close')])
        return True
    if (headers.get_all('Content-Length',[]) not in ([],['0']) or
            headers.get_all('Transfer-Encoding',[]) or headers.get_all('Expect',[])):
        handler.reply(400, [('Connection','close')])
        return True
    if any(headers.get_all(k,[]) for k in ('Authorization','Proxy-Authorization','Cookie')):
        handler.reply(403, [('Connection','close')])
        return True
    # Reject normalized paths (e.g. //), absolute-form, percent encoding, and queries.
    request = handler.requestline.split()
    path = handler.path
    body = render(path) if len(request)==3 and request[1]==path else None
    if body is None:
        handler.reply(404, [('Connection','close')])
        return True
    handler.dns_list_path = path
    handler.send_response(200)
    handler.send_header('Content-Type','text/plain; charset=utf-8')
    handler.send_header('Content-Length',str(len(body)))
    handler.send_header('Cache-Control','no-cache')
    handler.send_header('X-Content-Type-Options','nosniff')
    handler.send_header('Connection','close')
    handler.end_headers()
    if handler.command=='GET':
        handler.wfile.write(body)
    return True


def client_records(ip, scope='resources'):
    """Render only exact local names for the selected client purpose."""
    from macvlan import private_ip
    private_ip(ip)
    return ''.join(f'{ip} {name}\n' for name in client_names(scope))


def client_names(scope):
    if scope in ('blocked','diagnostics','policy'):
        from external_tls import check_offline
        from pathlib import Path
        covered = check_offline(Path('/tls/offline.crt'), Path('/tls/offline.key'), Path('/tls/ca.crt'))
        extra = sorted(OFFLINE_HOSTS) if covered else []
    if scope == 'blocked':
        if not extra:
            raise ValueError('Could not verify the local block certificate. Keep DNS blocking in place.')
        names = extra
    elif scope in ('diagnostics','policy'):
        from external_tls import OBSERVATION_HOSTS, verified_hosts
        from log_display import EC_SERVICE_LOG_HOST, KINESIS_DIAGNOSTIC_HOST
        covered = verified_hosts(Path('/tls/server.crt'), Path('/tls/ca.crt'), allow_legacy=True)
        scope_names = OBSERVATION_HOSTS if scope == 'policy' else {EC_SERVICE_LOG_HOST, KINESIS_DIAGNOSTIC_HOST}
        names = sorted(scope_names & OBSERVATION_HOSTS & set(covered))
        if not names:
            raise ValueError('The current certificate does not cover the Razer diagnostic names. Keep DNS blocking in place.')
        names.extend(extra)
        if scope == 'policy':
            # Keep Axon mapped when disabled so the TLS listener can reject it.
            routes = sorted(TUNNEL_HOSTS) if bypass.enabled() else []
            names = [LOCAL_HOST, *sorted(MIRRORS), *routes, *names]
    elif scope == 'home':
        names = [LOCAL_HOST]
    elif scope == 'resources':
        names = [LOCAL_HOST, *sorted(MIRRORS)]
    else:
        raise ValueError('Unknown DNS selection')
    return names


def export_records(ip, scope):
    import sys, subprocess
    try:
        print(client_records(ip, scope), end='')
        return 0
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print('DNS export failed.', error, file=sys.stderr)
        return 1


def check_upstream():
    """Run on explicit request in the service's own network namespace."""
    import ipaddress
    import socket
    hosts = set(MIRRORS)
    if bypass.enabled():
        hosts.update(TUNNEL_HOSTS - AXON_HOSTS)
        if bypass.axon_enabled():
            hosts.update(AXON_HOSTS)
    failed = 0
    for host in sorted(hosts):
        try:
            records = resolvers.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            addresses = {ipaddress.ip_address(row[4][0]) for row in records}
            passed = bool(addresses) and all(a.is_global and not a.is_multicast for a in addresses)
            result = 'public' if passed else 'non-public or redirected'
        except OSError:
            passed, result = False, 'lookup failed'
        print(host, result)
        failed += int(not passed)
    if failed:
        print('Review upstream DNS. Client redirects must stay separate from the mirror resolver.')
    return int(bool(failed))
