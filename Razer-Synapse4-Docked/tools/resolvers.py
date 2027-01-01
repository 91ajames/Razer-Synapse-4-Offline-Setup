"""Optional DNS upstreams for outbound mirror work. No LAN listener or OS DNS changes."""
import ipaddress
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import tempfile
import time
import threading
from concurrent.futures import ThreadPoolExecutor

LIMIT = 65536
SETTING = 'upstream-resolvers.txt'


def location():
    return Path(os.environ.get('MIRROR_CONTROL_DIR','/control')) / SETTING


def parse(text):
    if not isinstance(text, str) or len(text) > LIMIT or not text.isascii():
        raise ValueError('Invalid resolver list')
    endpoints = {}
    for line in text.splitlines():
        value = line.strip()
        if not value:
            continue
        if value.startswith('['):
            m = re.fullmatch(r'\[([:\da-fA-F.]+)\](?:[:#]([0-9]+))?', value)
            if not m or ':' not in m[1]:
                raise ValueError('Expected [IPv6]:port')
            address, port = m[1], m[2] or '53'
        elif '#' in value:
            address, port = value.split('#', 1)
        elif value.count(':') == 1:
            address, port = value.split(':')
        else:
            address, port = value, '53'
        ip = ipaddress.ip_address(address)
        if ('%' in address or ip.is_unspecified or ip.is_loopback or ip.is_link_local or
                ip.is_multicast or ip.is_reserved or getattr(ip,'ipv4_mapped',None) or
                str(ip) in (os.getenv('MIRROR_LAN_IP'),os.getenv('MIRROR_BRIDGE_IP')) or
                not re.fullmatch('[0-9]{1,5}', port) or not 0 < int(port) <= 65535):
            raise ValueError('Invalid address or port')
        endpoints[(str(ip),int(port))] = None
    return tuple(endpoints)


def render(servers):
    def line(ip,port):
        if port == 53:return ip
        return f'[{ip}]:{port}' if ':' in ip else f'{ip}:{port}'
    return '\n'.join(line(*pair) for pair in servers)


def read():
    try:
        fd = os.open(location(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return ()
    with os.fdopen(fd, 'rb') as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError('Invalid resolver settings')
        try:
            return parse(f.read(LIMIT+1).decode('ascii'))
        except ValueError as e:
            raise OSError('Invalid resolver settings') from e


_checking = threading.Lock()


class LookupFailed(Exception):
    def __init__(self, server, host):
        self.server = render((server,))
        self.host = host


def save_checked(text):
    """Probe from the application network before replacing the last working preference."""
    candidates = parse(text)
    if not _checking.acquire(False):
        raise BlockingIOError('Resolver check in progress')
    try:
        if candidates:
            def probe(server):
                for host in ('axon-api.razer.com', 'dl.razerzone.com', 'dl.razer.com', 'apps.razer.com'):
                    try:
                        lookup(host, (server,))
                    except OSError:
                        raise LookupFailed(server, host) from None
            with ThreadPoolExecutor(max_workers=4) as pool:
                # Keep only a few probes outstanding even for a large pasted list.
                for start in range(0, len(candidates), 4):
                    for _ in pool.map(probe, candidates[start:start+4]):
                        pass
        return save(text)
    finally:
        _checking.release()


def save(text):
    value = render(parse(text))
    if len(value) > LIMIT:
        raise ValueError('Resolver list too long')
    path = location()
    fd, tmp = tempfile.mkstemp(prefix='.resolver-',dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return value


def _name(data, i):
    labels, resume, size = [], None, 1
    # Limit compression indirection, label length and expanded name size.
    for _ in range(150):
        n = data[i]
        if n == 0:
            return b'.'.join(labels).lower(), resume if resume is not None else i+1
        if n >= 192:
            target = ((n & 63)<<8) + data[i+1]
            if target >= i or target < 12:break
            if resume is None:resume = i+2
            i = target
        else:
            size += n+1
            label = data[i+1:i+1+n]
            if n>63 or size>255 or len(label)!=n or b'.' in label:break
            labels.append(label)
            i += n+1
    raise ValueError('Bad DNS name')


def _answer(data, ident, host, qtype):
    token, flags, questions, count = struct.unpack_from('!HHHH',data)
    if (token != ident or flags & 0xfa00 != 0x8000 or questions != 1 or
            flags & 15 not in (0,3) or count > 256):
        raise ValueError('Unexpected DNS header')
    name, i = _name(data,12)
    if name != host or struct.unpack_from('!HH',data,i) != (qtype,1):
        raise ValueError('Unexpected DNS question')
    if flags & 15 == 3:
        return set(), None
    i += 4
    aliases, rows = {}, {}
    for _ in range(count):
        name,i = _name(data,i)
        kind, family, ttl, size = struct.unpack_from('!HHIH',data,i)
        i += 10
        if family!=1 or i+size > len(data):raise ValueError('Bad DNS record')
        if kind == 5:
            target,end = _name(data,i)
            if not target or end != i+size or name in aliases:raise ValueError('Bad alias')
            aliases[name] = target
        if kind == qtype:
            if size != (4 if qtype==1 else 16):raise ValueError('Bad address')
            rows.setdefault(name,set()).add(ipaddress.ip_address(data[i:i+size]))
        i += size
    owner = host
    for _ in range(16):
        if owner not in aliases:
            return rows.get(owner,set()), owner if owner != host else None
        owner = aliases[owner]
    raise ValueError('Alias loop')


def _left(end):
    remaining = end-time.monotonic()
    if remaining <= 0:raise TimeoutError()
    return remaining


def _take(sock, size, end):
    buf = bytearray()
    while len(buf) < size:
        sock.settimeout(_left(end))
        part = sock.recv(size-len(buf))
        if not part:raise OSError('Incomplete reply')
        buf.extend(part)
    return bytes(buf)


def _query(server, host, qtype, end):
    family = socket.AF_INET6 if ':' in server[0] else socket.AF_INET
    for _ in range(5):
        ident = secrets.randbits(16)
        question = b''.join(bytes([len(s)])+s for s in host.split(b'.')) + b'\0'
        packet = struct.pack('!HHHHHH',ident,256,1,0,0,0) + question + struct.pack('!HH',qtype,1)
        with socket.socket(family,socket.SOCK_DGRAM) as s:
            s.settimeout(_left(end))
            s.connect(server)
            s.send(packet)
            data = s.recv(65535)
        if struct.unpack_from('!H',data)[0]!=ident:raise ValueError('Unexpected DNS response')
        if data[2]&2:
            with socket.socket(family,socket.SOCK_STREAM) as s:
                s.settimeout(_left(end))
                s.connect(server)
                s.sendall(struct.pack('!H',len(packet))+packet)
                data = _take(s,struct.unpack('!H',_take(s,2,end))[0],end)
        results, host = _answer(data,ident,host,qtype)
        if results or not host:return results
    raise ValueError('Too many aliases')


def lookup(host,servers):
    name = host.rstrip('.').lower().encode('ascii')
    if len(name)>253 or not all(re.fullmatch(rb'[a-z0-9_-]{1,63}',part) for part in name.split(b'.')):
        raise socket.gaierror('Invalid host')
    deadline = time.monotonic()+8
    for server in servers:
        if time.monotonic()>=deadline:break
        result, complete = set(), True
        end = min(deadline,time.monotonic()+2.5)
        for kind in (1,28):
            try:
                result.update(_query(server,name,kind,end))
            except (OSError,ValueError,IndexError,struct.error):
                complete = False
        if result:
            if any(not a.is_global or a.is_multicast or a.is_reserved or getattr(a,'ipv4_mapped',None) for a in result):
                raise socket.gaierror('Non-public DNS response')
            return sorted(result,key=lambda ip:(ip.version,int(ip)))
        if complete:break
    raise socket.gaierror('Upstream DNS unavailable')


def getaddrinfo(host, port, *, type):
    servers = read()
    if not servers:return socket.getaddrinfo(host,port,type=type)
    return [(socket.AF_INET if a.version==4 else socket.AF_INET6,type,socket.IPPROTO_TCP,'',
            (str(a),port) if a.version==4 else (str(a),port,0,0)) for a in lookup(host,servers)]


def pin(conn, addresses=None):
    """Keep HTTPS hostname validation while dialing only the checked literal addresses."""
    servers = read()
    if not servers:return
    pool = sorted(addresses,key=lambda ip:(ip.version,int(ip))) if addresses else lookup(conn.host,servers)
    def connect(target,timeout,source_address):
        end = time.monotonic()+timeout
        for a in pool:
            if not a.is_global or a.is_multicast or a.is_reserved:raise OSError('Non-public address')
            try:return socket.create_connection((str(a),target[1]),_left(end),source_address)
            except OSError:pass
        raise OSError('Could not connect')
    conn._create_connection = connect
