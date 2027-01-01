"""Exact-host opaque TLS passthrough logging; legacy recovery labels are read-only."""
from tools import resolvers
import datetime
import ipaddress
import secrets
import os
import queue
import re
import select
import data_farm
import socket
import stat
import threading
import tempfile
import time
from pathlib import Path
from log_display import message, GUIDE_HOST, DOWNLOAD_HOSTS
from operation import Busy, DiskReserve, exclusive, reserve, sync_directory

AUTH_HOSTS = frozenset({'id.razer.com', 'razerid.razer.com', 'cortex.razer.com', 'alexa-oauth2.razerapi.com'})
DEALS_HOSTS = frozenset({'deals.razer.com', 'deals-assets-cdn.razerzone.com', 'deals-images-cdn.razerzone.com'})
AXON_HOSTS = frozenset({'axon-api.razer.com', 'axon-assets-cdn.razerzone.com'})
ONLINE_HOSTS = DEALS_HOSTS | {'avatar.razerzone.com'}
ENCRYPT_HOSTS = AUTH_HOSTS | AXON_HOSTS | {'rzr.to'}
PROXY_HOST = 'apps.razer.com'
TUNNEL_HOSTS = ENCRYPT_HOSTS | ONLINE_HOSTS
EVENT_TUNNELS = TUNNEL_HOSTS | {PROXY_HOST, GUIDE_HOST}
CONTENT_HOSTS = TUNNEL_HOSTS - AUTH_HOSTS
AXON_PREFERENCE = Path('/control/axon-online.enabled')
# Public recovery labels never grant tunnel admission.
EVENT_HOSTS = AUTH_HOSTS | frozenset({
    'www.razer.com', 'razer.com', 'insider.razer.com',
    'apps.razer.com', 'app-assets.razer.com', 'cdn.razersynapse.com',
    'manifest-assets.razersynapse.com', 'discovery.razerapi.com', 'discovery3.razerapi.com',
    'manifest.razerapi.com', 'manifest3.razerapi.com',
})
MAX_NATIVE_SESSIONS = 32
MAX_NATIVE_CONTENT_SESSIONS = 24
IDLE_TIMEOUT = 120
SESSION_TIMEOUT = 3600
TRANSFER_REPORT_INTERVAL = 30
EVENTS = queue.Queue(maxsize=2048)
EVENT_LOCK = threading.Lock()
DROPPED = 0
RECOVERY_OUTCOMES = frozenset({'available','recovered','pending','ineligible','upstream_404','upstream_410','cooldown','retry_deferred','already_indexed','recovery_failed','integrity_failed','upstream_403','upstream_error','other'})


def enabled():
    return os.getenv('MIRROR_RECOVERY_MODE','offline') == 'bypass'


def axon_configured():
    # Default on only with valid control storage; unsafe preferences fail closed.
    try:
        with os.fdopen(os.open(AXON_PREFERENCE, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK), 'rb') as stream:
            st = os.fstat(stream.fileno())
            return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
                    not st.st_mode & 0o077 and stream.read(16) == b'enabled\n')
    except FileNotFoundError:
        try:
            return stat.S_ISDIR(AXON_PREFERENCE.parent.lstat().st_mode)
        except OSError:
            return False
    except OSError:
        return False


def axon_enabled():
    return enabled() and axon_configured()


def admitted(host):
    return enabled() and host in TUNNEL_HOSTS and (host not in AXON_HOSTS or axon_configured())


def set_axon(value):
    if not enabled():
        raise ValueError('Axon online access requires Secure mode.')
    fd, name = tempfile.mkstemp(prefix='.axon-online-', dir=AXON_PREFERENCE.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(b'enabled\n' if value else b'disabled\n')
            stream.flush(); os.fsync(stream.fileno())
        os.replace(name, AXON_PREFERENCE)
        sync_directory(AXON_PREFERENCE.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def axon_command(args):
    if args in (['enable'], ['disable']):
        try:
            set_axon(args == ['enable'])
        except (OSError, ValueError):
            print('ERROR: Unable to change Axon online preference; Secure mode and writable control storage required.')
            return 1
        print('New connections use the updated preference. Existing tunnels may finish within their existing limits.')
    else:
        print('Usage: razer axon enable | disable')
        return 2
    print('Axon online content: '+('Enabled' if axon_enabled() else 'Disabled')+' | opaque vendor TLS; no tunnel caching')
    return 0


def event(kind, host, outcome, *, transfer=None, connection_id=None):
    # Never accept paths, client addresses, headers or arbitrary exception strings.
    global DROPPED
    if host not in EVENT_TUNNELS: return
    allowed = {'online': {'connected','closed','unavailable','timeout','idle_timeout','session_timeout','io_timeout','io_error','capacity_limit'}, 'transfer': {'progress'}}
    if kind not in allowed or outcome not in allowed[kind]: return
    public = host in ONLINE_HOSTS
    tag = '[ENCRYPT]'
    label = 'connection' if kind=='online' else kind
    text = f'{label} | host={host} | result={outcome}'
    if transfer is not None:
        if not (kind == 'transfer' or kind == 'online' and outcome in
                {'closed','idle_timeout','session_timeout','io_timeout','io_error'}): return
        if type(transfer) is not tuple or len(transfer) != 3 or any(type(n) is not int or n < 0 for n in transfer): return
        received, sent, duration_ms = transfer
        text += f' | received={received} bytes | sent={sent} bytes | duration_ms={duration_ms}'
    elif kind == 'transfer': return
    if connection_id is not None:
        if kind not in ('online','transfer') or not isinstance(connection_id,str) or not re.fullmatch(r'[0-9a-f]{16}',connection_id): return
        text += f' | connection_id={connection_id}'
    text += ' | route='+('deals' if host in DEALS_HOSTS else 'avatar' if public else 'explicit-proxy' if host == PROXY_HOST else 'download' if host in (GUIDE_HOST,'rzr.to') else 'axon' if host in AXON_HOSTS else 'account-host')
    # A tunnel is one connection. Never infer the HTTP requests inside it.
    if kind == 'online' and outcome in ('connected', 'unavailable', 'capacity_limit'):
        # Keep the original host key so existing histories and backups stay continuous.
        data_farm.observe(('bypass', host, outcome), 0)
        if outcome=='connected':
            data_farm.count('bypass_tunnels',1,80 if host==PROXY_HOST else 443)
    message(tag, text)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S,%f')[:23]
    with EVENT_LOCK:
        try: EVENTS.put_nowait(f'{stamp} | {tag} | {text}\n'.encode('ascii'))
        except queue.Full: DROPPED += 1


def flush_events(root=Path('/data')):
    """Append under the existing acquisition/retention lock; never block a client."""
    global DROPPED
    if EVENTS.empty() and not DROPPED: return
    try:
        with exclusive(root/'.acquisition.lock'):
            reserve(root)
            fd = os.open(root/'Log.txt', os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK, 0o600)
            with os.fdopen(fd, 'ab', buffering=0) as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1: raise OSError('unsafe log')
                with EVENT_LOCK:
                    for _ in range(2048):
                        if EVENTS.empty(): break
                        row = EVENTS.get_nowait()
                        try:
                            if stream.write(row) != len(row): raise OSError('short log write')
                        except OSError:
                            DROPPED += 1
                            raise
                    if DROPPED:
                        stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S,%f')[:23]
                        stream.write(f'{stamp} | LOGGING | relay log queue dropped={DROPPED}\n'.encode('ascii'))
                        DROPPED=0
    except (Busy, DiskReserve, OSError): return


def connect_public(host):
    if not (enabled() if host in DOWNLOAD_HOSTS else admitted(host)): raise PermissionError('destination denied')
    return _dial_public(host)


def _dial_public(host):
    addresses={ipaddress.ip_address(item[4][0]) for item in resolvers.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
    if not addresses or not all(ip.is_global and not ip.is_multicast and not ip.is_reserved and not getattr(ip,"ipv4_mapped",None) for ip in addresses): raise OSError('nonpublic resolution')
    # Connect only to checked literal addresses, with a bounded total connection budget.
    deadline=time.monotonic()+10
    for address in sorted(addresses,key=lambda ip:(ip.version,str(ip))):
        remaining=deadline-time.monotonic()
        if remaining<=0: break
        try:
            peer=socket.create_connection((str(address),443),min(3,remaining))
            if ipaddress.ip_address(peer.getpeername()[0])!=address:
                peer.close();continue
            return peer
        except OSError: continue
    raise OSError('upstream unavailable')


class Transfer:
    """Counts opaque bytes accepted by destination sockets, not HTTP payloads."""
    def __init__(self, connection_id=None, host=None):
        self.explicit = host == PROXY_HOST
        self.connection_id = connection_id
        self.started = time.monotonic()
        self.received = self.sent = 0
        self.last_report = self.started
        self.last_total = 0

    def snapshot(self):
        return self.received, self.sent, max(0, int((time.monotonic()-self.started)*1000))

    def forward(self, other, data, *, from_upstream):
        # Match sendall's total per-buffer timeout while retaining partial writes
        # if the destination disconnects or times out mid-buffer.
        timeout = other.gettimeout()
        deadline = time.monotonic()+timeout if timeout is not None else None
        view = memoryview(data)
        try:
            while view:
                if deadline is not None:
                    remaining = deadline-time.monotonic()
                    if remaining <= 0: raise TimeoutError('relay write timeout')
                    other.settimeout(remaining)
                n = other.send(view)
                if n <= 0: raise OSError('relay short write')
                if self.explicit:
                    data_farm.count('bypass_received' if from_upstream else 'bypass_sent',n,80)
                else:
                    data_farm.relayed(n,from_upstream)
                if from_upstream: self.received += n
                else: self.sent += n
                view = view[n:]
        finally:
            other.settimeout(timeout)

    def progress(self, host):
        now = time.monotonic()
        total = self.received+self.sent
        if host and total != self.last_total and now-self.last_report >= TRANSFER_REPORT_INTERVAL:
            event('transfer',host,'progress',transfer=self.snapshot(),connection_id=self.connection_id)
            self.last_total=total;self.last_report=now


def relay(client, peer, *, transfer=None, host=None):
    """Opaque bidirectional bytes, including TLS handshake; no HTTP parsing."""
    if transfer is None: transfer=Transfer(host=host)
    sockets={client:peer,peer:client}
    deadline=time.monotonic()+(60 if host == PROXY_HOST else SESSION_TIMEOUT)
    for sock in sockets: sock.settimeout(15)
    while sockets:
        remaining=deadline-time.monotonic()
        if remaining<=0: return 'session_timeout'
        ready,_,_=select.select(list(sockets),[],[],min(20 if host==PROXY_HOST else IDLE_TIMEOUT,remaining))
        if not ready:return 'session_timeout' if time.monotonic()>=deadline else 'idle_timeout'
        for sock in ready:
            data=sock.recv(65536); other=sockets[sock]
            if data:
                transfer.forward(other,data,from_upstream=sock is peer)
                transfer.progress(host)
            else:
                del sockets[sock]
                try: other.shutdown(socket.SHUT_WR)
                except OSError: pass
    return 'closed'


def explicit_relay(client, peer, host):
    if host != PROXY_HOST or not enabled():
        return
    connection_id = secrets.token_hex(8)
    event('online',host,'connected',connection_id=connection_id)
    relay_logged(client,peer,host,connection_id)


def relay_logged(client, peer, host, connection_id=None):
    transfer=Transfer(connection_id,host)
    try: outcome=relay(client,peer,transfer=transfer,host=host)
    except OSError as exc: outcome='io_timeout' if isinstance(exc,TimeoutError) else 'io_error'
    event('online',host,outcome,transfer=transfer.snapshot(),connection_id=connection_id)


# Reserve account capacity during content traffic bursts.
HELLO_LIMIT = 65536
class NativeSlots:
    def __init__(self):
        self.lock = threading.Lock()
        self.active = 0
        self.content_active = 0

    def acquire(self, host):
        if not admitted(host): return False
        with self.lock:
            if self.active >= MAX_NATIVE_SESSIONS: return False
            if host in CONTENT_HOSTS:
                if self.content_active >= MAX_NATIVE_CONTENT_SESSIONS: return False
                self.content_active += 1
            self.active += 1
            return True

    def release(self, host):
        with self.lock:
            if (host not in TUNNEL_HOSTS or self.active <= 0 or
                    (host in CONTENT_HOSTS and not self.content_active) or
                    (host in AUTH_HOSTS and self.active == self.content_active)):
                raise RuntimeError('unbalanced native slot release')
            if host in CONTENT_HOSTS: self.content_active -= 1
            self.active -= 1

NATIVE_SLOTS = NativeSlots()

def client_hello_name(raw):
    """Return (complete, SNI); support fragmented TLS handshake records."""
    offset=0; hello=bytearray()
    try:
        while offset+5<=len(raw):
            if raw[offset]!=22 or raw[offset+1]!=3:return True,None
            length=int.from_bytes(raw[offset+3:offset+5],'big')
            if not 0<length<=18432:return True,None
            end=offset+5+length
            if end>len(raw):return False,None
            hello.extend(raw[offset+5:end]);offset=end
            if len(hello)<4:continue
            if hello[0]!=1:return True,None
            size=int.from_bytes(hello[1:4],'big')
            if size>HELLO_LIMIT-4:return True,None
            if len(hello)<size+4:continue
            body=bytes(hello[4:4+size]);pos=34
            def take(n):
                nonlocal pos
                if pos+n>len(body):raise ValueError('truncated hello')
                data=body[pos:pos+n];pos+=n;return data
            def vector(n):return take(int.from_bytes(take(n),'big'))
            vector(1);vector(2);vector(1)
            if pos==len(body):return True,None
            ext=vector(2)
            if pos!=len(body):return True,None
            names=[];i=0
            while i<len(ext):
                if i+4>len(ext):return True,None
                kind=int.from_bytes(ext[i:i+2],'big');n=int.from_bytes(ext[i+2:i+4],'big');i+=4
                if i+n>len(ext):return True,None
                value=ext[i:i+n];i+=n
                if kind!=0:continue
                if len(value)<5 or int.from_bytes(value[:2],'big')!=len(value)-2:return True,None
                j=2
                while j<len(value):
                    if j+3>len(value):return True,None
                    typ=value[j];m=int.from_bytes(value[j+1:j+3],'big');j+=3
                    if j+m>len(value):return True,None
                    if typ==0:names.append(value[j:j+m].decode('ascii').lower())
                    j+=m
            return True,names[0] if len(names)==1 else None
        return False,None
    except (ValueError,UnicodeError,IndexError):return True,None


def peek_name(sock):
    """Inspect only visible ClientHello SNI without consuming bytes."""
    deadline=time.monotonic()+3;host=None
    try:
        while time.monotonic()<deadline:
            sock.settimeout(max(.01,deadline-time.monotonic()))
            raw=sock.recv(HELLO_LIMIT,socket.MSG_PEEK)
            if not raw:return False
            done,host=client_hello_name(raw)
            if done or len(raw)>=HELLO_LIMIT:break
            time.sleep(.01)
        else:return False
    except OSError:return False
    return host


def native_account(sock):
    """Relay the configured exact-host SNI in Secure mode; other SNI stays local."""
    if not enabled():return False
    host=peek_name(sock)
    if not admitted(host):return False
    connection_id=secrets.token_hex(8)
    if not NATIVE_SLOTS.acquire(host):
        event('online',host,'capacity_limit',connection_id=connection_id);return True
    connected=False
    try:
        with connect_public(host) as upstream:
            connected=True;event('online',host,'connected',connection_id=connection_id)
            relay_logged(sock,upstream,host,connection_id)
    except OSError as exc:event('online',host,('io_timeout' if isinstance(exc,TimeoutError) else 'io_error') if connected else 'unavailable',connection_id=connection_id)
    finally:NATIVE_SLOTS.release(host)
    return True


if __name__=='__main__':
    raise SystemExit('Use razer status.')
