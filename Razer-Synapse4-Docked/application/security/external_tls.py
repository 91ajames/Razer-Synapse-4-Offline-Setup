"""External mirror certificates and domain-validated TLS policy."""
from log_display import DOWNLOAD_HOSTS, message, OFFLINE_HOSTS, TELEMETRY_PURPOSES, KINESIS_DIAGNOSTIC_HOST, AWS_KINESIS_HOSTS, AWS_KINESIS_HOST
import os, ssl, subprocess, tempfile, sys
from pathlib import Path
import certificates as c
import https_server as https
import server
from operation import exclusive, graceful_signals, sync_directory

NAMES = tuple(sorted(server.HOSTS))
OBSERVATION_HOSTS = frozenset(TELEMETRY_PURPOSES)
PRIMARY_NAMES = frozenset(NAMES) | OBSERVATION_HOSTS
DENIED_HOSTS = OBSERVATION_HOSTS | OFFLINE_HOSTS
TLS_NAMES = PRIMARY_NAMES | OFFLINE_HOSTS | DOWNLOAD_HOSTS
# Certificate coverage is not a routing grant:
# only TLS_NAMES are admitted by the local SNI callback.
SAN_NAMES = tuple(sorted((*PRIMARY_NAMES, 'id.razer.com')))
PRE_REGIONAL_SAN_NAMES = tuple(n for n in SAN_NAMES if n not in AWS_KINESIS_HOSTS-{AWS_KINESIS_HOST})


def expected_sans(names):
    return {f'DNS:{n}' for n in (*names,'localhost')} | {'IP Address:127.0.0.1'}


def verify_leaf(cert, ca, *, allow_legacy=False):
    return bool(verified_hosts(cert, ca, allow_legacy=allow_legacy))


def verified_hosts(cert, ca, *, allow_legacy=False):
    """Exact local destinations covered by the successfully verified leaf."""
    output=subprocess.check_output(['openssl','x509','-in',str(cert),'-noout','-ext','subjectAltName'],text=True)
    actual={x.strip() for x in output.split('\n',1)[1].replace('\n','').split(',') if x.strip()}
    if actual==expected_sans(SAN_NAMES): names=SAN_NAMES
    elif allow_legacy and actual==expected_sans(NAMES): names=NAMES
    elif allow_legacy and actual==expected_sans((*NAMES,'id.razer.com')): names=(*NAMES,'id.razer.com')
    elif allow_legacy and actual==expected_sans((*NAMES,'id.razer.com',KINESIS_DIAGNOSTIC_HOST)): names=(*NAMES,'id.razer.com',KINESIS_DIAGNOSTIC_HOST)
    elif allow_legacy and actual==expected_sans(PRE_REGIONAL_SAN_NAMES): names=PRE_REGIONAL_SAN_NAMES
    else: return frozenset()
    if (all(c.valid('verify','-CAfile',ca,'-purpose','sslserver','-verify_hostname',n,cert) for n in (*names,'localhost'))
            and c.valid('verify','-CAfile',ca,'-verify_ip','127.0.0.1',cert)):
        return PRIMARY_NAMES.intersection(names)
    return frozenset()

def check_offline(leaf, key, root):
    """The additional server identity is valid only for the exact offline and download names."""
    if any(p.is_symlink() or not p.is_file() for p in (leaf, key, root)):
        return False
    actual = ssl._ssl._test_decode_cert(str(leaf)).get('subjectAltName', ())
    return (len(actual) == len(OFFLINE_HOSTS | DOWNLOAD_HOSTS)
            and set(actual) == {('DNS', n) for n in OFFLINE_HOSTS | DOWNLOAD_HOSTS}
            and c.matching_pair(leaf, key)
            and c.valid('verify', '-CAfile', root, '-purpose', 'sslserver', leaf))


def issue_offline(ca, tls):
    """Reuse the local CA. Leave the public resource and dashboard files intact."""
    leaf, key = tls/'offline.crt', tls/'offline.key'
    root = ca/'ca.crt'
    if leaf.is_symlink() or key.is_symlink():
        raise OSError('Invalid offline certificate path')
    try:
        if check_offline(leaf, key, root) and c.valid('x509', '-checkend', 30*86400, '-noout', '-in', leaf):
            key.chmod(0o600)
            return
    except (ValueError, OSError):
        pass
    with tempfile.TemporaryDirectory(dir=tls) as directory:
        d = Path(directory)
        k, csr, f, ext = (d/n for n in ('key', 'request', 'leaf', 'ext'))
        ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
                       'extendedKeyUsage=serverAuth\nsubjectAltName=' + ','.join('DNS:'+h for h in sorted(OFFLINE_HOSTS | DOWNLOAD_HOSTS)) + '\n')
        c.openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Local offline responses',
                  '-keyout', k, '-out', csr, quiet=True)
        c.openssl('x509', '-req', '-in', csr, '-CA', root, '-CAkey', ca/'ca.key',
                  '-set_serial', '0x'+os.urandom(16).hex(), '-days', '365', '-sha256',
                  '-extfile', ext, '-out', f, quiet=True)
        if not check_offline(f, k, root):
            raise OSError('Offline certificate verification failed')
        k.chmod(0o600)
        k.replace(key)
        f.replace(leaf)
        sync_directory(tls)


# A committed private staging directory is a durable forward-recovery journal.
# Readers retain their last valid TLS context while the files are replaced.
PRIMARY_RESET_FILES=('ca/ca.key','ca/ca.crt','tls/server.key','tls/server.crt','tls/ca.crt','tls/vault/portal-fixed.key','tls/vault/portal-fixed.crt')


OFFLINE_FILES=('tls/offline.key','tls/offline.crt')
RESET_FILES=PRIMARY_RESET_FILES+OFFLINE_FILES

def validate_reset(stage):
    for directory in (stage/'ca',stage/'tls',stage/'tls/vault'):
        if directory.is_symlink() or not directory.is_dir() or directory.stat().st_mode&0o077:raise OSError('unsafe staged certificate directory')
    # An older transaction can be completed before the next regular issuance.
    files = RESET_FILES if any((stage/n).exists() or (stage/n).is_symlink() for n in OFFLINE_FILES) else PRIMARY_RESET_FILES
    for name in files:
        path=stage/name
        if path.is_symlink() or not path.is_file() or path.stat().st_mode&0o077:raise OSError('invalid staged certificate file')
    root=stage/'ca/ca.crt';tls=stage/'tls';portal=tls/'vault/portal-fixed.crt'
    if not c.matching_pair(root,stage/'ca/ca.key') or not c.valid('x509','-checkend',366*86400,'-noout','-in',root):raise OSError('invalid staged CA')
    if (tls/'ca.crt').read_bytes()!=root.read_bytes() or not verify_leaf(tls/'server.crt',root):raise OSError('invalid staged hosting certificate')
    if set(ssl._ssl._test_decode_cert(str(portal)).get('subjectAltName',()))!={('DNS','razer.home.arpa')} or not c.valid('verify','-CAfile',root,'-purpose','sslserver','-verify_hostname','razer.home.arpa',portal):raise OSError('invalid staged portal certificate')
    c.server_context(tls/'server.crt',tls/'server.key',root)
    c.server_context(portal,tls/'vault/portal-fixed.key',root)
    if files == RESET_FILES and not check_offline(tls/'offline.crt',tls/'offline.key',root):
        raise OSError('Invalid staged offline certificate')
    return files

def publish_reset_file(source,destination):
    if destination.parent.is_symlink() or destination.is_symlink():raise OSError('unsafe certificate destination')
    if not destination.parent.exists():
        destination.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        sync_directory(destination.parent.parent)
    with tempfile.TemporaryDirectory(prefix='.ca-write-',dir=destination.parent) as folder:
        temp=Path(folder)/'file'
        with temp.open('xb') as f:
            os.fchmod(f.fileno(),0o600);f.write(source.read_bytes());f.flush();os.fsync(f.fileno())
        os.replace(temp,destination);sync_directory(destination.parent)

def finish_reset(ca,tls):
    """Complete only a previously authorized, validated journal; caller holds CA lock."""
    stage=ca/'.reset-pending'
    if not stage.exists() and not stage.is_symlink():return False
    if stage.is_symlink() or not stage.is_dir() or stage.stat().st_mode&0o077:raise OSError('unsafe CA reset journal')
    for name in validate_reset(stage):
        role,relative=name.split('/',1)
        publish_reset_file(stage/name,(ca if role=='ca' else tls)/relative)
    # Rename the completed journal before cleanup, so an interruption during
    # deletion cannot leave a partially deleted pending transaction.
    with tempfile.TemporaryDirectory(prefix='.reset-complete-',dir=ca) as folder:
        stage.rename(Path(folder)/'completed');sync_directory(Path(folder));sync_directory(ca)
    message('CERTIFICATES','Authorized CA reset completed')
    return True

def reset_ca(ca,tls):
    """Stage all TLS identities, then commit under the ordinary CA lock."""
    import home_tls
    ca,tls=Path(ca),Path(tls)
    os.umask(0o077)
    with exclusive(ca/'.certificate.lock'):
        if finish_reset(ca,tls):return
        # Generate and validate privately before touching active certificates.
        with tempfile.TemporaryDirectory(prefix='.reset-stage-',dir=ca) as folder:
            stage=Path(folder)/'new';stage.mkdir(mode=0o700)
            issue(stage/'ca',stage/'tls',report_reuse=False,announce=False)
            home_tls.tls_context(stage/'ca',stage/'tls'/'vault')
            validate_reset(stage)
            for name in RESET_FILES:
                with (stage/name).open('rb') as f:os.fsync(f.fileno())
            for path in (stage/'tls/vault',stage/'tls',stage/'ca',stage):sync_directory(path)
            stage.rename(ca/'.reset-pending');sync_directory(Path(folder));sync_directory(ca)
        finish_reset(ca,tls)

def issue(ca,tls, *, report_reuse=True,announce=True):
    os.umask(0o077); ca.mkdir(parents=True,exist_ok=True); tls.mkdir(parents=True,exist_ok=True)
    finish_reset(ca,tls)
    key,cert=ca/'ca.key',ca/'ca.crt'; leaf,leafkey=tls/'server.crt',tls/'server.key'
    if key.exists()!=cert.exists(): raise RuntimeError('Incomplete external CA; restore pair, no automatic replacement')
    if not key.exists():
        with tempfile.TemporaryDirectory(dir=ca) as d:
            k,p=Path(d)/'key',Path(d)/'cert'
            c.openssl('req','-x509','-newkey','rsa:3072','-nodes','-sha256','-days','3650','-subj','/CN=Razer Synapse 4 Offline Mirror CA','-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',k,'-out',p,quiet=True)
            k.replace(key); p.replace(cert)
    if not c.matching_pair(cert,key) or not c.valid('x509','-checkend',366*86400,'-noout','-in',cert): raise RuntimeError('External CA invalid or expiring; explicit maintenance required')
    reuse=False
    if leaf.is_file() and leafkey.is_file():
        try: reuse=c.matching_pair(leaf,leafkey) and c.valid('x509','-checkend',30*86400,'-noout','-in',leaf) and verify_leaf(leaf,cert)
        except (OSError,ValueError,IndexError,subprocess.CalledProcessError): pass
    if not reuse:
        with tempfile.TemporaryDirectory(dir=tls) as d:
            p=Path(d); k=p/'key'; f=p/'cert'; req=p/'csr'; ext=p/'ext'
            ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName='+','.join([f'DNS:{n}' for n in (*SAN_NAMES,'localhost')]+['IP:127.0.0.1'])+'\n')
            c.openssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=Razer Synapse 4 Offline Mirror','-keyout',k,'-out',req,quiet=True)
            c.openssl('x509','-req','-in',req,'-CA',cert,'-CAkey',key,'-set_serial','0x'+os.urandom(16).hex(),'-days','365','-sha256','-extfile',ext,'-out',f,quiet=True)
            if not verify_leaf(f,cert) or not c.matching_pair(f,k): raise RuntimeError('Issued certificate failed validation')
            k.replace(leafkey); f.replace(leaf)
    if not (tls/'ca.crt').is_file() or (tls/'ca.crt').read_bytes()!=cert.read_bytes():
        with tempfile.TemporaryDirectory(dir=tls) as d:
            p=Path(d)/'ca.crt'; p.write_bytes(cert.read_bytes()); p.replace(tls/'ca.crt')
    key.chmod(0o600); leafkey.chmod(0o600)
    issue_offline(ca, tls)
    if announce and (report_reuse or not reuse):
        message('CERTIFICATES','External certificate '+('reused' if reuse else 'issued'))

class ExternalTLS(https.ReloadingTLS):
    def signature(self):
        import hashlib
        return super().signature() + tuple(hashlib.sha256((self.directory/n).read_bytes()).digest()
                                           for n in ('offline.crt', 'offline.key'))

    def reload_home(self):
        """The home listener shares only the fixed, separately issued portal leaf."""
        folder=self.directory/'vault'
        leaf,key,ca=folder/'portal-fixed.crt',folder/'portal-fixed.key',self.directory/'ca.crt'
        def signature():
            return tuple((st.st_ino,st.st_mtime_ns,st.st_size) for st in (p.stat() for p in (leaf,key,ca)))
        with self.lock:
            try:
                before=signature()
                if before==getattr(self,'home_fingerprint',None):return False
                if (set(ssl._ssl._test_decode_cert(str(leaf)).get('subjectAltName',()))!={('DNS','razer.home.arpa')}
                        or not c.valid('verify','-CAfile',ca,'-purpose','sslserver','-verify_hostname','razer.home.arpa',leaf)):
                    raise ValueError('Invalid home certificate')
                ctx=c.server_context(leaf,key,ca)
                if signature()!=before:raise ValueError('Home certificate changed during read')
            except (OSError,ValueError,subprocess.CalledProcessError):
                if getattr(self,'home_context',None) is None:raise
                return False
            self.home_context=ctx
            self.home_fingerprint=before
            return True

    def reload(self):
        with self.lock:
            try:
                before=self.signature()
                if before==self.fingerprint: return False
                covered=verified_hosts(self.directory/'server.crt',self.directory/'ca.crt',allow_legacy=True)
                if not covered: raise ValueError('SAN mismatch')
                ctx=https.tls_context(self.directory)
                leaf,key,root=(self.directory/n for n in ('offline.crt','offline.key','ca.crt'))
                if not check_offline(leaf,key,root):
                    raise ValueError('Offline TLS identity mismatch')
                local=c.server_context(leaf,key,root)
                from optional_domains import DOMAINS
                known_rejections=frozenset(DOMAINS)|{'razerid.razer.com'}
                def sni(sock,name,context):
                    if name=='razer.home.arpa' and getattr(self,'home_context',None) is not None:
                        sock.context=self.home_context
                        sock.mirror_name=name
                        return
                    if name in DOWNLOAD_HOSTS or name in OFFLINE_HOSTS:
                        sock.context=local
                        sock.mirror_name=name
                        sock.mirror_covered=True
                        return
                    if name not in PRIMARY_NAMES:
                        if name in known_rejections:sock.mirror_rejected_name=name
                        return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
                    sock.mirror_name=name
                    sock.mirror_covered=name in covered
                ctx.set_servername_callback(sni)
                if self.signature()!=before: raise ValueError('TLS pair changed during read')
            except (OSError,ValueError,IndexError,subprocess.CalledProcessError):
                if self.context is None: raise
                return False
            self.context=ctx; self.fingerprint=before
            self.meter_names=covered | OFFLINE_HOSTS | DOWNLOAD_HOSTS
            return True

def diagnostic_request(handler):
    # Conflicting SNI and duplicate Host fields must also enter this restricted path.
    headers=getattr(handler,'headers',None)
    hosts=headers.get_all('Host',[]) if headers is not None else []
    return (getattr(handler.connection,'mirror_name',None) in DENIED_HOSTS or
            any(h.lower().removesuffix(':443').removesuffix(':80').removesuffix(':8443') in DENIED_HOSTS for h in hosts))

class ClientHandler(server.Handler):
    def local_http_request(self,host):
        # Only the unified hosting worker opts into the fixed local list routes.
        return False
    def handle_expect_100(self):
        if diagnostic_request(self):
            self.close_connection=True; self.reply(403,[('Connection','close')]); return False
        return super().handle_expect_100()
    def parse_request(self):
        if not super().parse_request(): return False
        hosts=self.headers.get_all('Host',[])
        secure=isinstance(self.connection,ssl.SSLSocket)
        host=hosts[0].lower().removesuffix(':443' if secure else ':80') if len(hosts)==1 else ''
        if diagnostic_request(self):
            self.close_connection=True
            self.reply(403,[('Connection','close')]); return False
        if not secure and self.local_http_request(host): return False
        if secure and host in DOWNLOAD_HOSTS and host == getattr(self.connection,'mirror_name',None):
            from tools import device_guides
            device_guides.serve(self)
            return False
        if host not in NAMES or (secure and host!=getattr(self.connection,'mirror_name',None)):
            self.reply(403); return False
        if server.feedback.privacy(self.path,self.headers,host):
            self.reply(403); return False
        return True
    def do_POST(self): self.close_connection=True; self.reply(403)

class MirrorHTTP(server.ThreadingHTTPServer):
    def __init__(self,address): super().__init__(address,ClientHandler)

class MirrorTLS(https.TLSHTTPServer):
    def __init__(self,address,tls): super().__init__(address,ClientHandler,tls)

def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ('cert','scheduled-cert','renew'):
        raise SystemExit('Certificate operations only; use the supervised hosting worker for serving.')
    cmd=sys.argv[1]
    if cmd in ('cert','scheduled-cert'):
        graceful_signals(); ca=Path('/ca'); ca.mkdir(exist_ok=True)
        with exclusive(ca/'.certificate.lock'): issue(ca,Path('/tls'),report_reuse=cmd=='cert')
    elif cmd=='renew':
        import scheduler, signal
        signal.signal(signal.SIGTERM,lambda *_:scheduler.STOP.set()); signal.signal(signal.SIGINT,lambda *_:scheduler.STOP.set())
        return scheduler.schedule('external-certificates',Path('/ca'),86400,300,command=[sys.executable,'external_tls.py','scheduled-cert'])
    else: raise ValueError('unknown command')
    return 0
if __name__=='__main__': sys.exit(main())
