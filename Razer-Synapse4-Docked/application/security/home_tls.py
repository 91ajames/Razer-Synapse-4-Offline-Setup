"""Issue and renew the Data Farm certificate under the existing local CA."""
import secrets, ssl, tempfile
from pathlib import Path
import certificates as cert
import vault
from operation import exclusive

def portal_hosts():
    return (vault.PORTAL_NAME,)

def tls_context(ca=Path('/ca'),dest=Path('/tls/vault')):
    vault.feedback.directory(dest)
    leaf=dest/'portal-fixed.crt';key=dest/'portal-fixed.key';cac=ca/'ca.crt'
    dns=portal_hosts();sans=['DNS:'+h for h in dns]
    def verified(p):
        try:
            decoded=ssl._ssl._test_decode_cert(str(p))
            expected={('DNS',h) for h in dns}
            return set(decoded.get('subjectAltName',()))==expected and all(cert.valid('verify','-CAfile',cac,'-purpose','sslserver','-verify_hostname',h,p) for h in dns)
        except (OSError,ValueError):return False
    def good():
        return cert.matching_pair(leaf,key) and cert.valid('x509','-checkend',30*86400,'-noout','-in',leaf) and verified(leaf)
    with exclusive(ca/'.certificate.lock'):
        from external_tls import finish_reset
        finish_reset(ca,dest.parent)
        if not cert.valid('x509','-checkend',366*86400,'-noout','-in',cac) or not cert.matching_pair(cac,ca/'ca.key'):raise OSError('dashboard CA invalid or expiring; explicit CA maintenance required')
        if not good():
            with tempfile.TemporaryDirectory(dir=dest) as d:
                p=Path(d);k=p/'key';c=p/'cert';csr=p/'csr';ext=p/'ext'
                ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName='+','.join(sans)+'\n')
                cert.openssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=Synapse 4 Offline Data Farm','-keyout',k,'-out',csr,quiet=True)
                cert.openssl('x509','-req','-in',csr,'-CA',cac,'-CAkey',ca/'ca.key','-set_serial','0x'+secrets.token_hex(16),'-days','365','-sha256','-extfile',ext,'-out',c,quiet=True)
                if not cert.matching_pair(c,k) or not verified(c):raise OSError('dashboard certificate verification failed')
                k.chmod(0o600);k.replace(key);c.replace(leaf);vault.syncdir(dest)
        return cert.server_context(leaf,key,cac)

