"""Shared certificate and TLS context validation helpers. No system trust changes."""
import re
import ssl
import subprocess
import tempfile
from pathlib import Path

def openssl(*args, quiet=False):
    return subprocess.run(['openssl', *map(str,args)], check=True, stdout=subprocess.DEVNULL if quiet else None, stderr=subprocess.DEVNULL if quiet else None)

def valid(*args):
    return subprocess.run(['openssl', *map(str,args)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

def matching_pair(cert,key):
    try:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
        return True
    except (OSError,ssl.SSLError): return False

def public_pem(path):
    """Accept exactly one public PEM certificate; never append arbitrary file data."""
    raw=Path(path).read_bytes().strip()
    if not re.fullmatch(rb'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END CERTIFICATE-----',raw):
        raise ValueError('Expected one public PEM certificate')
    return ssl.DER_cert_to_PEM_cert(ssl.PEM_cert_to_DER_cert(raw.decode('ascii'))).encode('ascii')


def server_context(leaf,key,ca):
    """Load leaf + public root in wire order, leaving originals untouched."""
    chain=public_pem(leaf)+public_pem(ca)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    # /tmp is a private-file-capable tmpfs in the read-only production container.
    # OpenSSL copies the chain into the context; unlink it immediately after loading.
    with tempfile.NamedTemporaryFile(prefix='mirror-chain-',suffix='.pem') as f:
        f.write(chain);f.flush()
        ctx.load_cert_chain(f.name,key)
    return ctx

if __name__ == "__main__":
    raise SystemExit("Use the supervised certificate worker (razerctl up).")
