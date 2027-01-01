"""TLS context reload: established sessions retain their original context."""
import hashlib
import ssl
import subprocess
import threading
from pathlib import Path
import certificates
from server import ThreadingHTTPServer

def tls_context(directory):
    return certificates.server_context(directory/'server.crt',directory/'server.key',directory/'ca.crt')

class ReloadingTLS:
    def __init__(self,directory):
        self.directory=Path(directory); self.lock=threading.Lock(); self.context=None; self.fingerprint=None
        self.reload()
    def signature(self):
        return tuple(hashlib.sha256((self.directory/name).read_bytes()).digest() for name in ('server.crt','server.key','ca.crt'))
    def reload(self):
        with self.lock:
            try:
                before=self.signature()
                if before==self.fingerprint: return False
                subprocess.run(["openssl","verify","-CAfile",str(self.directory/"ca.crt"),"-verify_hostname","localhost",str(self.directory/"server.crt")],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                ctx=tls_context(self.directory)
                if self.signature()!=before: raise ValueError('TLS pair changed during read')
            except (OSError,ValueError,ssl.SSLError,subprocess.CalledProcessError):
                if self.context is None: raise
                print('TLS | reload deferred; retaining last working context',flush=True)
                return False
            self.context=ctx; self.fingerprint=before
            print('TLS | context loaded',flush=True); return True
    def current(self):
        with self.lock: return self.context

class TLSHTTPServer(ThreadingHTTPServer):
    def __init__(self,address,handler,tls): self.tls=tls; super().__init__(address,handler)
    def process_request_thread(self,request,address):
        try:
            request.settimeout(30)
            wrapped=self.tls.current().wrap_socket(request,server_side=True)
        except (OSError,ssl.SSLError):
            self.shutdown_request(request); return
        super().process_request_thread(wrapped,address)

if __name__ == '__main__':
    raise SystemExit('Use the supervised hosting worker (razerctl up).')
