"""Production HTTP/HTTPS listener pair and privacy-safe diagnostics."""
import os, threading, signal, hashlib, hmac, json
from pathlib import Path, PurePosixPath
import data_farm
import host_policy as policy
import external_tls, server, feedback, diagnostics, scheduler, bypass
from service import READY
from log_display import message


class Handler(data_farm.Metered,policy.TypedHandler):
    def local_http_request(self,host):
        if self.command=='CONNECT':
            from tools import firmware_proxy
            return firmware_proxy.connect(self,firmware_proxy.preference(),bypass.enabled,
                bypass._dial_public,bypass.peek_name,bypass.explicit_relay)
        import dns_lists
        if dns_lists.ipv4_host(host):
            import dashboard_http
            if dashboard_http.local_portal(self,host):return True
        if dns_lists.list_host(host) and data_farm.home_http(self,named=host==dns_lists.LOCAL_HOST):return True
        return dns_lists.handle(self,host)
    def feedback_post(self):
        return (self.command=='POST' and self.path==feedback.ENDPOINT and
                self.headers.get_all('Host',[]) in (['apps.razer.com'],['apps.razer.com:443'],['apps.razer.com:8443']))
    def reply(self, code, headers=()):
        if code==403 and not external_tls.diagnostic_request(self) and self.feedback_post():
            self.close_connection=True
            body=json.dumps({'local_saved':False,'sent_to_razer':False,'message':'Feedback is offline. Online submission is not available.'}).encode('utf-8')
            self.send_response(403);self.send_header('Content-Type','application/json; charset=utf-8')
            self.send_header('Cache-Control','no-store');self.send_header('Connection','close')
            self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body);return
        return super().reply(code,headers)
    def handle_expect_100(self):
        if external_tls.diagnostic_request(self):return super().handle_expect_100()
        if self.feedback_post() and (not feedback.intake_enabled() or policy.STRICT_PRIVACY(self.path,self.headers,self.host())):
            self.reply(403);return False
        return super().handle_expect_100()
    def do_POST(self):
        if policy.STRICT_PRIVACY(self.path,self.headers,self.host()):
            self.close_connection=True; self.reply(403); return
        if self.path==feedback.ENDPOINT and self.host()=='apps.razer.com' and feedback.intake_enabled():
            return feedback.submit(self)
        return super().do_POST()
    def log_request(self,code='-',size='-'):
        super().log_request(code,size)
        if not getattr(self,'farm_read',False) and not external_tls.diagnostic_request(self):feedback.diagnostic(self.command,code,getattr(self,'privacy_category',None))

class HTTP(diagnostics.DiagnosticHTTP):
    def __init__(self,*args):
        super().__init__(*args)
        self.RequestHandlerClass=Handler
        self.home_slots=threading.BoundedSemaphore(8)
        self.home_lock=threading.Lock()
        self.auth=None
class TLS(policy.CookieTLS):
    def __init__(self,address,tls):
        super().__init__(address,tls)
        self.RequestHandlerClass=Handler
        self.home_slots=threading.BoundedSemaphore(8)
        self.home_lock=threading.Lock()
        self.auth=None

    def finish_request(self,request,address):
        # Home has its own certificate and handler. Only explicit file deliveries count.
        if getattr(request,'mirror_name',None)!='razer.home.arpa':
            return super().finish_request(request,address)
        if not self.home_slots.acquire(False):return
        try:
            import dashboard_http
            request.settimeout(20)
            dashboard_http.Handler(request,address,self)
        finally:
            self.home_slots.release()

    def process_request_thread(self,request,address):
        if bypass.native_account(request):
            self.shutdown_request(request);return
        super().process_request_thread(request,address)

def serve(grouping=True):
    policy.typed_install()
    if grouping: diagnostics.describe=describe
    tls=external_tls.ExternalTLS(Path('/tls'))
    tls.reload_home()
    dedicated=bool(os.getenv('MIRROR_BRIDGE_IP') or os.getenv('MIRROR_LAN_IP'))
    http=HTTP(('0.0.0.0',80 if dedicated else 8080))
    http.tls=tls  # Share the verified host set across both listeners and certificate renewals.
    try: secure=TLS(('0.0.0.0',443 if dedicated else 8443),tls)
    except BaseException: http.server_close();raise
    stop=threading.Event()
    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:stop.set())
    def poll():
        while not stop.wait(10):
            tls.reload()
            tls.reload_home()
    def reload_overlays():
        for loader in server.activation.loaders():loader.current()
    def overlay():
        while not stop.is_set():
            reload_overlays();stop.wait(2)
    threads=[threading.Thread(target=http.serve_forever,daemon=True),threading.Thread(target=secure.serve_forever,daemon=True),threading.Thread(target=poll,daemon=True)]
    if server.OVERLAY_ENABLED:
        reload_overlays();threads.append(threading.Thread(target=overlay,daemon=True))
    def log_events():
        while not stop.wait(1):
            diagnostics.flush_repeats()
            data_farm.flush()
            if bypass.enabled(): bypass.flush_events()
    threads.append(threading.Thread(target=log_events,daemon=True))
    try:
        for t in threads:t.start()
        message('HOSTING','Data Farm ready | https://razer.home.arpa/')
        scheduler.status(READY,{'pid':os.getpid()});message('HOSTING','HTTP and HTTPS ready | Detailed diagnostics '+('enabled' if diagnostics.extended_enabled() else 'disabled'));diagnostics.emit('startup',category='diagnostics_enabled',**({'public_catalog_count':len(diagnostics.PUBLIC)} if diagnostics.extended_enabled() else {}))
        while not stop.wait(.5):
            if not all(t.is_alive() for t in threads): raise RuntimeError('hosting thread exited')
    finally:
        stop.set();READY.unlink(missing_ok=True)
        for srv in (http,secure):srv.shutdown();srv.server_close()
        diagnostics.flush_repeats(force=True)
        data_farm.flush()
        if bypass.enabled():bypass.flush_events()

KEY=os.urandom(32)
SUFFIXES=frozenset(('.js','.json','.ico','.svg','.png','.jpg','.webm','.mp4','.map','.css','.html','.exe','.zip','.dll','.jws','.msi','.woff','.woff2'))

def describe(handler,status):
    info=policy.typed_describe(handler,status)
    if status in (403,404,503) and info.get('host') and not info.get('public_path'):
        path=getattr(handler,'path','').partition('?')[0]
        # Ephemeral grouping never retains raw unknown targets or credentials.
        if (info.get('category') in ('unresolved_resource','integrity_or_availability','recovery_pending','post_disabled')
            and not any(info['credential_headers'].values()) and len(path)<=2048
            and not policy.STRICT_PRIVACY(path,policy.recovery.EmptyHeaders(),info['host'])):
            info['unresolved_group']=hmac.new(KEY,(info['host']+'\0'+path).encode('utf-8','surrogatepass'),hashlib.sha256).hexdigest()[:24]
            suffix=PurePosixPath(path).suffix.lower()
            info['resource_kind']=suffix if suffix in SUFFIXES else 'other'
    return info


def main():
    serve()

if __name__=='__main__': main()
