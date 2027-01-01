"""Read-only indexed HTTP delivery with verified public aliases. No upstream access."""
import hashlib
import data_farm
import io
import errno
import socket
import json
import mimetypes
import os
import re
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer as _ThreadingHTTPServer
from urllib.parse import urlsplit
import compatibility
import feedback
import dynamic_compatibility as dynamic
import activation
class ThreadingHTTPServer(_ThreadingHTTPServer):
    """Container listeners prefer dual stack; IPv4-only hosts remain supported."""
    def __init__(self,address,handler,bind_and_activate=True):
        if address[0]=='0.0.0.0' and socket.has_dualstack_ipv6():
            self.address_family=socket.AF_INET6
            try:
                super().__init__(('::',address[1]),handler,bind_and_activate);return
            except OSError as exc:
                if exc.errno not in (errno.EAFNOSUPPORT,errno.EADDRNOTAVAIL,errno.EPROTONOSUPPORT,errno.ENOPROTOOPT):raise
                self.address_family=socket.AF_INET
        elif ':' in address[0]:self.address_family=socket.AF_INET6
        super().__init__(address,handler,bind_and_activate)
    def server_bind(self):
        if self.address_family==socket.AF_INET6:self.socket.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0)
        super().server_bind()

OVERLAY_ENABLED=os.getenv("MIRROR_OVERLAY_ENABLED","0")=="1"

ROOT = Path(os.environ.get('RAZER_DATA_DIR', '/data')) / 'Resources'
HOSTS = frozenset(('cdn.razersynapse.com','manifest-assets.razersynapse.com','discovery.razerapi.com','discovery3.razerapi.com','manifest.razerapi.com','manifest3.razerapi.com','app-assets.razer.com','apps.razer.com'))
INDEXES = ('api_integrity.json','package_integrity.json','visual_integrity.json')

def resolve_baseline(host, target):
    if host not in HOSTS or not target.startswith('/') or target.startswith('//') or '#' in target or len(target)>8192:
        return None
    url = 'https://' + host + target
    for index in INDEXES:
        try:
            records = json.loads((ROOT/index).read_text(encoding='utf-8'))
        except FileNotFoundError:
            continue
        key = target if index.startswith('visual') else url
        rec = records.get(key)
        if not isinstance(rec,dict) or rec.get('source') != url:
            continue
        if index.startswith('api'):
            path = ROOT / host / (hashlib.sha256(url.encode()).hexdigest()+'.json')
        elif index.startswith('package') and host == 'apps.razer.com':
            path = ROOT / host / (hashlib.sha256(url.encode()).hexdigest()+'.resource')
        else:
            path = ROOT / host / urlsplit(url).path.lstrip('/')
        path = path.resolve()
        if not path.is_relative_to((ROOT/host).resolve()) or not path.is_relative_to(ROOT.resolve()):
            raise ValueError('unsafe indexed path')
        return path, rec, index
    return None

def resolve_exact(host,target):
    if OVERLAY_ENABLED:
        url='https://'+host+target
        for loader in activation.loaders():
            item=loader.rows.get(url)
            if item is not None:return item
    return resolve_baseline(host,target)

def alias_candidates(url):
    yield from compatibility.candidates(url)
    item=dynamic.candidate(url,ROOT.parent,compatibility.RULES)
    if item: yield item

def resolve(host, target):
    exact=resolve_exact(host,target)
    if exact is not None: return exact
    if host not in HOSTS or not target.startswith('/') or target.startswith('//') or '#' in target or len(target)>8192: return None
    catalog=compatibility.canonical_product_catalog('https://'+host+target)
    if catalog:
        item=resolve_exact(host,catalog.removeprefix('https://'+host))
        if item and item[2]=='api_integrity.json' and item[1].get('source')==catalog and item[1].get('status',200)==200:return item
    for url in compatibility.release_api_candidates('https://'+host+target):
        item=resolve_exact(host,url.removeprefix('https://'+host))
        if item and item[2]=='api_integrity.json' and item[1].get('status',200)==200: return item
    canonical=compatibility.canonical_release_api('https://'+host+target)
    if canonical and canonical!='https://'+host+target:
        item=resolve_exact(host,canonical.removeprefix('https://'+host))
        if item and item[2]=='api_integrity.json' and item[1].get('source')==canonical and item[1].get('status',200)==200: return item
    for url,algorithm,digest in alias_candidates('https://'+host+target):
        target_url=url.removeprefix('https://'+host)
        item=resolve_exact(host,target_url)
        options=[item]
        # Historical digest-qualified aliases can still refer to the original mirror.
        if OVERLAY_ENABLED and algorithm is not None:
            base_item=resolve_baseline(host,target_url)
            if base_item!=item: options.append(base_item)
        for item in options:
            if item is None: continue
            path,rec,index=item
            if index!='package_integrity.json' or rec.get('status',200)!=200: continue
            if algorithm=='md5-sha256':
                with path.open('rb') as stream:
                    if dynamic.matches_open(stream,rec,digest): return item
            elif compatibility.matches(path,rec,algorithm,digest): return item
    return None


def parse_range(value, size):
    m = re.fullmatch(r'bytes=(\d{0,20})-(\d{0,20})',value)
    if not m or size == 0 or not any(m.groups()): raise ValueError('range')
    a,b=m.groups()
    if not a:
        if int(b)==0: raise ValueError('range')
        return max(0,size-int(b)),size-1
    start=int(a); end=min(size-1,int(b)) if b else size-1
    if start>=size or end<start: raise ValueError('range')
    return start,end

class Handler(BaseHTTPRequestHandler):
    server_version='RazerMirror/0.20'
    def log_message(self, fmt, *args):
        # Never print raw targets, query strings, credentials or client headers.
        pass
    def log_request(self, code='-', size='-'):
        method=self.command if self.command in {'GET','HEAD','OPTIONS','POST','PUT','PATCH','DELETE'} else 'OTHER'
        print(f'HTTP | {method} | {code} | bytes={size}',flush=True)
        feedback.diagnostic(method,code,getattr(self,'privacy_category',None))
    def reply(self, code, headers=()):
        self.send_response(code)
        for k,v in headers: self.send_header(k,str(v))
        self.send_header('Content-Length','0'); self.end_headers()
    def do_GET(self): self.deliver(False)
    def do_HEAD(self): self.deliver(True)
    def do_OPTIONS(self):
        hosts=self.headers.get_all('Host',[])
        if len(hosts)!=1: self.reply(400); return
        host=hosts[0].lower().removesuffix(':8443').removesuffix(':443')
        self.privacy_category=feedback.privacy(self.path,self.headers,host)
        if self.privacy_category:
            self.reply(403); return
        if not self.path.startswith('/') or self.path.startswith('//') or len(self.path)>8192:
            self.reply(404); return
        try:
            base=compatibility.module_base('https://'+host+self.path)
            if not base: self.reply(404); return
            if self.headers.get_all('Origin',[])!=['https://apps.razer.com'] or self.headers.get_all('Access-Control-Request-Method',[]) not in (['GET'],['HEAD']):
                self.reply(403); return
            fields=self.headers.get_all('Access-Control-Request-Headers',[])
            names=[x.strip().lower() for x in fields[0].split(',')] if len(fields)==1 and fields[0] else []
            if len(fields)>1 or any(x not in {'range','cache-control','pragma','x-customer-header'} for x in names):
                self.reply(403); return
            item=resolve_exact(host,base.removeprefix('https://'+host))
            if not item: self.reply(404); return
            path,rec,index=item
            if index!='package_integrity.json' or rec.get('status',200)!=200: self.reply(404); return
            with path.open('rb') as f:
                if os.fstat(f.fileno()).st_size!=rec.get('bytes') or hashlib.file_digest(f,'sha256').hexdigest()!=rec.get('sha256'):
                    self.reply(503); return
            h=[('Access-Control-Allow-Origin','https://apps.razer.com'),('Access-Control-Allow-Methods','GET, HEAD'),('Access-Control-Max-Age','3000'),('Vary','Origin, Access-Control-Request-Headers, Access-Control-Request-Method')]
            if names: h.append(('Access-Control-Allow-Headers',', '.join(dict.fromkeys(names))))
            self.verified_resource_source=rec.get('source')
            self.reply(200,h)
        except (OSError,ValueError,TypeError,AttributeError): self.reply(503)
    def do_POST(self): feedback.submit(self)
    def do_PUT(self): self.reply(405,[('Allow','GET, HEAD, OPTIONS')])
    do_DELETE=do_PUT
    do_PATCH=do_PUT
    def deliver(self, head):
        if self.path=='/healthz':
            self.reply(200 if all((ROOT/x).is_file() for x in INDEXES) else 503); return
        hosts=self.headers.get_all('Host',[])
        if len(hosts)!=1: self.reply(400); return
        host=hosts[0].lower()
        if host.endswith((':8080', ':8443')): host=host[:-5]
        elif host.endswith((':443', ':80')): host=host.rsplit(':',1)[0]
        self.privacy_category=feedback.privacy(self.path,self.headers,host)
        if self.privacy_category:
            self.reply(403); return
        response_started=False
        try:
            item=resolve(host,self.path)
            if item is None: self.reply(404); return
            path,rec,index=item
            if index=='device-archive':
                from tools import device_delivery
                if rec.get('source')!='https://'+host+self.path:
                    self.reply(404); return
                stream=device_delivery.open_resource(path,rec['sha256'],rec['bytes'])
            else:
                stream=path.open('rb')
            with stream as original:
                f=original
                size=os.fstat(f.fileno()).st_size
                if size!=rec.get('bytes') or hashlib.file_digest(f,'sha256').hexdigest()!=rec.get('sha256'):
                    self.reply(503); return
                f.seek(0)
                requested_url='https://'+host+self.path
                if index=='package_integrity.json' and rec.get('source')!=requested_url:
                    valid=False
                    for candidate,algorithm,digest in alias_candidates(requested_url):
                        if candidate!=rec.get('source'): continue
                        if algorithm is None or (algorithm=='sha256' and rec['sha256']==digest): valid=True
                        elif algorithm=='md5-sha256':
                            valid=dynamic.matches_open(f,rec,digest)
                        elif algorithm=='md5':
                            valid=hashlib.file_digest(f,lambda:hashlib.md5(usedforsecurity=False)).hexdigest()==digest
                        if valid: break
                    if not valid: self.reply(404); return
                    f.seek(0)
                if index=='package_integrity.json' and rec.get('source')==requested_url:
                    # A declared exact revision must still satisfy its known pin or MD5.
                    p=urlsplit(requested_url); base=p._replace(query='').geturl()
                    m=re.fullmatch(r'__WB_REVISION__=([a-fA-F0-9]{1,128})',p.query)
                    if m and m[1] in compatibility.RULES['revisions'].get(base,[]):
                        pin=compatibility.RULES['pins'].get(requested_url)
                        if pin and rec['sha256']!=pin: self.reply(503); return
                        if not pin and len(m[1])==32 and hashlib.file_digest(f,lambda:hashlib.md5(usedforsecurity=False)).hexdigest()!=m[1].lower():
                            self.reply(503); return
                        f.seek(0)
                    else:
                        rule=dynamic.candidate(requested_url,ROOT.parent,compatibility.RULES)
                        if rule and not dynamic.matches_open(f,rec,rule[2]): self.reply(503); return
                        f.seek(0)
                if rec.get('status',200) not in (200,301): self.reply(503); return
                if rec.get('status')==301:
                    if host=='apps.razer.com' and self.path=='/app-launcher' and rec.get('location')=='http://apps.razer.com/app-launcher/':
                        self.reply(301,[('Location','/app-launcher/')]); return
                    self.reply(503); return
                mime=rec.get('content_type') or ('application/json' if index.startswith('api') else mimetypes.guess_type(urlsplit(self.path).path)[0]) or 'application/octet-stream'
                if not isinstance(mime,str) or not re.fullmatch(r'[\x20-\x7e]{1,256}',mime): self.reply(503); return
                canonical=compatibility.canonical_release_api(requested_url) if index=='api_integrity.json' else None
                if canonical and (canonical not in compatibility.RULES.get('release_api',[]) or rec.get('sha256')==compatibility.AUDIT_RELEASE_DIGEST):
                    if rec.get('source')!=canonical or mime.split(';',1)[0].lower()!='application/json' or not 0<size<=16*1024*1024 or not compatibility.release_body_valid(f.read()):
                        self.reply(503); return
                    f.seek(0)
                headers=rec.get('original_headers',{})
                if not isinstance(headers,dict): self.reply(503); return
                derivative=compatibility.wifi_layout_derivative(requested_url,rec,index,mime,f,size)
                if derivative is not None:
                    # Never reuse vendor validators or integrity headers for modified bytes.
                    f=io.BytesIO(derivative); size=len(derivative)
                    headers={'Cache-Control':'no-store'}
                    etag='"'+hashlib.sha256(derivative).hexdigest()+'"'
                else:
                    etag=headers.get('ETag') or rec.get('etag')
                if not isinstance(etag,str) or not re.fullmatch(r'(?:W/)?"[\x21\x23-\x7e]{0,512}"',etag): etag='"'+rec['sha256']+'"'
                status=200; start=0; end=size-1
                # Only a matching strong ETag enables If-Range; otherwise send full bytes.
                if_range=self.headers.get('If-Range')
                if not head and self.headers.get('Range') and (not if_range or (not etag.startswith('W/') and if_range==etag)):
                    try: start,end=parse_range(self.headers['Range'],size)
                    except ValueError: self.reply(416,[('Content-Range',f'bytes */{size}')]); return
                    status=206
                length=end-start+1
                # Carry the already verified indexed source into request logging.
                # No extra resolution, file reads, or hashes are performed.
                self.verified_resource_source=rec.get('source')
                self.verified_resource_sha256=rec.get('sha256')
                self.local_representation=compatibility.WIFI_LAYOUT_REPRESENTATION if derivative is not None else None
                response_started=True
                self.send_response(status)
                self.send_header('Content-Type',mime)
                self.send_header('Content-Length',str(length))
                self.send_header('Accept-Ranges','bytes')
                self.send_header('ETag',etag)
                if derivative is not None:
                    self.send_header('X-Razer-Mirror-Representation',compatibility.WIFI_LAYOUT_REPRESENTATION)
                    self.send_header('X-Razer-Mirror-Original-SHA256',rec['sha256'])
                for name in ('Last-Modified','Cache-Control','Expires','Pragma','Surrogate-Control','Vary','x-amz-meta-sha256','x-amz-meta-s3b-last-modified'):
                    value=headers.get(name)
                    if name=='Vary' and compatibility.module_base(requested_url):
                        value=value if isinstance(value,str) and re.fullmatch(r'[\x20-\x7e]{1,4096}',value) else ''
                        if value!='*' and 'origin' not in {x.strip().lower() for x in value.split(',')}: value=', '.join(x for x in (value,'Origin') if x)
                    if isinstance(value,str) and re.fullmatch(r'[\x20-\x7e]{1,4096}',value): self.send_header(name,value)
                origin=headers.get('Access-Control-Allow-Origin')
                if compatibility.module_base(requested_url):
                    if self.headers.get_all('Origin',[])==['https://apps.razer.com']:
                        self.send_header('Access-Control-Allow-Origin','https://apps.razer.com')
                        self.send_header('Access-Control-Expose-Headers','Content-Range, Accept-Ranges, ETag, Content-Length')
                elif origin=='*' or (origin=='https://apps.razer.com' and self.headers.get('Origin')==origin):
                    self.send_header('Access-Control-Allow-Origin',origin)
                self.send_header('X-Content-Type-Options','nosniff')
                if status==206: self.send_header('Content-Range',f'bytes {start}-{end}/{size}')
                self.end_headers()
                if not head:
                    # The basic resource-only listener does not wrap its streams.
                    metered=hasattr(self,'farm_port')
                    approved=self.farm_service=='razer' if metered else host in HOSTS
                    f.seek(start)
                    while length:
                        chunk=f.read(min(length,1024*1024))
                        if not chunk:
                            self.transfer_failure='source_short_read'; self.close_connection=True; break
                        self.wfile.write(chunk); length-=len(chunk)
                        if approved and not getattr(self, 'farm_delivered', False):
                            self.farm_delivered = True
                            if metered:
                                self.farm_finish(delivered=True)
                            else:
                                data_farm.count('local_links',1)
                        if approved:
                            data_farm.count('served',len(chunk))
                    if length==0:
                        from usage import record
                        record(rec)
        except (BrokenPipeError,ConnectionResetError):
            self.transfer_failure='peer_disconnected'; self.close_connection=True
        except (OSError,ValueError,TypeError,AttributeError):
            if response_started:
                # A second HTTP response cannot be sent after a body begins.
                self.transfer_failure='response_io_failure'; self.close_connection=True
            else: self.reply(503)

if __name__ == '__main__':
    raise SystemExit('Use the supervised hosting worker (razerctl up).')
