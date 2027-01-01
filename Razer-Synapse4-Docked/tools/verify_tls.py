"""Cross-platform TLS client audit: direct endpoint, genuine TLS SNI, no trust-store or DNS changes."""
import argparse, hashlib, http.client, ipaddress, json, re, socket, ssl, sys
from pathlib import Path
from urllib.parse import urlsplit
from tools import evidence
NAMES=evidence.NAMES
def endpoint(value):
    try:
        ip=ipaddress.ip_address(value)
        if ip.is_unspecified or ip.is_multicast:raise ValueError('unicast connection destination required')
        return str(ip)
    except ValueError:
        # DNS name only, never a URL, path, port or credentials.
        if len(value)<=253 and re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*\.?',value) and all(not x.endswith('-') for x in value.rstrip('.').split('.')) and not re.fullmatch(r'[0-9.]+',value):return value
        raise ValueError('explicit unicast IP or DNS name required')
class DirectHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,ip,context,port=443):
        super().__init__(host,port,context=context,timeout=120); self.ip=ip
    def connect(self):
        raw=socket.create_connection((self.ip,self.port),self.timeout)
        try: self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException: raw.close(); raise

def _trusted_context(ca):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=str(ca))
    return ctx


def verified_client_args(parser,args):
    """Require an explicit endpoint and independently verified CA hash."""
    try:
        ip=endpoint(args.server)
        if hashlib.sha256(args.ca.read_bytes()).hexdigest()!=args.ca_sha256.lower():raise ValueError('CA file SHA-256 mismatch')
        ctx=_trusted_context(args.ca)
        return str(ip),ctx
    except (ValueError,OSError) as exc:parser.error(str(exc))

def add_client_args(parser):
    parser.add_argument('--server',required=True,help='Docker-published server address or DNS name')
    parser.add_argument('--ca',type=Path,required=True)
    parser.add_argument('--ca-sha256',required=True,help='Independently verified PEM SHA-256')

def request_details(ip,ctx,url,method='GET',headers=None,plain=False,limit=1024**3,timeout=120):
    u=urlsplit(url)
    if u.netloc not in NAMES or u.scheme not in ('http','https') or u.fragment:raise ValueError('unsupported test resource URL')
    target=u.path+('?' + u.query if u.query else '')
    conn=http.client.HTTPConnection(ip,80,timeout=timeout) if plain else DirectHTTPS(u.hostname,ip,ctx)
    conn.timeout=timeout
    try:
        conn.request(method,target,headers={'Host':u.hostname,**(headers or {})});r=conn.getresponse();h=hashlib.sha256();md5=hashlib.md5(usedforsecurity=False);count=0;prefix=b'';tail=b'';small=bytearray()
        while chunk:=r.read(1024*1024):
            count+=len(chunk)
            if count>limit:raise ValueError('response exceeds verification limit')
            h.update(chunk);md5.update(chunk);prefix=(prefix+chunk[:64])[:64];tail=(tail+chunk)[-64:]
            if count<=2*1024**2:small.extend(chunk)
            else:small.clear()
        actual={'status':r.status,'bytes':count,'sha256':h.hexdigest(),'md5':md5.hexdigest(),'length':r.getheader('Content-Length'),'content_range':r.getheader('Content-Range'),'location':r.getheader('Location'),'content_type':(r.getheader('Content-Type') or '').split(';',1)[0].lower(),'accept_ranges':r.getheader('Accept-Ranges'),'set_cookie_present':r.getheader('Set-Cookie') is not None,'cors_credentials_present':r.getheader('Access-Control-Allow-Credentials') is not None,'cors_origin':r.getheader('Access-Control-Allow-Origin'),'cors_credentials':r.getheader('Access-Control-Allow-Credentials')}
        return actual,prefix,tail,bytes(small),dict((k.lower(),v) for k,v in r.getheaders())
    finally:conn.close()

def request(ip,ctx,url,**options):
    actual,prefix,*_=request_details(ip,ctx,url,**options);return actual,prefix

def address_set(host):
    return {str(ipaddress.ip_address(x[4][0].split('%')[0])) for x in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}

PATHS=('/healthz','/synapse/dashboard/service-worker.js','/ff/appengine-prod-flags.jws')
def probe(ip,ca,ca_sha256,check_dns=False):
    ip=endpoint(ip)
    if not re.fullmatch('[0-9a-fA-F]{64}',ca_sha256) or hashlib.sha256(ca.read_bytes()).hexdigest()!=ca_sha256.lower():raise ValueError('Public CA hash mismatch')
    dns=None
    if check_dns:
        try:
            expected=address_set(ip);actual=address_set('apps.razer.com');dns=bool(actual and actual<=expected)
        except (OSError,ValueError):dns=False
    ctx=_trusted_context(ca)
    rows=[]
    for path in PATHS:
        row={'path':path}
        try:
            actual,_,_,body,_=request_details(ip,ctx,'https://apps.razer.com'+path,headers={'Accept-Encoding':'identity','Connection':'close'},limit=2*1024**2,timeout=10)
            row.update(status=actual['status'],bytes=actual['bytes'],sha256=actual['sha256'])
            if path==PATHS[-1] and actual['status']==200:
                parts=body.strip().split(b'.');row['compact_jws_shape_only']=len(parts)==3 and all(parts)
        except (OSError,ValueError,http.client.HTTPException) as exc:row['error_type']=type(exc).__name__
        rows.append(row)
    return {'schema':1,'server_endpoint':ip,'ca_sha256':ca_sha256.lower(),'dns_matches_endpoint':dns,'rows':rows,'known_controls_pass':all(r.get('status')==200 and 'error_type' not in r for r in rows[:2]) and dns is not False}

def audit(ip,ca,samples,large=True):
    ctx=_trusted_context(ca); rows=[]
    def check(name,url,status,**opts):
        expected=opts.pop('expected',{}); row={'test':name,'url':url,'expected_status':status}; prefix=b''
        try:
            actual,prefix=request(ip,ctx,url,**opts); row.update(actual); row['pass']=actual['status']==status and all(actual[k]==v for k,v in expected.items())
        except (OSError,http.client.HTTPException,ValueError) as e: row.update(error=type(e).__name__,**{'pass':False})
        rows.append(row); return row,prefix
    for host in NAMES: check('trusted_sni',f'https://{host}/healthz',200)
    for sample in samples:
        if not large and sample['bytes']>100*1024**2: continue
        u=sample['url']; expected={'bytes':sample['bytes'],'sha256':sample['sha256']}
        row,prefix=check('exact_payload',u,200,expected=expected)
        check('head',u,200,method='HEAD',expected={'bytes':0,'length':str(sample['bytes'])})
        if row['pass'] and sample['bytes']>=64:
            check('range',u,206,headers={'Range':'bytes=0-63'},expected={'bytes':64,'sha256':hashlib.sha256(prefix).hexdigest(),'content_range':f'bytes 0-63/{sample["bytes"]}'})
        elif sample['bytes']>=64:
            rows.append({'test':'range','url':u,'pass':False,'error':'full_payload_not_verified'})
    logo=next((s for s in samples if s['url'].endswith('/Synapse/logo.png')),None)
    if logo:check('plain_http',logo['url'],200,plain=True,expected={'bytes':logo['bytes'],'sha256':logo['sha256']})
    else:rows.append({'test':'plain_http','pass':None,'skipped':'logo absent from baseline'})
    base='https://apps.razer.com'
    check('redirect',base+'/app-launcher',301,expected={'location':'/app-launcher/'})
    check('unknown',base+'/synthetic-missing-resource',404)
    check('account',base+'/example?account_id=synthetic',403)
    check('device',base+'/example?device_id=synthetic',404,expected={'bytes':0})
    check('cookie',base+'/healthz',403,headers={'Cookie':'synthetic'})
    check('authorization',base+'/healthz',403,headers={'Authorization':'synthetic'})
    check('host_sni_mismatch',base+'/healthz',403,headers={'Host':'app-assets.razer.com'})
    check('feedback_disabled',base+'/api/feedback/report/submit',403,method='POST')
    for name,host,context in [('unknown_sni','example.invalid',ctx),('untrusted_ca','apps.razer.com',ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))]:
        conn=DirectHTTPS(host,ip,context); row={'test':name,'pass':False}
        try: conn.connect()
        except ssl.SSLError: row['pass']=True
        except OSError as e: row['error']=type(e).__name__
        finally: conn.close()
        rows.append(row)
    return {'schema':1,'server_endpoint':ip,'ca_pem_sha256':hashlib.sha256(ca.read_bytes()).hexdigest(),'large_executable_included':large,'counts':evidence.counts(rows),'rows':rows}

SAMPLE_URLS=('https://app-assets.razer.com/release-notes/synapse/modules/chroma-studio/1.0.0.0/en.json', 'https://apps.razer.com/api/release-notes?app=synapse&os=windows', 'https://cdn.razersynapse.com/1763707613wAQiFYoPRzUpdateEngineServiceInstaller_v1.10.21.0.exe', 'https://discovery.razerapi.com/user/endpoints', 'https://discovery3.razerapi.com/api/v1/endpoints', 'https://manifest-assets.razersynapse.com/Synapse/logo.png', 'https://manifest3.razerapi.com/api/v1/releases/fGWFx8cI/tags/prod/products?os=WINDOWS&osver=11&arch=64&mfr=System%20manufacturer&model=System%20Product%20Name0&sku=SKU&l=en-US', 'https://manifest-assets.razersynapse.com/1790653897NJTeVvQCRazerCortexSetup_11.12.0.14.exe')
def samples(records):
    chosen=[records[u] for u in SAMPLE_URLS if u in records and u.startswith('https://')]
    # Prefer current verified examples when the historical versions are absent.
    for suffix in ('.exe','.png','.json'):
        if not any(urlsplit(r['url']).path.lower().endswith(suffix) for r in chosen):
            row=next((r for u,r in sorted(records.items()) if u.startswith('https://') and urlsplit(u).path.lower().endswith(suffix)),None)
            if row:chosen.append(row)
    return chosen

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);add_client_args(p);p.add_argument('--baseline',type=Path,required=True);p.add_argument('--skip-large',action='store_true');p.add_argument('--check-dns',action='store_true');a=p.parse_args(argv);ip,ctx=verified_client_args(p,a)
    try:current=samples(evidence.records(evidence.read(a.baseline)))
    except (ValueError,OSError,KeyError) as exc:p.error(str(exc))
    if not current:p.error('no eligible current samples')
    result=audit(ip,a.ca,current,not a.skip_large);result['diagnostic_probe']=probe(ip,a.ca,a.ca_sha256,a.check_dns)
    print(json.dumps(result,indent=2));return int(bool(result['counts']['failed'] or result['counts']['skipped'] or not result['diagnostic_probe']['known_controls_pass']))
if __name__=='__main__':sys.exit(main())
