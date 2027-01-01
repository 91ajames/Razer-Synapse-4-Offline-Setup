"""Data Farm portal sessions, dashboard operations and authenticated Vault downloads."""
from log_display import message, PUBLIC_GUIDES, VAULT_ACCESS_EVENTS
import sqlite3
import http.server, ipaddress, json, math, os, re, secrets, threading, time
from urllib.parse import parse_qs
import data_farm, vault
from vault_reports import display_date, numbered_reports, unlock_method

SESSION_COOKIE="__Host-razer_session"
PORTAL_NAME=vault.PORTAL_NAME
SESSION_TTL=1800
LOGIN_LIMIT=5
LOGIN_WINDOW=60
MAX_FORM=2048


def dashboard_path(path):
    return path=='/' or path.startswith('/data-farm') or path in PUBLIC_GUIDES


class Auth:
    def __init__(self,settings):self.settings=settings;self.lock=threading.Lock();self.sessions={};self.failures=[]
    def login(self,password,*,prefix=""):
        with self.lock:
            now=time.monotonic();self.failures=[t for t in self.failures if now-t<LOGIN_WINDOW]
            if len(self.failures)>=LOGIN_LIMIT:return 'limited',None
            if not vault.authenticate(password,self.settings):self.failures.append(now);return 'invalid',None
            self.failures=[];self.sessions={k:v for k,v in self.sessions.items() if v>now}
            if len(self.sessions)>=16:self.sessions.pop(next(iter(self.sessions)))
            token=secrets.token_urlsafe(32);self.sessions[prefix+token]=now+SESSION_TTL;return 'ok',token
    def valid(self,token):
        with self.lock:return self.sessions.get(token,0)>time.monotonic()
    def touch(self,token):
        with self.lock:
            now=time.monotonic()
            if self.sessions.get(token,0)<=now:return False
            self.sessions[token]=now+SESSION_TTL
            return True
    def remaining(self,token):
        with self.lock:return max(0,math.ceil(self.sessions.get(token,0)-time.monotonic()))
    def logout(self,token):
        with self.lock:self.sessions.pop(token,None)

def cookie(token,maxage):return SESSION_COOKIE+'='+token+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+str(maxage)

class Handler(data_farm.Metered,http.server.BaseHTTPRequestHandler):
    lan_host = None
    session_prefix = ''
    origins = ('https://'+PORTAL_NAME,'https://'+PORTAL_NAME+':443')
    cookie_name = SESSION_COOKIE

    def session_cookie(self,token,age):
        return cookie(token,age)

    server_version='DataFarm';sys_version='';protocol_version='HTTP/1.0'
    def log_message(self,*_):pass
    def parse_request(self):
        if not super().parse_request():return False
        if getattr(self.connection,'mirror_name',None)!=PORTAL_NAME:
            self.reply(400)
            return False
        return self.check_request()

    def check_request(self):
        h=self.headers
        first=self.requestline.split()
        if (len(first)!=3 or first[1]!=self.path or not self.path.startswith('/') or
                any(h.get_all(k) for k in ('Authorization','Proxy-Authorization','Transfer-Encoding','Expect','Content-Encoding')) or
                (self.command!='POST' and h.get_all('Content-Length',[]) not in ([],['0']))):
            self.reply(400)
            return False
        if h.get_all('Sec-Fetch-Site',[]) not in ([],['same-origin'],['none']) and self.path!='/':
            self.reply(403)
            return False
        # Re-read the small local verifier under a lock. A reset invalidates every
        # session on the next request, including a session in another browser.
        try:
            with self.server.home_lock:
                settings=vault.settings() if vault.configured() else None
                if settings is None:self.server.auth=None
                elif self.server.auth is None or self.server.auth.settings!=settings:
                    self.server.auth=Auth(settings)
                auth=self.server.auth
        except (ValueError,OSError,KeyError,TypeError,AttributeError):
            self.reply(503)
            return False
        self.farm_signed_in=bool(auth and auth.valid(self.token()))
        return True
    def json_reply(self,code,body):
        self.reply(code,json.dumps(body,separators=(',',':')).encode(),content_type='application/json')

    def send_error(self,code,message=None,explain=None):self.reply(code,b'')
    def reply(self,code,body=b'',headers=(),content_type='text/html; charset=utf-8'):
        self.close_connection=True;self.send_response(code)
        for k,v in [('Content-Type',content_type),('Content-Length',str(len(body))),('Cache-Control','no-store'),('Pragma','no-cache'),('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),('Referrer-Policy','same-origin'),('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),*headers]:self.send_header(k,v)
        self.end_headers()
        if self.command!='HEAD' and body:self.wfile.write(body)
    def token(self):
        cookies=self.headers.get_all('Cookie',[])
        if len(cookies)!=1:return ''
        matches=[x.strip()[len(self.cookie_name)+1:] for x in cookies[0].split(';')
                 if x.strip().startswith(self.cookie_name+'=')]
        return self.session_prefix+matches[0] if len(matches)==1 and re.fullmatch(r'[A-Za-z0-9_-]{43}',matches[0]) else ''
    def valid_host(self):
        hosts=self.headers.get_all('Host',[])
        return len(hosts)==1 and hosts[0].lower() in (PORTAL_NAME,PORTAL_NAME+':443')
    def guide_navigation(self):
        """Only explicit resource navigations can fetch a missing file."""
        h=self.headers
        if self.command!='GET' or any(h.get_all(k) for k in ('Purpose','Sec-Purpose','X-Moz')):
            return False
        if h.get_all('Sec-Fetch-Mode',[]) not in ([],['navigate']) or h.get_all('Sec-Fetch-Dest',[]) not in ([],['document']):
            return False
        origins=self.origins
        if h.get_all('Origin',[]) not in ([],[origins[0]],[origins[1]]):
            return False
        gesture=h.get_all('Sec-Fetch-User',[])
        # Some browsers omit Fetch Metadata. Accept their dashboard referrer only.
        return gesture==['?1'] or (not gesture and h.get_all('Referer',[]) in ([origins[0]+'/'],[origins[1]+'/']))
    def icon(self):
        from tools import device_icons
        entry=device_icons.ASSETS.get(self.path)
        if not entry:return False
        mime,body=entry
        self.reply(200,body,headers=(('Cross-Origin-Resource-Policy','same-origin'),),content_type=mime)
        return True
    def do_GET(self):
        if not self.valid_host():return self.reply(400)
        if self.icon():return
        if self.path=='/data-farm-storage.json':
            if not self.farm_signed_in:return self.reply(401)
            from tools import storage_panel
            try:return self.json_reply(200,storage_panel.inspect())
            except BlockingIOError:return self.reply(409)
            except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,AttributeError):return self.reply(503)
        if self.path=='/data-farm/vault/reports.json':
            if not self.farm_signed_in:return self.reply(401)
            try:
                rows=[]
                for r in numbered_reports():
                    if r.get('verified') is False:
                        rows.append(None)
                    else:
                        rows.append(dict(id=r['id'],received=display_date(r['received_utc']),
                                         name=r['download_name'],size=r['bytes'],unlock=unlock_method(r)))
                self.json_reply(200,dict(enabled=vault.intake_enabled(),reports=rows))
                message('VAULT',VAULT_ACCESS_EVENTS['vault_list_served'])
            except (OSError,ValueError,KeyError,TypeError):
                self.reply(503)
            return
        if not re.fullmatch(r'/data-farm/vault/download/[a-f0-9]{32}',self.path):
            if self.path.startswith('/data-farm/vault/'):return self.reply(404)
            if dashboard_path(self.path):
                return data_farm.dashboard(self)
            return self.reply(404)
        if not self.farm_signed_in:return self.reply(403)
        try:
            ident=self.path.rsplit('/',1)[1];p=vault.store()/ident;r=vault.read_index(p);path=p/r['archive']
            alias=next((x['download_name'] for x in numbered_reports() if x['id']==ident and x.get('verified') is not False),None)
            if alias is None:return self.reply(404)
            f=os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb')
        except (OSError,ValueError,KeyError,TypeError):return self.reply(404)
        try:
            with f:
                self.close_connection=True;self.send_response(200)
                for k,v in [('Content-Type','application/zip'),('Content-Length',str(r['bytes'])),('Content-Disposition','attachment; filename="'+alias+'"'),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer')]:self.send_header(k,v)
                self.end_headers()
                written=0
                while b:=f.read(65536):
                    n=self.wfile.write(b)
                    if n!=len(b):raise OSError('incomplete ZIP response')
                    written+=n
            if written==r['bytes']:
                # Server-side completed write, not proof of client receipt.
                message('VAULT',VAULT_ACCESS_EVENTS['vault_zip_response_completed'])
        except (OSError,ValueError,KeyError,TypeError):self.close_connection=True # do not send a second HTTP response after streaming begins
    def do_HEAD(self):
        if not self.valid_host():return self.reply(400)
        if self.icon():return
        if dashboard_path(self.path):
            return data_farm.dashboard(self)
        self.reply(404)

    def do_POST(self):
        if self.path=='/data-farm-restore':
            if not self.valid_host():return self.reply(400)
            return data_farm.dashboard(self)
        if self.path not in ('/data-farm-resolvers','/data-farm-storage','/data-farm-firmware','/data-farm-active','/data-farm/vault/delete','/data-farm-layout','/data-farm-login','/data-farm-logout'):
            return self.reply(404)
        if self.server.auth is None:return self.reply(403)
        lengths=self.headers.get_all('Content-Length',[])
        limit=131072 if self.path=='/data-farm-resolvers' else MAX_FORM
        if self.headers.get('Transfer-Encoding') or len(lengths)>1 or (lengths and (not re.fullmatch(r'[0-9]{1,6}',lengths[0]) or int(lengths[0])>limit)):return self.reply(400)
        size=int(lengths[0]) if lengths else 0
        # Consume only bounded request bodies before rejecting, to avoid TCP reset on close.
        raw=self.rfile.read(size)
        if len(raw)!=size:return self.reply(400)
        if not self.valid_host() or self.headers.get_all('Origin',[]) not in ([self.origins[0]],[self.origins[1]]):return self.reply(403)
        if self.path in ('/data-farm-resolvers','/data-farm-storage'):
            if not self.farm_signed_in or not self.server.auth.valid(self.token()):return self.reply(401)
            if self.headers.get_all('Content-Type',[])!=['application/json']:return self.reply(415)
            from tools import device_firmware, resolvers, storage_panel
            try:
                obj=json.loads(raw.decode('utf-8'),object_pairs_hook=device_firmware.load_unique)
                if not isinstance(obj,dict):return self.reply(400)
                if self.path=='/data-farm-resolvers':
                    if set(obj)!={'servers'}:return self.reply(400)
                    try:
                        saved = resolvers.save_checked(obj['servers'])
                    except resolvers.LookupFailed as exc:
                        return self.json_reply(422,dict(server=exc.server,host=exc.host))
                    return self.json_reply(200,dict(servers=saved))
                if (set(obj)!={'token','confirm'} or obj['confirm'] is not True or type(obj['token'])!=str
                        or not re.fullmatch('[a-f0-9]{64}',obj['token'])):return self.reply(400)
                storage_panel.remove(obj['token'])
                return self.json_reply(200,dict(removed=True))
            except BlockingIOError:return self.reply(409)
            except (ValueError,RecursionError):return self.reply(400)
            except (OSError,sqlite3.Error,TypeError,KeyError,AttributeError):return self.reply(503)
        if self.path=='/data-farm-firmware':
            if not self.farm_signed_in or not self.server.auth.valid(self.token()):return self.reply(401)
            if self.headers.get_all('Content-Type',[])!=['application/json']:return self.reply(415)
            from tools import device_firmware
            try:
                obj=json.loads(raw.decode('utf-8'),object_pairs_hook=device_firmware.load_unique)
                if (not isinstance(obj,dict) or set(obj)!={'model'} or
                    type(obj['model']) is not str or not re.fullmatch('[A-F0-9]{4}',obj['model'])):
                    return self.reply(400)
                result=device_firmware.check(device_firmware.resolve_id(obj['model']))
            except (ValueError,RecursionError):return self.reply(400)
            except BlockingIOError:return self.reply(409)
            except PermissionError:return self.reply(403)
            except OSError:return self.reply(503)
            return self.json_reply(200,result)
        if self.path=='/data-farm-active':
            if raw:return self.reply(400)
            token=self.token()
            if not self.farm_signed_in or not self.server.auth.touch(token):return self.reply(401)
            return self.reply(204,headers=[('Set-Cookie',self.session_cookie(token,SESSION_TTL))])
        if self.path=='/data-farm/vault/delete':
            if not self.farm_signed_in or not self.server.auth.valid(self.token()):return self.reply(401)
            if self.headers.get_all('Content-Type',[])!=['application/json']:return self.reply(415)
            from vault_reports import delete_report
            try:
                obj=json.loads(raw.decode('utf-8'),object_pairs_hook=vault.feedback.unique)
                if type(obj)!=dict or set(obj)!={'confirm'}:return self.reply(400)
                delete_report(obj['confirm'])
            except FileNotFoundError:return self.reply(404)
            except (ValueError,KeyError,TypeError,RecursionError):return self.reply(400)
            except OSError:return self.reply(409)
            message('VAULT','Encrypted report deleted')
            return self.reply(204)
        if self.path=='/data-farm-layout':
            if not self.farm_signed_in or not self.server.auth or not self.server.auth.valid(self.token()):return self.reply(401)
            if self.headers.get_all('Content-Type',[])!=['application/json']:return self.reply(415)
            import farm_layout
            try:layout=farm_layout.save(raw)
            except (ValueError,TypeError,RecursionError):return self.reply(400)
            except OSError:return self.reply(503)
            return self.json_reply(200,layout)
        if self.path=='/data-farm-logout':
            if raw:return self.reply(400)
            self.server.auth.logout(self.token())
            return self.reply(204,headers=[('Set-Cookie',self.session_cookie('',0))])
        if not raw or self.headers.get('Content-Type','').split(';')[0]!='application/x-www-form-urlencoded':return self.reply(400)
        try:
            q=parse_qs(raw.decode('ascii'),strict_parsing=True,max_num_fields=2 if self.lan_host else 1)
            if self.lan_host and q.pop('lan',None)!=['accept']:return self.reply(403)
            if set(q)!={'password'} or len(q['password'])!=1:return self.reply(400)
        except (ValueError,UnicodeError):return self.reply(400)
        result,token=self.server.auth.login(q['password'][0],prefix=self.session_prefix)
        if result=='limited':return self.reply(429,headers=[('Retry-After','60')])
        if result!='ok':return self.reply(403)
        self.reply(204,headers=[('Set-Cookie',self.session_cookie(token,SESSION_TTL))])
        message('DASHBOARD',VAULT_ACCESS_EVENTS['dashboard_sign_in'])


class LanRequest(Handler):
    """Handle one parsed private-IP request without re-reading the socket."""
    cookie_name='razer_lan_session'

    def __init__(self,source,host,client):
        self.lan_host=host
        self.origins=('http://'+host,'http://'+host+':80')
        self.client_address=(client,source.client_address[1])
        for name in ('connection','server','headers','requestline','request_version',
                     'command','path','rfile','wfile','farm_port','farm_service','farm_status'):
            if hasattr(source,name):setattr(self,name,getattr(source,name))
        self.session_prefix=host+'/'+self.client_address[0]+'/'
        self.farm_home=self.farm_read=self.close_connection=True
        source.farm_home=source.farm_read=source.close_connection=True
        try:
            if not self.valid_host():return self.reply(400)
            if not self.check_request():return
            if self.command=='GET':self.do_GET()
            elif self.command=='POST':self.do_POST()
            elif self.command=='HEAD':self.do_HEAD()
            else:self.reply(405)
        finally:
            if hasattr(self,'farm_port'):
                source.farm_service=self.farm_service
                source.farm_status=self.farm_status

    def valid_host(self):
        return self.headers.get_all('Host',[]) in ([self.lan_host],[self.lan_host+':80'])

    def session_cookie(self,token,age):
        return self.cookie_name+'='+token.removeprefix(self.session_prefix)+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+str(age)


def lan_client(address):
    """Normalize the socket peer only. Dual-stack listeners map IPv4 into IPv6."""
    from macvlan import private_ip
    peer=ipaddress.ip_address(address)
    if peer.version==6:
        if peer.scope_id is not None or peer.ipv4_mapped is None:
            raise ValueError('Expected an IPv4 client')
        peer=peer.ipv4_mapped
    return str(private_ip(str(peer)))


def local_portal(source,host):
    from macvlan import private_ip
    from tools.device_icons import ASSETS
    if source.path not in ASSETS and not dashboard_path(source.path):
        return False
    try:
        private_ip(host)
        client=lan_client(source.client_address[0])
    except ValueError:
        return False
    assigned=os.getenv('MIRROR_LAN_IP') or os.getenv('MIRROR_BRIDGE_IP') or os.getenv('MIRROR_BIND_IP')
    if assigned and assigned!='0.0.0.0' and host!=assigned:return False
    if any(k.lower() in ('forwarded','via','x-real-ip') or k.lower().startswith('x-forwarded-') for k in source.headers):
        source.reply(403, [('Connection','close')])
        return True
    if not source.server.home_slots.acquire(False):
        source.reply(503, [('Connection','close')])
        return True
    try:
        source.connection.settimeout(20)
        LanRequest(source,host,client)
    finally:
        source.server.home_slots.release()
    return True
