"""Hosting functionality validation."""

import hashlib, http.client, json, os, tempfile, threading, time, unittest
from validation import http_fixture
from pathlib import Path
import server

class ServerDelivery(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        root_patch=patch.object(server,'ROOT',Path(self.tmp.name)); root_patch.start(); self.addCleanup(root_patch.stop)
        self.body=b'0123456789'; self.host='apps.razer.com'; self.target='/example.js?version=1'; self.url='https://'+self.host+self.target
        self.path=server.ROOT/self.host/(hashlib.sha256(self.url.encode()).hexdigest()+'.resource')
        self.path.parent.mkdir(); self.path.write_bytes(self.body)
        self.record={'source':self.url,'bytes':10,'sha256':hashlib.sha256(self.body).hexdigest(),'content_type':'application/javascript'}
        (server.ROOT/'package_integrity.json').write_text(json.dumps({self.url:self.record}))
        self.http=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler); self.t=threading.Thread(target=self.http.serve_forever,daemon=True); self.t.start()
    def tearDown(self):
        self.http.shutdown(); self.http.server_close(); self.t.join()
    def req(self, method='GET', target=None, host=None, **headers):
        c=http.client.HTTPConnection('127.0.0.1',self.http.server_port); c.request(method,target or self.target,headers={'Host':host or self.host,**headers}); r=c.getresponse(); out=(r.status,dict(r.getheaders()),r.read()); c.close(); return out
    def test_get(self): self.assertEqual(self.req()[::2],(200,self.body))
    def test_data_farm_counts_only_written_resource_bytes(self):
        import data_farm as farm
        # Reading the last byte can finish before the handler records it.
        # A local link and its byte count are two distinct calls.
        written=threading.Event()
        def observe(metric,*args):
            if metric=='served':written.set()
        with patch.object(farm,'count',side_effect=observe) as counter:
            self.assertEqual(self.req(method='HEAD')[0],200)
            self.assertEqual(self.req(Range='bytes=120-')[0],416)
            self.assertEqual(self.req(target='/absent')[0],404)
            self.assertEqual(self.req(Range='bytes=3-6')[::2],(206,b'3456'))
            self.assertTrue(written.wait(2),'range bytes not counted')
            written.clear()
            self.assertEqual(self.req()[::2],(200,self.body))
            self.assertTrue(written.wait(2),'full response bytes not counted')
            self.assertEqual([m.args for m in counter.call_args_list if m.args[0]=='served'],[('served',4),('served',10)])
            self.assertEqual([m.args for m in counter.call_args_list if m.args[0]=='local_links'],[('local_links',1)]*2)
    def test_head(self):
        code,h,b=self.req('HEAD'); self.assertEqual((code,h['Content-Length'],b),(200,'10',b''))
    def test_range(self): self.assertEqual(self.req(Range='bytes=2-5')[::2],(206,b'2345'))
    def test_suffix(self): self.assertEqual(self.req(Range='bytes=-3')[::2],(206,b'789'))
    def test_invalid_range(self): self.assertEqual(self.req(Range='bytes=20-')[0],416)
    def test_query(self): self.assertEqual(self.req(target='/example.js')[0],404)
    def test_host(self): self.assertEqual(self.req(host='example.com')[0],404)
    def test_corrupt(self): self.path.write_bytes(b'abcdefghij'); self.assertEqual(self.req()[0],503)
    def test_missing(self): self.path.unlink(); self.assertEqual(self.req()[0],503)
    def test_method(self): self.assertEqual(self.req('POST')[0],405)
    def test_traversal(self): self.assertEqual(self.req(target='/../package_integrity.json')[0],404)
    def test_api(self):
        url='https://'+self.host+'/api/release-notes?app=synapse'; p=self.path.parent/(hashlib.sha256(url.encode()).hexdigest()+'.json'); p.write_bytes(self.body)
        (server.ROOT/'api_integrity.json').write_text(json.dumps({url:{**self.record,'source':url,'content_type':'application/json'}})); self.assertEqual(self.req(target='/api/release-notes?app=synapse')[::2],(200,self.body))
    def test_visual(self):
        host='manifest-assets.razersynapse.com'; p=server.ROOT/host/'logo.png'; p.parent.mkdir(); p.write_bytes(self.body)
        (server.ROOT/'visual_integrity.json').write_text(json.dumps({'/logo.png':{**self.record,'source':'https://'+host+'/logo.png'}})); self.assertEqual(self.req(target='/logo.png',host=host)[::2],(200,self.body))


import hashlib,http.client,json,socket,ssl,tempfile,threading,time,unittest
from pathlib import Path
from unittest.mock import patch
import host_policy as h, diagnostics, external_tls, server, feedback, recovery as r

class Cookies(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);root=Path(tmp.name)
        self.data=root/'Resources';self.data.mkdir();self.host='apps.razer.com';self.path='/alisha/index.html';self.body=b'<html>public original</html>';self.rows={};self.events=[]
        control=root/'control';control.mkdir()
        q=patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(control)});q.start();self.addCleanup(q.stop)
        for idx in server.INDEXES:(self.data/idx).write_text('{}')
        self.file=self.add(self.host,self.path,self.body,'text/html');self.add(self.host,'/natalie/',self.body,'text/html');self.add(self.host,'/synapse/products/170/mw/index.html',self.body,'text/html')
        self.video=b'\x1aE\xdf\xa3'+bytes(range(128));self.add('app-assets.razer.com','/sophie/thx-spatial-audio-demo-video.webm',self.video,'video/webm')
        self.add(self.host,'/app-launcher/',self.body,'text/html')
        for obj,k,v in [(server,'ROOT',self.data),(server,'OVERLAY_ENABLED',False),(r,'ROOT',root/'recovery'),(server,'resolve_exact',h.exact),(server,'resolve',h.typed_resolve),(server.compatibility,'candidates',h.typed_candidates),(server.compatibility,'module_base',h.module_base),(diagnostics,'describe',h.typed_describe),(feedback,'privacy',h.typed_local_privacy),(h,'MODE','automatic'),(diagnostics,'emit',lambda event,**fields:self.events.append(dict(event=event,**fields)))]:
            p=patch.object(obj,k,v);p.start();self.addCleanup(p.stop)
        p=patch.object(h,'request_recovery',return_value=False);self.worker=p.start();self.addCleanup(p.stop)
        self.srv=http_fixture(h.TypedHandler);self.t=threading.Thread(target=self.srv.serve_forever,daemon=True);self.t.start();self.addCleanup(self.stop)
    def add(self,host,path,body,mime,index='package_integrity.json'):
        u='https://'+host+path;f=self.data/host/(hashlib.sha256(u.encode()).hexdigest()+'.resource') if host=='apps.razer.com' else self.data/host/path.lstrip('/')
        if index=='api_integrity.json': f=self.data/host/(hashlib.sha256(u.encode()).hexdigest()+'.json')
        f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(body);rows=json.loads((self.data/index).read_text());rows[u]={'source':u,'status':200,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest(),'content_type':mime};(self.data/index).write_text(json.dumps(rows));return f
    def stop(self):self.srv.shutdown();self.srv.server_close();self.t.join()
    def req(self,path=None,method='GET',headers=None,host=None,cookie=True):
        before=sum(row.get('event')=='http' for row in self.events)
        c=http.client.HTTPConnection('127.0.0.1',self.srv.server_port,timeout=5);host=host or self.host
        try:
            c.request(method,path or self.path,headers={'Host':host,**({'Cookie':'synthetic-private-cookie'} if cookie else {}),**(headers or {})});res=c.getresponse();self.response=dict(res.getheaders());result=res.status,res.read()
        finally:c.close()
        # Diagnostics are emitted after the body transfer and inventory recording.
        # Keep fixture patches active until the server has emitted this request's event.
        deadline=time.monotonic()+5
        while sum(row.get('event')=='http' for row in self.events)==before and time.monotonic()<deadline:
            time.sleep(.01)
        self.assertEqual(sum(row.get('event')=='http' for row in self.events),before+1,'Request completion diagnostic missing')
        return result
    def test_cookie_get(self):self.assertEqual(self.req(),(200,self.body));self.worker.assert_not_called();self.assertNotIn('Set-Cookie',self.response)
    def test_cookie_head(self):self.assertEqual(self.req(method='HEAD'),(200,b''));self.assertEqual(self.response['Content-Length'],str(len(self.body)))
    def test_cookie_range(self):self.assertEqual(self.req(headers={'Range':'bytes=0-3'}),(206,self.body[:4]));self.worker.assert_not_called()
    def test_cookie_device(self):self.assertEqual(self.req('/synapse/products/170/mw/index.html?containerId=synthetic'),(200,self.body));self.worker.assert_not_called()
    def test_cookie_root(self):self.assertEqual(self.req('/natalie/'),(200,self.body))
    def test_cookie_account(self):self.assertEqual(self.req(self.path+'?account_id=synthetic'),(403,b''));self.worker.assert_not_called()
    def test_cookie_auth(self):
        for name in ('Authorization','Proxy-Authorization'):
            self.assertEqual(self.req(headers={name:'synthetic'}),(403,b''))
    def test_cookie_unknown(self):self.assertEqual(self.req('/missing.js'),(403,b''));self.worker.assert_not_called()
    def test_cookie_unknown_query(self):self.assertEqual(self.req(self.path+'?unknown=1'),(403,b''));self.worker.assert_not_called()
    def test_cookie_api(self):
        self.add(self.host,'/api/release-notes?app=synapse&os=windows',b'[]','application/json','api_integrity.json');self.assertEqual(self.req('/api/release-notes?app=synapse&os=windows'),(403,b''));self.worker.assert_not_called()
    def test_cookie_health(self):self.assertEqual(self.req('/healthz'),(403,b''))
    def test_cookie_post(self):self.assertEqual(self.req(method='POST'),(403,b''));self.worker.assert_not_called()
    def test_cookie_corrupt(self):self.file.write_bytes(b'wrong');self.assertEqual(self.req(),(503,b''));self.worker.assert_not_called()
    def test_cookie_legacy_html_fallback(self):
        path='/app-launcher/service-worker.js'
        wrong=(self.file,{'source':'https://apps.razer.com/app-launcher/','status':200,'content_type':'text/html'},'package_integrity.json')
        # Exercise the actual typed resolver, not a stub that bypasses its MIME check.
        with patch.object(h,'BASE_RESOURCE_RESOLVER',return_value=wrong):
            self.assertEqual(self.req(path),(404,b''))
            # This exact declared worker may be recovered; only the public URL is consulted.
            self.worker.assert_called_once_with('https://apps.razer.com'+path)
    def test_video(self):
        p='/sophie/thx-spatial-audio-demo-video.webm';host='app-assets.razer.com'
        self.assertEqual(self.req(p,host=host),(200,self.video));self.assertEqual(self.response['Content-Type'],'video/webm');self.assertEqual(self.response['Accept-Ranges'],'bytes')
        self.assertEqual(self.req(p,host=host,headers={'Range':'bytes=-16'}),(206,self.video[-16:]));self.assertEqual(self.response['Content-Range'],f'bytes {len(self.video)-16}-{len(self.video)-1}/{len(self.video)}');self.worker.assert_not_called()
    def test_missing_without_cookie(self):self.assertEqual(self.req('/missing.js',cookie=False),(404,b''));self.worker.assert_called_once()
    def test_logs(self):
        with patch.object(diagnostics,'extended_enabled',return_value=True):
            self.req('/synapse/products/170/mw/index.html?containerId=synthetic-private-device');self.srv.shutdown();self.t.join();out=json.dumps(self.events);self.assertNotIn('synthetic-private-cookie',out);self.assertNotIn('synthetic-private-device',out);self.assertTrue(any(x.get('local_cookie_ignored') and x.get('local_device_request') for x in self.events))

class TLSStage(unittest.TestCase):
    def test_home_tls_dashboard_and_unconfigured_vault(self):
        import hosting, home_tls, data_farm
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ,{'MIRROR_PORTAL_PORT':'19444','MIRROR_FEEDBACK_DIR':str(Path(temp)/'feedback')}),patch.object(diagnostics,'emit'),patch.object(data_farm,'ACTIVE',False):
            root=Path(temp)
            external_tls.issue(root/'ca',root/'tls')
            home=home_tls.tls_context(root/'ca',root/'tls'/'vault')
            manager=external_tls.ExternalTLS(root/'tls')
            self.assertTrue(manager.reload_home())
            self.assertFalse(manager.reload_home())
            ctx=ssl.create_default_context(cafile=str(root/'tls'/'ca.crt'))
            def request(srv,target='/',host='razer.home.arpa',sni='razer.home.arpa',method='GET',header=''):
                with ctx.wrap_socket(socket.create_connection(srv.server_address,timeout=5),server_hostname=sni) as conn:
                    conn.sendall((method+' '+target+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n'+header+'\r\n').encode())
                    response=http.client.HTTPResponse(conn,method=method)
                    response.begin()
                    return response.status,response.read()
            with hosting.TLS(('127.0.0.1',0),manager) as srv:
                t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
                try:
                    code,html=request(srv)
                    self.assertEqual(code,200)
                    self.assertNotIn(b'19444',html)
                    self.assertIn(b'data-access="setup"',html)
                    self.assertIn(b'Data Farm',html)
                    self.assertEqual(request(srv,method='HEAD'),(200,b''))
                    self.assertEqual(request(srv,'/data-farm.json')[0],401)
                    self.assertIn(b'/data-farm.json',request(srv,'/data-farm.js')[1])
                    self.assertEqual(request(srv,'/data-farm.json',header='Cookie: secret=fixture\r\n')[0],401)
                    self.assertNotEqual(request(srv,host='apps.razer.com')[0],200)
                    self.assertNotEqual(request(srv,'/data-farm.json?x=1')[0],200)
                    self.assertEqual(request(srv,sni='apps.razer.com')[0],403)
                    self.assertEqual(request(srv,'/feedback/')[0],404)
                    self.assertEqual(request(srv,'/feedback/login',method='POST')[0],404)
                finally:srv.shutdown();srv.server_close();t.join()

    def test_dns_list_ipv4_does_not_expand_https(self):
        import hosting, dns_lists as d
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);external_tls.issue(root/'ca',root/'tls')
            events=[]
            with patch.object(diagnostics,'emit',lambda event,**kw:events.append(dict(event=event,**kw))):
                srv=hosting.TLS(('127.0.0.1',0),external_tls.ExternalTLS(root/'tls'))
                thread=threading.Thread(target=srv.serve_forever,daemon=True);thread.start()
                try:
                    ctx=ssl.create_default_context(cafile=str(root/'tls'/'ca.crt'))
                    for host in ('192.0.2.42',d.LOCAL_HOST):
                        with ctx.wrap_socket(socket.create_connection(srv.server_address,timeout=5),server_hostname='apps.razer.com') as conn:
                            conn.sendall(('GET '+'/blocklist/razer-adguard.txt'+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode())
                            response=b''
                            while (chunk:=conn.recv(4096)):response+=chunk
                            self.assertIn(b'403 Forbidden',response)
                            self.assertEqual(response.split(b'\r\n\r\n',1)[1],b'')
                    self.assertNotIn('192.0.2.42',str(events))
                finally:srv.shutdown();srv.server_close();thread.join()
    def test_known_optional_sni_only(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);external_tls.issue(root/'ca',root/'tls');events=[]
            with patch.object(diagnostics,'emit',lambda event,**kw:events.append(dict(event=event,**kw))):
                srv=h.CookieTLS(('127.0.0.1',0),external_tls.ExternalTLS(root/'tls'));t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
                try:
                    ctx=ssl.create_default_context(cafile=str(root/'tls'/'ca.crt'))
                    for name,expected in (('silverapi.gold.razer.com','silverapi.gold.razer.com'),('private-fixture.invalid',None)):
                        with self.assertRaises(ssl.SSLError):
                            with socket.create_connection(srv.server_address,timeout=3) as raw:ctx.wrap_socket(raw,server_hostname=name)
                        for _ in range(100):
                            if len(events)>= (1 if expected else 2):break
                            time.sleep(.01)
                        self.assertEqual(events[-1]['host'],expected)
                    self.assertNotIn('private-fixture',str(events))
                finally:srv.shutdown();srv.server_close();t.join()
    def test_regional_diagnostic_production_listener(self):
        import hosting,log_display,bypass
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);external_tls.issue(root/'ca',root/'tls');events=[]
            with patch.object(diagnostics,'emit',lambda event,**kw:events.append(dict(event=event,**kw))),patch.object(hosting.Handler,'do_POST',side_effect=AssertionError('diagnostic POST dispatched')):
                srv=hosting.TLS(('127.0.0.1',0),external_tls.ExternalTLS(root/'tls'));t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
                try:
                    ctx=ssl.create_default_context(cafile=str(root/'tls'/'ca.crt'))
                    self.assertFalse(log_display.AWS_KINESIS_HOSTS & bypass.TUNNEL_HOSTS)
                    for name in sorted(log_display.AWS_KINESIS_HOSTS):
                        with ctx.wrap_socket(socket.create_connection(srv.server_address,timeout=5),server_hostname=name) as conn:
                            conn.sendall(f'POST / HTTP/1.1\r\nHost: {name}\r\nX-Amz-Target: Kinesis_20131202.PutRecords\r\nContent-Length: 128\r\nExpect: 100-continue\r\n\r\n'.encode())
                            response=b''
                            while (chunk:=conn.recv(4096)):response+=chunk
                            self.assertIn(b'403 Forbidden',response);self.assertNotIn(b'100 Continue',response);self.assertEqual(response.split(b'\r\n\r\n',1)[1],b'')
                        self.assertTrue(any(row.get('host')==name and row.get('category')=='diagnostic_host_tls_accepted' for row in events))
                    with self.assertRaises(ssl.SSLError):
                        with socket.create_connection(srv.server_address,timeout=5) as raw:ctx.wrap_socket(raw,server_hostname='kinesis.us-gov-west-1.amazonaws.com')
                finally:srv.shutdown();srv.server_close();t.join()
    def test_handshake_eof(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);external_tls.issue(root/'ca',root/'tls');events=[]
            with patch.object(diagnostics,'emit',lambda event,**kw:events.append(dict(event=event,**kw))):
                srv=h.CookieTLS(('127.0.0.1',0),external_tls.ExternalTLS(root/'tls'));t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
                try:
                    with socket.create_connection(('127.0.0.1',srv.server_port),timeout=3):pass
                    for _ in range(100):
                        if events:break
                        time.sleep(.01)
                    self.assertEqual(events[0]['stage'],'tls_handshake');self.assertEqual(events[0]['category'],'tls_peer_eof');self.assertIsNone(events[0]['host'])
                    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.load_verify_locations(cafile=str(root/'tls'/'ca.crt'))
                    with ctx.wrap_socket(socket.create_connection(('127.0.0.1',srv.server_port)),server_hostname='apps.razer.com') as s:self.assertTrue(s.version())
                finally:srv.shutdown();srv.server_close();t.join()


import unittest,tempfile,hashlib,io,contextlib,socket,ssl,json
from pathlib import Path
from unittest.mock import patch
import host_policy as h, diagnostics, server, feedback, recovery as r, recovery as w

class TypedServing(unittest.TestCase):
    def test_local_dns_list_content(self):
        import dns_lists as d, external_tls, bypass
        self.assertEqual(d.WHITELIST,server.HOSTS | bypass.TUNNEL_HOSTS | d.DOWNLOAD_HOSTS)
        self.assertEqual(d.BLOCKED,external_tls.DENIED_HOSTS)
        self.assertFalse(d.BLOCKED & d.WHITELIST)
        self.assertEqual(d.WHITELIST | d.BLOCKED,external_tls.TLS_NAMES | bypass.TUNNEL_HOSTS)
        self.assertEqual((len(d.WHITELIST),len(d.BLOCKED)),(21,32))
        self.assertTrue({'ec.razer.com','kinesis.us-east-1.amazonaws.com','u05srooyhc.execute-api.us-east-1.amazonaws.com'}<=d.BLOCKED)
        self.assertFalse({'razer.com','silverapi.gold.razer.com','battle.net','www.razer.com','assets2.razerzone.com'} & set(d.activity_names()))
        self.assertEqual(len(d.CORE_LINKS),4)
        for path in d.CORE_LINKS:
            allow=path.startswith('/whitelist/')
            expected=d.filter_hosts()[0 if allow else 1]
            pattern=('@@|{}|' if allow else '|{}|') if 'adguard' in path else '{}'
            body=d.render(path)
            self.assertEqual(body.decode().splitlines(),[pattern.format(h) for h in sorted(expected)])
            self.assertNotIn(b'#',body)
            self.assertEqual(body,d.render(path))
        self.assertIsNone(d.render('/not-a-list'))

    def test_axon_live_filter_lists(self):
        import os, bypass, dns_lists as d
        from tools import portal_settings as settings
        initial=d.redirect_template('10.0.0.16')
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass'), \
             patch.object(bypass,'AXON_PREFERENCE',Path(folder)/'axon-online.enabled'):
            for choice in (None,False,True):
                if choice is not None:bypass.set_axon(choice)
                enabled=choice is not False
                allowed,blocked=d.filter_hosts()
                self.assertEqual((len(allowed),len(blocked)),(21,32) if enabled else (19,34))
                self.assertFalse(allowed & blocked)
                self.assertEqual(allowed|blocked,d.WHITELIST|d.BLOCKED)
                for host in bypass.AXON_HOSTS:
                    self.assertEqual(host in allowed,bypass.admitted(host))
                    self.assertEqual(host in blocked,not enabled)
                self.assertEqual(initial,d.redirect_template('10.0.0.16'))
                self.assertEqual(set(settings.LIST_PATHS.values()),set(d.CORE_LINKS))
                lists=settings.lists()
                for key,path in settings.LIST_PATHS.items():
                    body=lists[key]
                    self.assertEqual(body,d.render(path).decode())
                    output=io.StringIO()
                    with contextlib.redirect_stdout(output):
                        self.assertEqual(settings.command(key.split('-')),0)
                    self.assertEqual(body,output.getvalue())
                    exact={line.strip('@|') for line in body.splitlines()}
                    self.assertEqual(exact,allowed if key.endswith('-allow') else blocked)
                    self.assertEqual('axon-assets-cdn.razerzone.com.gccdn.cn' in exact,key.endswith('-block'))

    def test_manual_redirect_template(self):
        import dns_lists as d
        hosts=d.activity_names()
        self.assertEqual(hosts[0],d.LOCAL_HOST)
        self.assertEqual(set(hosts),{d.LOCAL_HOST}|d.WHITELIST|d.BLOCKED)
        self.assertEqual(len(hosts),len(set(hosts)))
        self.assertEqual(d.render(d.REDIRECT_PATH).decode().splitlines(),hosts)
        for ip in ('10.0.0.16','172.16.1.22','192.168.3.2'):
            self.assertEqual(d.redirect_template(ip).splitlines(),[ip+' '+h for h in hosts])
        with self.assertRaises(ValueError):d.redirect_template('10.0.0.1\nother')

    def test_retired_wildcard_lists_do_not_publish_unrelated_domains(self):
        import dns_lists as d
        for name in ('pihole-api-gateway','adguard-api-gateway','pihole-api-gateway-regex'):
            self.assertIsNone(d.render('/blocklist/razer-'+name+'.txt'))

    def test_local_dns_list_routes_isolated(self):
        import dns_lists as d, hosting
        listener=hosting.HTTP(('127.0.0.1',0))
        thread=threading.Thread(target=listener.serve_forever,daemon=True);thread.start()
        try:
            def request(method,path,host=d.LOCAL_HOST,**extra):
                c=http.client.HTTPConnection('127.0.0.1',listener.server_port,timeout=5)
                try:
                    c.request(method,path,headers={'Host':host,**extra})
                    r=c.getresponse();return r.status,dict(r.getheaders()),r.read()
                finally:c.close()
            for path in d.LINKS:
                body=d.render(path)
                code,headers,got=request('GET',path)
                self.assertEqual((code,got),(200,body))
                self.assertEqual(headers['Content-Type'],'text/plain; charset=utf-8')
                self.assertEqual(headers['Content-Length'],str(len(body)))
                self.assertEqual(request('HEAD',path,host=d.LOCAL_HOST+':80')[::2],(200,b''))
                self.assertEqual(request('HEAD',path)[1]['Content-Length'],str(len(body)))
                for ipv4 in ('127.0.0.1','192.0.2.42','192.0.2.42:80'):
                    self.assertEqual(request('GET',path,host=ipv4)[::2],(200,body))
                    self.assertEqual(request('HEAD',path,host=ipv4)[::2],(200,b''))
                    self.assertEqual(request('HEAD',path,host=ipv4)[1]['Content-Length'],str(len(body)))
            self.assertEqual(request('GET',d.REDIRECT_PATH+'?ip=10.0.0.96')[0],404)
            self.assertEqual(request('GET',d.REDIRECT_PATH+'?ip=10.0.0.96',host='192.0.2.42')[0],403)
            self.assertEqual(request('POST',d.REDIRECT_PATH)[0],405)
            self.assertEqual(request('GET',d.REDIRECT_PATH,Authorization='private-fixture')[0],403)
            path='/blocklist/razer-pihole.txt'
            for host in (d.LOCAL_HOST,'192.0.2.42','192.0.2.42:80'):
                code,h,body=request('GET','/',host=host)
                expected=302 if host==d.LOCAL_HOST else 403
                self.assertEqual((code,body),(expected,b''))
                self.assertEqual(h.get('Location'),'https://razer.home.arpa/' if host==d.LOCAL_HOST else None)
                head,headers,empty=request('HEAD','/',host=host)
                self.assertEqual((head,headers.get('Location'),empty),(expected,h.get('Location'),b''))
                self.assertEqual(request('GET','/feedback/',host=host)[0],404)
                self.assertEqual(request('GET','/data-farm.json',host=host)[0],403)
                self.assertEqual(request('GET','/',host=host,Cookie='private=fixture')[0],403)
            for target in ('/healthz','/blocklist/../ca.crt','/blocklist/razer-pihole.txt?secret=test','//blocklist/razer-pihole.txt','http://razer.home.arpa'+path):
                self.assertEqual(request('GET',target)[0],404)
            for method in ('OPTIONS','POST','PATCH','DELETE','PUT'):
                self.assertEqual(request(method,path)[0],405)
            self.assertEqual(request('GET',path,Authorization='private-fixture')[0],403)
            self.assertEqual(request('GET',path,**{'Content-Length':'1'})[0],400)
            self.assertEqual(request('GET',path,host='unknown.example')[0],403)
            self.assertEqual(request('GET',path,host='kinesis.us-east-1.amazonaws.com')[0],403)
            self.assertEqual(request('GET',path,host=d.LOCAL_HOST+':443')[0],403)
            for target in ('/healthz','/synapse/assets/index.json','/blocklist/../ca.crt',path+'?x=1','http://192.0.2.42'+path):
                self.assertEqual(request('GET',target,host='192.0.2.42')[0],403)
            self.assertEqual(request('GET','/'+path,host='192.0.2.42')[0],404)
            self.assertEqual(request('POST',path,host='192.0.2.42')[0],405)
            self.assertEqual(request('GET',path,host='192.0.2.42',Authorization='private-fixture')[0],403)
            self.assertEqual(request('GET',path,host='192.0.2.42',**{'Content-Length':'1'})[0],400)
            for invalid in ('192.0.2.42:443','192.000.2.42','999.1.2.3','192.0.2.42.example','[::1]'):
                self.assertEqual(request('GET',path,host=invalid)[0],403)
            # Duplicate Host fields must never select the local list host.
            with socket.create_connection(('127.0.0.1',listener.server_port),timeout=5) as c:
                c.sendall(('GET '+path+' HTTP/1.1\r\nHost: '+d.LOCAL_HOST+'\r\nHost: apps.razer.com\r\nConnection: close\r\n\r\n').encode())
                self.assertIn(b'403',c.recv(128).split(b'\r\n')[0])
        finally:
            listener.shutdown();listener.server_close();thread.join()
        self.worker.assert_not_called()
        self.assertTrue(any(x.get('host')==d.LOCAL_HOST and x.get('public_path')==path and x.get('status')==200 for x in self.events))
        self.assertNotIn('192.0.2.42',str(self.events))
        self.assertNotIn('127.0.0.1',str([x for x in self.events if x.get('public_path') in d.LINKS]))
        # The conventional mirror host has its original policy; cannot return our list projection.
        self.assertNotEqual(self.req(path,cookie=False),(200,d.render(path)))
        self.assertNotEqual(self.req(d.REDIRECT_PATH,cookie=False),(200,d.render(d.REDIRECT_PATH)))

    add=Cookies.add;req=Cookies.req;stop=Cookies.stop
    def setUp(self):
        Cookies.setUp(self)
        self.api='/api/release-notes?app=synapse&os=windows';self.json=b'[]';self.add(self.host,self.api,self.json,'application/json','api_integrity.json')
        self.fb='/feedback/';self.fbbody=b'<html>feedback fixture</html>';self.add(self.host,self.fb,self.fbbody,'text/html')
        for obj,k,v in [(h,'API_PINS',{**h.API_PINS,'https://'+self.host+self.api:hashlib.sha256(self.json).hexdigest()}),(h,'FEEDBACK_PIN',hashlib.sha256(self.fbbody).hexdigest())]:
            p=patch.object(obj,k,v);p.start();self.addCleanup(p.stop)
    def audit_fixture(self,path,body,mime):
        import hosting
        self.srv.RequestHandlerClass=hosting.Handler
        file=self.add(self.host,path,body,mime)
        pins={**h.AUDIT_PINS,h.ORIGIN+path:hashlib.sha256(body).hexdigest()}
        for obj,key in ((h,'AUDIT_PINS'),(server.compatibility.RULES,'audit_public_pins')):
            fixture=patch.object(obj,key,pins) if obj is h else patch.dict(obj,{key:pins})
            fixture.start();self.addCleanup(fixture.stop)
        return file
    def test_alisha_exact_filename_selector_local_only(self):
        a=h.a;path='/synapse/assets/index.json';target=path+'?filter=synapseAssets.json'
        self.assertEqual(a.ALISHA_INDEX_ALIAS,h.ORIGIN+target)
        self.assertEqual(a.ALISHA_INDEX_SHA256,'6043723196e0a1fcf183f8ca1ba63597c7863d5657765169ae4e8ea1ba1e0ef8')
        self.assertEqual(a.ALISHA_INDEX_BYTES,11944)
        self.assertNotIn(a.ALISHA_INDEX_ALIAS,a.FILTER_INDEX_URLS)
        self.assertIsNone(a.app_url(a.ALISHA_INDEX_ALIAS))
        self.assertEqual(a.declared_asset_filters(('"' + a.ALISHA_INDEX_ALIAS + '"').encode()),set())
        self.assertFalse(h.recovery.scope(a.ALISHA_INDEX_ALIAS,{a.ALISHA_INDEX_ALIAS}))
        self.assertIsNone(h.recoverable(a.ALISHA_INDEX_ALIAS))
        self.assertEqual(list(h.typed_candidates(a.ALISHA_INDEX_ALIAS)),[(a.SHARED_INDEX,'sha256',a.ALISHA_INDEX_SHA256)])
        self.assertEqual(self.req(target,cookie=False),(404,b''))
        body=b'[{"url":"/synapse/assets/js/fixture.js","revision":"0123456789abcdef0123456789abcdef"}]'
        f=self.add(self.host,path,body,'application/json')
        self.assertEqual(self.req(target,cookie=False),(404,b''))
        with patch.object(a,'ALISHA_INDEX_SHA256',hashlib.sha256(body).hexdigest()),patch.object(a,'ALISHA_INDEX_BYTES',len(body)):
            self.assertEqual(self.req(target,cookie=False),(200,body))
            self.assertEqual(self.response['Content-Type'],'application/json')
            self.assertEqual(self.req(target,method='HEAD',cookie=False),(200,b''))
            self.assertEqual(self.response['Content-Length'],str(len(body)))
            self.assertEqual(self.req(target,cookie=True),(200,body))
            self.assertEqual(self.req(target,headers={'Authorization':'fixture-secret'},cookie=False),(403,b''))
            self.assertEqual(self.req(target,headers={'Proxy-Authorization':'fixture-secret'},cookie=False),(403,b''))
            self.assertEqual(self.req(target,method='POST',cookie=False),(403,b''))
            current=server.resolve_exact(self.host,path)
            changed=(current[0],dict(current[1],sha256='0'*64),current[2])
            with patch.object(server,'resolve_exact',return_value=changed),patch.object(h,'BASE_RESOURCE_RESOLVER',return_value=current) as fallback:
                self.assertIsNone(server.resolve(self.host,target))
                fallback.assert_not_called()
            for other in ('?filter=other.json','?filter=SynapseAssets.json','?filter=synapseAssets%2ejson','?filter=synapseAssets.json&extra=1','?filter=synapseAssets.json&filter=synapseAssets.json'):
                self.assertEqual(self.req(path+other,cookie=False),(404,b''))
            self.assertEqual(self.req(target,host='app-assets.razer.com',cookie=False),(404,b''))
            self.add(self.host,path,body,'text/html')
            self.assertEqual(self.req(target,cookie=False),(404,b''))
            self.add(self.host,path,body,'application/json')
            f.write_bytes(b'corrupt')
            self.assertEqual(self.req(target,cookie=False),(503,b''))
            self.add(self.host,path,b'[]','application/json')
            self.assertEqual(self.req(target,cookie=False),(404,b''))
        self.worker.assert_not_called()
    def test_thx_verified_recovery_root(self):
        # Synthetic test fixture only; production alias is pinned to the
        # independently observed original digest, not these bytes.
        body=b'<html><title>THX Spatial Audio fixture</title></html>'
        sha=hashlib.sha256(body).hexdigest()
        objects=r.ROOT/'objects';records=r.ROOT/'records'
        objects.mkdir(parents=True);records.mkdir()
        f=objects/sha;f.write_bytes(body)
        record=r.record_path(r.ROOT,h.THX_INDEX)
        meta={'source':h.THX_INDEX,'status':200,'bytes':len(body),'sha256':sha,'content_type':'text/html'}
        record.write_text(json.dumps(meta))
        self.assertEqual(h.THX_PIN,'48de9aa720d172759ec3a2ea430d3e3a308aece2412be283daba6456511ca477')
        self.assertEqual(h.THX_BYTES,2172)
        with patch.object(h,'THX_PIN',sha),patch.object(h,'THX_BYTES',len(body)):
            for cookie in (True,False):
                self.assertEqual(self.req('/sophie/',cookie=cookie),(200,body))
                self.assertEqual(self.response['Content-Type'],'text/html')
                self.assertEqual(self.req('/sophie/',method='HEAD',cookie=cookie),(200,b''))
                self.assertEqual(self.response['Content-Length'],str(len(body)))
            self.assertEqual(self.req('/sophie/index.html',cookie=False),(200,body))
            self.assertEqual(self.req('/sophie/?unknown=1',cookie=False),(404,b''))
            self.assertEqual(self.req('/sophie/?account_id=fixture-secret',cookie=False),(403,b''))
            self.assertEqual(self.req('/sophie/',method='POST',cookie=False),(403,b''))
            self.assertEqual(self.req('/sophie/',headers={'Authorization':'fixture-secret'},cookie=False),(403,b''))
            self.worker.assert_not_called()
            f.write_bytes(b'corrupted')
            self.assertEqual(self.req('/sophie/',cookie=False),(503,b''))
            f.write_bytes(body)
            for changes in ({'sha256':'0'*64},{'bytes':len(body)+1},{'content_type':'application/json'},{'source':h.ORIGIN+'/sophie-lite/index.html'}):
                record.write_text(json.dumps({**meta,**changes}))
                self.assertEqual(self.req('/sophie/',cookie=False),(404,b''))
            self.worker.assert_not_called()

    def test_thx_no_cross_application_or_unpinned_fallback(self):
        body=b'<html>7.1 Surround Sound</html>'
        self.add(self.host,'/sophie-lite/index.html',body,'text/html')
        self.assertEqual(self.req('/sophie/',cookie=False),(404,b''))
        self.add(self.host,'/sophie/index.html',body,'text/html')
        self.assertEqual(self.req('/sophie/',cookie=False),(404,b''))
        self.worker.assert_not_called()

    def test_thx_short_revision_exact_pins(self):
        # Production evidence must match both hosting and acquisition.
        # Fixture bodies below are synthetic test data, never published.
        rows={
            '/sophie/static/js/main.0dad7d2f.chunk.js':('f4ed9359e7dfc1a0ebd8','73f4776b2deb984b9c40537ee053a6c2587078d80d532be9aefaf4ea4cdef60c','application/javascript'),
            '/sophie/static/css/main.6b373df4.chunk.css':('f4ed9359e7dfc1a0ebd8','06bfc7216c19082cddd42695c86997c39d8e8d011d1a13ba5fcb263a90b3f793','text/css'),
            '/sophie/static/js/runtime-main.008ec9be.js':('e74ec65044c39524003e','bcfe7a12e93c6d175956e5e6b7ba83969c054d635acb1132c045090fa95c55cf','application/javascript'),
            '/sophie/static/js/2.73c0ac19.chunk.js':('8f6c88dabad3938e63d0','5ea8c1af94065e8bc30ef51626497042c3d114f121aa627d453b59acfde47e80','application/javascript'),
        }
        rules=server.compatibility.RULES
        for path,(revision,digest,mime) in rows.items():
            base=h.ORIGIN+path;url=base+'?__WB_REVISION__='+revision
            self.assertIn(revision,rules['revisions'][base])
            self.assertEqual(rules['pins'][url],digest)
            self.assertEqual(h.a.ORIGIN_REVISION_ALIASES[url],digest)
            self.assertEqual(list(h.typed_candidates(url)),[(base,'sha256',digest)])
            body=(b'body{color:black}' if mime=='text/css' else b'self.fixture=1;')+path.encode()
            f=self.add(self.host,path,body,mime)
            # Real unrelated local bytes must not pass the authentic revision pin.
            target=path+'?__WB_REVISION__='+revision
            self.assertEqual(self.req(target,cookie=False),(404,b''))
            with patch.dict(rules['pins'],{url:hashlib.sha256(body).hexdigest()}):
                self.assertEqual(self.req(target,cookie=False),(200,body))
                self.assertEqual(self.response['Content-Type'],mime)
                self.assertEqual(self.req(target,method='HEAD',cookie=False),(200,b''))
                self.assertEqual(self.response['Content-Length'],str(len(body)))
                self.assertEqual(self.req(target,cookie=True),(200,body))
                self.assertEqual(self.req(path+'?__WB_REVISION__='+'0'*20,cookie=False),(404,b''))
                self.assertEqual(self.req(target+'&extra=1',cookie=False),(404,b''))
                self.assertEqual(self.req(target,headers={'Authorization':'fixture-secret'},cookie=False),(403,b''))
                self.assertEqual(self.req(target,method='POST',cookie=False),(403,b''))
                f.write_bytes(b'corrupt')
                self.assertEqual(self.req(target,cookie=False),(503,b''))
            self.worker.assert_not_called()

    def test_thx_media_only_exact_verified_base_or_revision(self):
        rules=server.compatibility.RULES
        for url,(rev,size,sha) in h.a.THX_MEDIA_PINS.items():
            path=url.removeprefix(h.ORIGIN); target=path+'?__WB_REVISION__='+rev
            self.assertEqual(rules['pins'][h.ORIGIN+target],sha)
            self.assertEqual(h.a.ORIGIN_REVISION_ALIASES[h.ORIGIN+target],sha)
            self.assertEqual(list(h.typed_candidates(h.ORIGIN+target)),[(url,'sha256',sha)])
            self.assertIsNone(server.resolve(self.host,target))
            body=(b'<svg xmlns="http://www.w3.org/2000/svg"/>' if path.endswith('.svg') else b'synthetic font test')+b' '
            mime='image/svg+xml' if path.endswith('.svg') else 'application/vnd.ms-fontobject'
            f=self.add(self.host,path,body,mime)
            self.assertIsNone(server.resolve(self.host,path))
            self.assertIsNone(server.resolve(self.host,target))
            # Test synthetic bytes only with patched pins, never shipped as assets.
            digest=hashlib.sha256(body).hexdigest()
            with patch.dict(h.a.THX_MEDIA_PINS,{url:(rev,len(body),digest)}),patch.dict(rules['pins'],{h.ORIGIN+target:digest}):
                for supplied in (path,target):
                    self.assertEqual(self.req(supplied,cookie=False),(200,body))
                    self.assertEqual(self.req(supplied,cookie=True),(200,body))
                    self.assertEqual(self.req(supplied,method='HEAD',cookie=False),(200,b''))
                self.assertEqual(self.req(path+'?__WB_REVISION__='+'0'*32,cookie=False),(404,b''))
                self.assertEqual(self.req(target+'&other=1',cookie=False),(404,b''))
                self.assertEqual(self.req(target,headers={'Authorization':'fixture-secret'},cookie=False),(403,b''))
                self.assertEqual(self.req(target,method='POST',cookie=False),(403,b''))
                f.write_bytes(b'corrupted')
                self.assertEqual(self.req(target,cookie=False),(503,b''))
        self.worker.assert_not_called()

    def test_audit_macro_query_and_local_credentials(self):
        path=h.MACRO_ICON.removeprefix(h.ORIGIN);body=b'fixture-icon';f=self.audit_fixture(path,body,'image/x-icon')
        for query in ('','?v=1.2.3','?timestamp=1790000000000','?cacheBust=1790000000000'):
            self.assertEqual(self.req(path+query,headers={'Authorization':'fixture-secret'}),(200,body))
            self.assertEqual(self.req(path+query,cookie=False),(200,body))
        for query in ('?unknown=1','?v=1&v=2','?token=fixture-secret','?__WB_REVISION__='+'0'*32,'?version=other'):
            self.assertEqual(self.req(path+query,headers={'Authorization':'fixture-secret'})[0],403)
        self.assertEqual(self.req(path,headers={'Proxy-Authorization':'fixture-secret'})[0],403)
        self.assertEqual(self.req(path,method='POST',headers={'Authorization':'fixture-secret'})[0],403)
        f.write_bytes(b'corrupted');self.assertEqual(self.req(path,headers={'Authorization':'fixture-secret'})[0],503)
        self.worker.assert_not_called()
    def test_audit_migration_query_and_log(self):
        path='/profile-migration/';body=b'<html>public shell</html>';self.audit_fixture(path,body,'text/html')
        for q in ('?app=synapse','?app=synapse&timestamp=1790000000000','?org_app_name=chroma-app'):
            self.assertEqual(self.req(path+q,cookie=False),(200,body))
        self.assertEqual(self.req(path+'?app=unknown',cookie=False)[0],404)
        # A pinned, verified static dependency can be named without exposing the query or Authorization.
        css='/profile-migration/static/css/main.aae74ec8.css';self.audit_fixture(css,b'body{}','text/css')
        self.assertEqual(self.req(css,headers={'Authorization':'fixture-secret'}),(200,b'body{}'))
        deadline=time.monotonic()+2
        while not any(row.get('public_path')==css for row in self.events) and time.monotonic()<deadline:time.sleep(.01)
        self.assertEqual(self.events[-1]['public_path'],css);self.assertNotIn('fixture-secret',str(self.events))
        self.worker.assert_not_called()
    def test_audit_release_new_acquired_pin(self):
        import hosting
        self.srv.RequestHandlerClass=hosting.Handler
        body=b'{"title":"public release","firstPost":"original fixture"}';digest=hashlib.sha256(body).hexdigest()
        self.add(self.host,self.api,body,'application/json','api_integrity.json')
        import usage
        record=usage.record
        def delayed_record(*args,**kwargs):
            # Exercise the real delayed completion path without skipping persistence.
            time.sleep(.25)
            return record(*args,**kwargs)
        with patch.object(h,'AUDIT_RELEASE_DIGEST',digest),patch.object(server.compatibility,'AUDIT_RELEASE_DIGEST',digest),patch.object(usage,'record',side_effect=delayed_record):
            self.assertEqual(self.req(self.api,headers={'Authorization':'fixture-secret'}),(200,body))
            self.assertEqual(self.req('/api/release-notes?app=chroma&os=windows',headers={'Authorization':'fixture-secret'})[0],403)
            self.assertEqual(self.req(self.api+'&account_id=fixture-secret',headers={'Authorization':'fixture-secret'})[0],403)
            events=[e for e in self.events if e.get('event')=='http']
            self.assertEqual([e['status'] for e in events],[200,403,403])
            self.assertTrue(events[0].get('release_payload_shared'))
            self.assertTrue(events[0].get('body_write_complete'))
            self.assertFalse(any(e.get('release_payload_shared') for e in events[1:]))
            self.assertNotIn('fixture-secret',str(self.events))
            rows=usage.rows();self.assertEqual([row['source'] for row in rows],[h.ORIGIN+self.api])
            self.assertEqual(rows[0]['sha256'],digest)
            self.assertNotIn('fixture-secret',str(rows))
        self.worker.assert_not_called()
    def test_api_cookie(self):self.assertEqual(self.req(self.api),(200,self.json));self.worker.assert_not_called()
    def test_api_reordered(self):self.assertEqual(self.req('/api/release-notes?os=windows&app=synapse'),(200,self.json));self.worker.assert_not_called()
    def test_api_private(self):self.assertEqual(self.req(self.api+'&account_id=synthetic'),(403,b''));self.worker.assert_not_called()
    def test_api_wrong_hash(self):
        with patch.object(h,'API_PINS',{'https://'+self.host+self.api:'0'*64}):self.assertEqual(self.req(self.api),(403,b''))
    def test_api_unknown(self):self.assertEqual(self.req('/api/unknown?app=synapse'),(403,b''));self.worker.assert_not_called()
    def test_api_auth(self):self.assertEqual(self.req(self.api,headers={'Authorization':'synthetic'}),(403,b''))
    def test_chroma_exact_and_reordered(self):
        canonical=h.a.CHROMA_RELEASE_NOTES_URL.removeprefix(h.ORIGIN);body=b'{"title":"Chroma fixture","firstPost":"Independent payload"}'
        self.add(self.host,canonical,body,'application/json','api_integrity.json')
        reordered='/api/release-notes?app=chroma&os=windows&version=4.0.63.2610281118'
        for path in (canonical,reordered):
            for cookie in (True,False):self.assertEqual(self.req(path,cookie=cookie),(200,body))
        self.assertEqual(self.req(self.api),(200,self.json));self.worker.assert_not_called()
    def test_release_no_cross_app_or_version_fallback(self):
        for path in ('/api/release-notes?app=chroma&os=windows&version=4.0.63.2610281118','/api/release-notes?app=synapse&os=windows&version=4.0.63.2610281118'):
            self.assertEqual(self.req(path),(403,b''))
            self.assertEqual(self.req(path,cookie=False),(404,b''))
    def test_release_new_version_schema_and_privacy(self):
        path='/api/release-notes?version=4.0.65.123&app=chroma&os=windows';body=b'{"title":"fixture","firstPost":"original"}'
        self.add(self.host,path,body,'application/json','api_integrity.json')
        self.assertEqual(self.req('/api/release-notes?os=windows&app=chroma&version=4.0.65.123'),(200,body))
        self.assertEqual(self.req(path+'&token=private-fixture'),(403,b''));self.assertEqual(self.req(path,headers={'Authorization':'synthetic'}),(403,b''))
        self.add(self.host,path,b'[]','application/json','api_integrity.json');self.assertEqual(self.req(path),(503,b''))
        self.add(self.host,path,body,'text/html','api_integrity.json');self.assertEqual(self.req(path),(403,b''))
        self.worker.assert_not_called()
    def test_feedback_navigation(self):
        self.assertEqual(self.req('/feedback/?path=%2Fsynapse%2Fdashboard%2F&app=synapse'),(200,self.fbbody));self.worker.assert_not_called()
    def test_feedback_unknown(self):
        for p in ('/feedback/?app=synapse&path=/unknown/','/feedback/?app=synapse&path=/chroma-app/dashboard/','/feedback/?app=synapse&path=/synapse/dashboard/&extra=1','/feedback/?app=synapse&path=/synapse/products/170/mw/'):
            self.assertEqual(self.req(p),(403,b''))
        self.worker.assert_not_called()
    def test_feedback_duplicate(self):self.assertEqual(self.req('/feedback/?app=synapse&app=synapse'),(403,b''))
    def test_bad_alias(self):
        for u in h.BAD_ALIASES:
            p=u.removeprefix(h.ORIGIN);self.assertEqual(self.req(p,cookie=False),(404,b''));self.assertEqual(self.req(p),(404,b''))
    def test_correct_worker(self):
        p='/app-launcher/service-worker.js';b=b'self.addEventListener("install",()=>{});';self.add(self.host,p,b,'application/javascript');self.assertEqual(self.req(p),(200,b));self.worker.assert_not_called()
    def test_wrong_mime_exact(self):
        p='/app-launcher/service-worker.js';self.add(self.host,p,b'<html>wrong</html>','text/html');self.assertEqual(self.req(p),(404,b''))
    def test_device_retained(self):self.assertEqual(self.req('/synapse/products/170/mw/index.html?containerId=synthetic'),(200,self.body))
    def test_legacy_post_denials_remain_local(self):
        ready=threading.Event()
        def emit(event,**fields):
            self.events.append(dict(event=event,**fields));ready.set()
        with patch.object(diagnostics,'emit',emit):
            for extended in ('0','1'):
                with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':extended}):
                    for path in ('/api/legacy/i6YU3mug/product/get','/api/legacy/yriWYWTy/product/get','/api/legacy/O1MFnpKa/prod/productlist/get'):
                        ready.clear()
                        self.assertEqual(self.req(path,method='POST',host='manifest.razerapi.com',cookie=False,headers={'Content-Type':'application/json','Content-Length':'0'}),(403,b''))
                        self.assertTrue(ready.wait(2))
                        self.assertTrue(self.events[-1]['legacy_manifest_post'])
                    ready.clear()
                    self.assertEqual(self.req('/api/unknown',method='POST',host='manifest.razerapi.com',cookie=False),(403,b''))
                    self.assertTrue(ready.wait(2))
                    self.assertNotIn('legacy_manifest_post',self.events[-1])
        self.worker.assert_not_called()
    def test_post_denied(self):self.assertEqual(self.req('/api/unknown',method='POST',host='manifest.razerapi.com',cookie=False,headers={'Content-Type':'application/json','Content-Length':'0'}),(403,b''));self.worker.assert_not_called()
    def test_cookie_unknown(self):self.assertEqual(self.req('/unknown.js'),(403,b''));self.worker.assert_not_called()
    def test_cookie_launcher_auth(self):self.assertEqual(self.req('/app-launcher/service-worker.js',headers={'Authorization':'synthetic'}),(403,b''));self.worker.assert_not_called()

class TypedWorker(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);root=Path(t.name);self.data=root/'Resources';self.data.mkdir();self.root=root/'recovery';self.url=h.ORIGIN+'/app-launcher/service-worker.js';self.body=b'self.addEventListener("install",()=>{});';self.mime='application/javascript';self.calls=[]
        def fetch(url,expected,tmp,deadline,room):
            self.calls.append(url);tmp.write_bytes(self.body);return 'recovered',{'source':url,'status':200,'bytes':len(self.body),'sha256':hashlib.sha256(self.body).hexdigest(),'content_type':self.mime}
        self.worker=w.TypedRecovery(self.root,self.data,fetch);p=patch.object(r,'MIN_FREE',0);p.start();self.addCleanup(p.stop)
    def test_new_declaration(self):
        self.assertEqual(self.worker.get(self.url),'recovered');self.assertEqual(self.worker.get(self.url),'available');self.assertEqual(self.calls,[self.url]);self.assertEqual(r.read_record(self.root,self.url)[0].read_bytes(),self.body)
    def test_mime_rejected(self):self.mime='text/html';self.assertEqual(self.worker.get(self.url),'recovery_failed');self.assertEqual(self.worker.detail,'mime_mismatch');self.assertIsNone(r.read_record(self.root,self.url))
    def test_disguised_html(self):self.body=b'<!DOCTYPE html><html>bad</html>';self.assertEqual(self.worker.get(self.url),'recovery_failed');self.assertEqual(self.worker.detail,'mime_mismatch');self.assertIsNone(r.read_record(self.root,self.url))
    def test_no_unknown(self):
        with contextlib.redirect_stdout(io.StringIO()) as buf:self.assertEqual(self.worker.get(h.ORIGIN+'/app-launcher/private-synthetic-unknown.js'),'ineligible')
        self.assertNotIn('private-synthetic',buf.getvalue());self.assertEqual(self.calls,[])
    def test_no_query(self):self.assertEqual(self.worker.get(self.url+'?secret=1'),'ineligible');self.assertEqual(self.calls,[])
    def test_public_recovery_attribution(self):
        from acquisition import OBSERVED_DASHBOARD_769
        self.worker.raw_transport=lambda *args: ('upstream_404',None)
        url=sorted(OBSERVED_DASHBOARD_769)[0]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.worker.get(url),'upstream_404')
            self.assertEqual(self.worker.get(url+'?secret=synthetic'),'ineligible')
            self.assertEqual(self.worker.get(h.ORIGIN+'/private-synthetic-unknown.js'),'ineligible')
        text=out.getvalue();self.assertIn('resource='+url[8:],text)
        self.assertEqual(text.count('resource='),1);self.assertNotIn('secret=synthetic',text);self.assertNotIn('private-synthetic',text)

    def test_thx_pinned_recovery_rejects_wrong_bytes_and_commits_exact_passive_asset(self):
        url='https://apps.razer.com/sophie/static/media/user.8cad99d5.svg'
        self.body=b'<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>'
        self.mime='image/svg+xml'
        self.assertEqual(self.worker.get(url),'recovery_failed')
        self.assertIsNone(r.read_record(self.root,url))
        # A new declaration identity is allowed to be retried; test uses isolated synthetic data.
        sha=hashlib.sha256(self.body).hexdigest()
        md5=hashlib.md5(self.body,usedforsecurity=False).hexdigest()
        with patch.dict(h.a.THX_MEDIA_PINS,{url:(md5,len(self.body),sha)}):
            self.worker.cooldown.clear(); self.worker.last=0
            self.assertEqual(self.worker.get(url),'recovered')
            self.assertEqual(r.read_record(self.root,url)[0].read_bytes(),self.body)
            self.assertEqual(self.worker.get(url),'available')
    def test_thx_pinned_svg_still_rejects_active_content(self):
        url='https://apps.razer.com/sophie/static/media/user.8cad99d5.svg'
        self.body=b'<svg xmlns="http://www.w3.org/2000/svg"><script>fixture</script></svg>'
        self.mime='image/svg+xml'
        sha=hashlib.sha256(self.body).hexdigest()
        md5=hashlib.md5(self.body,usedforsecurity=False).hexdigest()
        with patch.dict(h.a.THX_MEDIA_PINS,{url:(md5,len(self.body),sha)}):
            self.assertEqual(self.worker.get(url),'recovery_failed')
            self.assertEqual(self.worker.detail,'svg_executable_element')
            self.assertIsNone(r.read_record(self.root,url))

    def test_discovered_recovery_attribution(self):
        parent='https://apps.razer.com/sophie/precache-manifest.fixture.js'
        child='https://apps.razer.com/sophie/static/js/new.01234567.js'
        unknown='https://apps.razer.com/sophie/static/js/unknown.js'
        body=('self.__precacheManifest=[{"url":"'+child+'","revision":"'+hashlib.md5(self.body,usedforsecurity=False).hexdigest()+'"}];').encode()
        path=self.data/'apps.razer.com';path.mkdir()
        (path/(hashlib.sha256(parent.encode()).hexdigest()+'.resource')).write_bytes(body)
        (self.data/'package_integrity.json').write_text(json.dumps({parent:{'source':parent,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}}))
        from diagnostics import declared_log_target
        self.assertIsNone(declared_log_target(child[8:]))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.worker.get(child),'recovered')
            self.assertEqual(self.worker.get(child),'available')
            self.assertEqual(self.worker.get(unknown),'ineligible')
            self.assertEqual(self.worker.get(child+'?token=synthetic'),'ineligible')
        text=out.getvalue();self.assertEqual(text.count('resource='+child[8:]),2)
        self.assertNotIn(unknown[8:],text);self.assertNotIn('token=synthetic',text)

    def test_discovered_failure_attribution(self):
        child='https://apps.razer.com/sophie/static/js/new.01234567.js'
        self.worker.catalog.add(child);self.worker.last=w.time.monotonic()
        self.worker.raw_transport=lambda *args: ('upstream_404',None)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.worker.get(child),'upstream_404')
            self.assertEqual(self.worker.get(child),'cooldown')
        # One actual failure is logged; cooldowns must not repeat the warning.
        self.assertEqual(out.getvalue().count('resource='+child[8:]),1)

    def test_default_profile_graphic_declared_recovery(self):
        # Simulate a verified precache declaration, not a client-selected URL.
        parent='https://apps.razer.com/sophie/precache-manifest.fixture.js'
        child='https://apps.razer.com/sophie/static/media/icon_profiles_default.dbece18b.svg'
        unknown='https://apps.razer.com/sophie/static/media/icon_profiles_unknown.01234567.svg'
        self.body=b'<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>';self.mime='image/svg+xml'
        body=('self.__precacheManifest=[{"url":"'+child+'","revision":"'+hashlib.md5(self.body,usedforsecurity=False).hexdigest()+'"}];').encode()
        path=self.data/'apps.razer.com';path.mkdir()
        (path/(hashlib.sha256(parent.encode()).hexdigest()+'.resource')).write_bytes(body)
        (self.data/'package_integrity.json').write_text(json.dumps({parent:{'source':parent,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}}))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.worker.get(child),'recovered')
            self.assertEqual(self.worker.get(child),'available')
            self.assertEqual(self.worker.get(unknown),'ineligible')
            self.assertEqual(self.worker.get(child+'?token=synthetic'),'ineligible')
        text=out.getvalue();self.assertEqual(text.count('resource='+child[8:]),2)
        self.assertNotIn(unknown[8:],text);self.assertNotIn('token=synthetic',text)

    def test_default_media_failure_attribution(self):
        child='https://apps.razer.com/sophie/static/media/Helicopter6105_91_RearRight_44k.f03cb5c9.wav'
        self.worker.catalog.add(child);self.worker.last=w.time.monotonic()
        self.worker.raw_transport=lambda *args: ('upstream_404',None)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.worker.get(child),'upstream_404')
            self.assertEqual(self.worker.get(child),'cooldown')
        # One actual failure is logged; cooldowns must not repeat the warning.
        self.assertEqual(out.getvalue().count('resource='+child[8:]),1)

    def test_error_kinds(self):
        self.assertEqual(w.error_kind(ssl.SSLCertVerificationError('secret')),'upstream_certificate');self.assertEqual(w.error_kind(socket.gaierror('secret')),'dns_failure');self.assertEqual(w.error_kind(OSError('nonpublic DNS')),'nonpublic_dns');self.assertEqual(w.error_kind(ValueError('asset MIME')),'mime_mismatch')
    def test_upstream_error(self):
        def failed(*args):raise TimeoutError('sensitive diagnostic')
        self.worker.raw_transport=failed
        with contextlib.redirect_stdout(io.StringIO()) as buf:self.assertEqual(self.worker.get(self.url),'recovery_failed')
        self.assertEqual(self.worker.detail,'timeout');self.assertNotIn('sensitive diagnostic',buf.getvalue())


class WifiLayout(unittest.TestCase):
    """Derived UI response must not mutate original records or bypass privacy."""
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.host='apps.razer.com'
        self.target='/synapse/alexa/static/css/main.e8d01ff6.css'
        self.original=b'.modal-content{height:192px;width:400px}'
        self.sha=hashlib.sha256(self.original).hexdigest()
        self.rows={}; self.file=self.add(self.target,self.original)
        for k,v in [('ROOT',self.root),('OVERLAY_ENABLED',False)]:
            p=patch.object(server,k,v);p.start();self.addCleanup(p.stop)
        self.srv=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler)
        self.thread=threading.Thread(target=self.srv.serve_forever,daemon=True);self.thread.start();self.addCleanup(self.stop)
    def add(self,target,body,mime='text/css'):
        url='https://'+self.host+target
        f=self.root/self.host/(hashlib.sha256(url.encode()).hexdigest()+'.resource')
        f.parent.mkdir(exist_ok=True);f.write_bytes(body)
        self.rows[url]={'source':url,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest(),'status':200,'content_type':mime,'original_headers':{'ETag':'"vendor"','Cache-Control':'max-age=31536000','x-amz-meta-sha256':hashlib.sha256(body).hexdigest()}}
        (self.root/'package_integrity.json').write_text(json.dumps(self.rows));return f
    def stop(self):
        self.srv.shutdown();self.srv.server_close();self.thread.join()
    def req(self,target=None,method='GET',**headers):
        c=http.client.HTTPConnection('127.0.0.1',self.srv.server_port,timeout=5)
        try:
            c.request(method,target or self.target,headers={'Host':self.host,**headers});r=c.getresponse();return r.status,dict(r.getheaders()),r.read()
        finally:c.close()
    def test_exact_derivative_and_archive_integrity(self):
        for url in server.compatibility.WIFI_LAYOUT_STYLES:
            target=url.removeprefix('https://'+self.host);f=self.add(target,self.original)
            code,h,body=self.req(target)
            self.assertEqual(code,200);self.assertEqual(body,self.original+server.compatibility.WIFI_LAYOUT_CSS)
            self.assertEqual(h['Content-Length'],str(len(body)));self.assertEqual(h['ETag'],'"'+hashlib.sha256(body).hexdigest()+'"')
            self.assertEqual(h['X-Razer-Mirror-Original-SHA256'],self.sha);self.assertEqual(h['X-Razer-Mirror-Representation'],'wifi-dialog-layout-v1')
            self.assertEqual(h['Cache-Control'],'no-store');self.assertNotIn('x-amz-meta-sha256',h);self.assertEqual(f.read_bytes(),self.original)
        before=(self.root/'package_integrity.json').read_bytes();self.req();self.assertEqual((self.root/'package_integrity.json').read_bytes(),before)
    def test_head_range_and_if_range(self):
        _,h,body=self.req();code,hh,b=self.req(method='HEAD');self.assertEqual((code,b,hh['Content-Length'],hh['ETag']),(200,b'',str(len(body)),h['ETag']))
        code,hh,b=self.req(Range='bytes=-20',**{'If-Range':h['ETag']});self.assertEqual((code,b),(206,body[-20:]));self.assertEqual(hh['Content-Range'],f'bytes {len(body)-20}-{len(body)-1}/{len(body)}')
        self.assertEqual(self.req(Range='bytes=0-3',**{'If-Range':'"vendor"'})[::2],(200,body))
        self.assertEqual(self.req(Range=f'bytes={len(body)}-')[0],416)
    def test_other_paths_and_revision_unchanged(self):
        for target in ('/synapse/alexa/static/css/other.css',self.target+'?__WB_REVISION__='+hashlib.md5(self.original,usedforsecurity=False).hexdigest()):
            self.add(target,self.original);code,h,b=self.req(target);self.assertEqual((code,b),(200,self.original));self.assertNotIn('X-Razer-Mirror-Representation',h)
        self.add(self.target,self.original,'application/javascript');self.assertEqual(self.req()[::2],(200,self.original))
    def test_corruption_and_privacy_still_rejected(self):
        self.assertEqual(self.req(Authorization='synthetic-private')[0],403)
        self.file.write_bytes(b'wrong');self.assertEqual(self.req()[0],503)
