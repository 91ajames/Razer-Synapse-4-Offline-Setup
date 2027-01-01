"""Compatibility functionality validation."""

import hashlib,json,unittest
from unittest.mock import patch
import server,compatibility
from validation import hosting as server_checks
class CompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.fixture=server_checks.ServerDelivery(); self.fixture.setUp(); self.addCleanup(self.fixture.tearDown)
        self.req=self.fixture.req
        self.body=self.fixture.body
        self.base='https://apps.razer.com/example.js'
        self.rev=hashlib.md5(self.body,usedforsecurity=False).hexdigest()
        self.pin=hashlib.sha256(self.body).hexdigest()
        self.rules={'revisions':{self.base:[self.rev,'0'*32,'1234']},'pins':{},'navigation':{},'launcher':{},'d':['/example.js'],'_':[],'t':[]}
        p=patch.object(compatibility,'RULES',self.rules); p.start(); self.addCleanup(p.stop)
        self.add(self.base,self.body)
    def add(self,url,body,**extra):
        p=server.ROOT/'apps.razer.com'/(hashlib.sha256(url.encode()).hexdigest()+'.resource')
        p.write_bytes(body)
        idx=server.ROOT/'package_integrity.json'; records=json.loads(idx.read_text()); records[url]={'source':url,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest(),'content_type':'application/javascript',**extra}; idx.write_text(json.dumps(records)); return p
    def test_revision(self):
        self.assertEqual(self.req(target='/example.js?__WB_REVISION__='+self.rev)[::2],(200,self.body))
        for rev in ['0'*32,'1234','1'*32]: self.assertEqual(self.req(target='/example.js?__WB_REVISION__='+rev)[0],404)
    def test_pin(self):
        self.rules['pins'][self.base+'?__WB_REVISION__=1234']=self.pin
        self.assertEqual(self.req(target='/example.js?__WB_REVISION__=1234')[::2],(200,self.body))
        self.rules['pins'][self.base+'?__WB_REVISION__=1234']='0'*64
        self.assertEqual(self.req(target='/example.js?__WB_REVISION__=1234')[0],404)
    def test_navigation(self):
        self.rules['navigation']['https://apps.razer.com/alias/']=[self.base,self.pin]
        self.assertEqual(self.req(target='/alias/')[::2],(200,self.body))
        self.assertEqual(self.req(target='/alias/?secret=1')[0],404)
    def test_timestamp(self):
        self.assertEqual(self.req(target='/example.js?d=1234567890123')[::2],(200,self.body))
        for target in ['/example.js?d=123','/example.js?d=1234567890123&x=1','/example.js?t=1234567890123','/unknown?d=1234567890123']:
            self.assertEqual(self.req(target=target)[0],404)
    def test_exact_priority(self):
        self.add(self.base+'?d=1234567890123',b'exact')
        self.assertEqual(self.req(target='/example.js?d=1234567890123')[::2],(200,b'exact'))
    def test_corruption(self):
        p=self.add(self.base,self.body);p.write_bytes(b'bad')
        self.assertEqual(self.req(target='/example.js?d=1234567890123')[0],503)
    def test_private(self):
        for h in ['Authorization','Proxy-Authorization','Cookie']:
            self.assertEqual(self.req(target='/example.js',**{h:'secret'})[0],403)
    def test_headers(self):
        self.add(self.base,self.body,original_headers={'ETag':'"original"','Last-Modified':'Wed, 28 Oct 2026 10:48:22 GMT','Set-Cookie':'secret','Location':'https://evil.example','Access-Control-Allow-Origin':'https://apps.razer.com','Cache-Control':'bad\r\nInjected: x'})
        status,h,_=self.req(target='/example.js',Origin='https://apps.razer.com');self.assertEqual(status,200);self.assertEqual(h['ETag'],'"original"');self.assertIn('Last-Modified',h);self.assertEqual(h['Access-Control-Allow-Origin'],'https://apps.razer.com')
        for k in ['Set-Cookie','Location','Cache-Control','Injected']: self.assertNotIn(k,h)
        self.assertNotIn('Access-Control-Allow-Origin',self.req(target='/example.js',Origin='https://evil.example')[1])
    def test_alias_range_head(self):
        target='/example.js?__WB_REVISION__='+self.rev
        self.assertEqual(self.req(target=target,Range='bytes=2-5')[::2],(206,b'2345'))
        self.assertEqual(self.req('HEAD',target=target)[2],b'')
    def test_exact_revision_mismatch(self):
        target=self.base+'?__WB_REVISION__='+self.rev
        self.add(target,b'wrong revision')
        self.assertEqual(self.req(target=target.removeprefix('https://apps.razer.com'))[0],503)
    def test_redirect(self):
        self.add('https://apps.razer.com/app-launcher',b'redirect',status=301,location='http://apps.razer.com/app-launcher/')
        code,h,b=self.req(target='/app-launcher'); self.assertEqual((code,h['Location'],b),(301,'/app-launcher/',b''))
        self.add('https://apps.razer.com/other',b'redirect',status=301,location='https://evil.example')
        self.assertEqual(self.req(target='/other')[0],503)
    def test_if_range(self):
        self.add(self.base,self.body,original_headers={'ETag':'"original"'})
        self.assertEqual(self.req(target='/example.js',Range='bytes=2-5',**{'If-Range':'"original"'})[::2],(206,b'2345'))
        self.assertEqual(self.req(target='/example.js',Range='bytes=2-5',**{'If-Range':'"wrong"'})[::2],(200,self.body))
    def test_invalid_metadata(self):
        self.add(self.base,self.body,original_headers=[])
        self.assertEqual(self.req(target='/example.js')[0],503)


from validation import hosting as server_checks
import hashlib, json, os, tempfile, unittest
from validation import http_fixture
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import dynamic_compatibility as d
import server, compatibility

class DynamicTests(unittest.TestCase):
    def setUp(self):
        fixture=server_checks.ServerDelivery(); fixture.setUp(); self.addCleanup(fixture.tearDown)
        root=Path(fixture.tmp.name); server.ROOT=root/'Resources'; server.ROOT.mkdir(); (server.ROOT/'apps.razer.com').mkdir()
        self.req=fixture.req; self.body=b'public static fixture'; self.base=d.HOST+'/synapse/assets/test-dynamic.js'
        self.sha=hashlib.sha256(self.body).hexdigest(); self.md5=hashlib.md5(self.body,usedforsecurity=False).hexdigest(); self.url=self.base+'?__WB_REVISION__='+self.md5; self.target=self.url.removeprefix(d.HOST)
        self.rules=root/d.FILENAME
        self.payload=server.ROOT/'apps.razer.com'/(hashlib.sha256(self.base.encode()).hexdigest()+'.resource')
        self.payload.write_bytes(self.body); self.index=server.ROOT/'package_integrity.json'; self.record={'source':self.base,'bytes':len(self.body),'sha256':self.sha,'content_type':'application/javascript'}; self.index.write_text(json.dumps({self.base:self.record}))
        p=patch.object(d,'LOADER',d.ReloadingRules());p.start();self.addCleanup(p.stop)
    def publish(self,rows):
        tmp=self.rules.with_suffix('.tmp');tmp.write_text(json.dumps({'schema':1,'aliases':rows}));os.replace(tmp,self.rules)
    def test_live_reload_and_withdrawal(self):
        self.assertEqual(self.req(target=self.target)[0],404)
        self.publish({self.url:self.sha});self.assertEqual(self.req(target=self.target)[::2],(200,self.body));self.assertEqual(self.req(target=self.target,Range='bytes=0-5')[::2],(206,self.body[:6]))
        self.publish({});self.assertEqual(self.req(target=self.target)[0],404)
    def test_last_good_and_recovery(self):
        self.publish({self.url:self.sha});self.assertEqual(self.req(target=self.target)[0],200)
        self.rules.write_text('{bad');self.assertEqual(self.req(target=self.target)[::2],(200,self.body))
        self.rules.unlink();self.assertEqual(self.req(target=self.target)[0],200)
        self.publish({});self.assertEqual(self.req(target=self.target)[0],404)
    def test_sha_and_md5_checks(self):
        self.publish({self.url:'0'*64});self.assertEqual(self.req(target=self.target)[0],404)
        wrong=self.base+'?__WB_REVISION__='+'0'*32;self.publish({wrong:self.sha});self.assertEqual(self.req(target=wrong.removeprefix(d.HOST))[0],404)
        self.publish({self.url:self.sha});self.payload.write_bytes(b'corrupt');self.assertNotEqual(self.req(target=self.target)[0],200)
    def test_bundled_precedence(self):
        rules=dict(compatibility.RULES,revisions={self.base:[self.md5]},pins={self.url:'0'*64});self.publish({self.url:self.sha})
        with patch.object(compatibility,'RULES',rules):self.assertEqual(self.req(target=self.target)[0],404)
    def test_privacy_and_schema(self):
        self.publish({self.url:self.sha});self.assertEqual(self.req(target=self.target,Authorization='secret')[0],403);self.assertEqual(self.req(target=self.target,Cookie='secret')[0],403)
        for base in ('https://evil.example/a.js',d.HOST+'/synapse/account/a.js',d.HOST+'/synapse/device-id/a.js',d.HOST+'/synapse/assets/../a.js',d.HOST+'/synapse/assets/%61.js',d.HOST+'/synapse/assets/01234567-1234-1234-1234-123456789abc.js'):
            with self.assertRaises(ValueError):d.decode(json.dumps({'schema':1,'aliases':{base+'?__WB_REVISION__='+self.md5:self.sha}}).encode())
        with self.assertRaises(ValueError):d.decode(b'{"schema":1,"schema":1,"aliases":{}}')
    def test_symlink_rejected(self):
        self.publish({self.url:self.sha});self.assertEqual(self.req(target=self.target)[0],200)
        self.rules.unlink();other=self.rules.with_suffix('.other');other.write_text('{"schema":1,"aliases":{}}');self.rules.symlink_to(other)
        self.assertEqual(self.req(target=self.target)[0],200)
    def test_exporter(self):
        a=SimpleNamespace(STATIC_REVISIONS={self.base:{self.md5,'0'*32,'abc'}},PACKAGES={self.base:self.record},static_managed=lambda u:True,private_device_url=lambda u:False,package_valid=lambda u:u==self.base,package_path=lambda u:self.payload)
        aliases,counts=d.build_aliases(a,{});self.assertEqual(aliases,{self.url:self.sha});self.assertEqual(counts['exported'],1);self.assertEqual(counts['unverified'],1);self.assertEqual(counts['unsupported_revision'],1)
        aliases,counts=d.build_aliases(a,{'revisions':{self.base:[self.md5]}});self.assertEqual(aliases,{});self.assertEqual(counts['bundled'],1)
        self.payload.write_bytes(b'corrupt');self.assertEqual(d.build_aliases(a,{})[0],{})
    def test_atomic_publication(self):
        import acquisition as a
        root=self.rules.parent
        with patch.multiple(a,ROOT=root,STATIC_REVISIONS={self.base:{self.md5}},PACKAGES={self.base:self.record}), patch.object(a,'static_managed',return_value=True), patch.object(a,'private_device_url',return_value=False), patch.object(a,'package_valid',side_effect=lambda u:u==self.base), patch.object(a,'package_path',return_value=self.payload), patch('operation.reserve'):
            d.publish(); first=self.rules.read_bytes(); report=(root/'dynamic_compatibility_report.json').read_bytes()
            self.assertEqual(d.decode(first),{self.url:self.sha}); self.assertEqual(json.loads(report)['exported'],1)
            d.publish(); self.assertEqual(self.rules.read_bytes(),first); self.assertEqual((root/'dynamic_compatibility_report.json').read_bytes(),report)
            self.assertFalse(list(root.glob('*.part')))
            self.assertEqual(self.req(target=self.target)[::2],(200,self.body))
    def test_exact_precedence(self):
        self.publish({self.url:self.sha});p=server.ROOT/'apps.razer.com'/(hashlib.sha256(self.url.encode()).hexdigest()+'.resource');p.write_bytes(self.body);self.index.write_text(json.dumps({self.base:self.record,self.url:{**self.record,'source':self.url}}));self.payload.unlink();self.assertEqual(self.req(target=self.target)[::2],(200,self.body))


from validation import hosting as server_checks
import hashlib,json,unittest
from unittest.mock import patch
import server,compatibility

class ExtendedTests(unittest.TestCase):
    def setUp(self):
        f=server_checks.ServerDelivery(); f.setUp(); self.addCleanup(f.tearDown); self.req=f.req
        self.host='app-assets.razer.com'; self.target='/files/synapse/test.dll'; self.url='https://'+self.host+self.target
        self.path=server.ROOT/self.host/self.target.lstrip('/'); self.path.parent.mkdir(parents=True); self.body=b'0123456789'; self.path.write_bytes(self.body)
        self.record={'source':self.url,'bytes':10,'sha256':hashlib.sha256(self.body).hexdigest(),'content_type':'application/octet-stream'}
        idx=server.ROOT/'package_integrity.json'; r=json.loads(idx.read_text()); r[self.url]=self.record; idx.write_text(json.dumps(r))
        rules=dict(compatibility.RULES,modules=[self.url],retry=[self.url],release_notes={self.url:self.record['sha256']}); p=patch.object(compatibility,'RULES',rules); p.start(); self.addCleanup(p.stop)
        self.headers={'Origin':'https://apps.razer.com','Access-Control-Request-Method':'GET','Access-Control-Request-Headers':'range, x-customer-header'}
    def get(self,query='',**headers): return self.req(target=self.target+query,host=self.host,**headers)
    def opt(self,query='',**headers): return self.req('OPTIONS',target=self.target+query,host=self.host,**(self.headers|headers))
    def test_segment_range(self):
        for i in (0,1,999999999): self.assertEqual(self.get('?pindex='+str(i),Range='bytes=2-5')[::2],(206,b'2345'))
        self.assertEqual(self.get('?pindex=2')[::2],(200,self.body))
        self.assertEqual(self.get('?pindex=2',Range='bytes=11-')[0],416)
    def test_invalid_segment(self):
        for q in ('?pindex=-1','?pindex=01','?pindex=1000000000','?pindex=1&x=1','?pindex=1&pindex=2'): self.assertEqual(self.get(q)[0],404)
    def test_preflight(self):
        c,h,b=self.opt('?pindex=0'); self.assertEqual((c,b),(200,b'')); self.assertEqual(h['Access-Control-Allow-Origin'],'https://apps.razer.com'); self.assertNotIn('Access-Control-Allow-Credentials',h)
        self.assertEqual(self.opt()[0],200)
    def test_preflight_rejection(self):
        for h in ({'Origin':'https://example.com'},{'Access-Control-Request-Method':'POST'},{'Access-Control-Request-Headers':'authorization'},{'Cookie':'private'}): self.assertEqual(self.opt(**h)[0],403)
        self.assertEqual(self.opt('?pindex=01')[0],404)
    def test_corruption(self):
        self.path.write_bytes(b'bad'); self.assertEqual(self.opt()[0],503); self.assertEqual(self.get('?pindex=1')[0],503)
    def test_cors_delivery(self):
        c,h,b=self.get('?pindex=1',Range='bytes=2-5',Origin='https://apps.razer.com'); self.assertEqual(c,206); self.assertEqual(h['Access-Control-Allow-Origin'],'https://apps.razer.com'); self.assertIn('Content-Range',h['Access-Control-Expose-Headers']); self.assertNotIn('Access-Control-Allow-Origin',self.get('?pindex=1',Origin='https://example.com')[1])
    def test_retry_and_release(self):
        self.assertEqual(self.get('?d=1234567890123&attempt=5')[::2],(200,self.body)); self.assertEqual(self.get('?d=1234567890123')[::2],(200,self.body)); self.assertEqual(self.get('?d=1234567890123&attempt=6')[0],404)
    def test_release_api_order(self):
        url='https://apps.razer.com/api/release-notes?app=synapse&os=windows'
        compatibility.RULES['release_api']=[url]
        path=server.ROOT/'apps.razer.com'/(hashlib.sha256(url.encode()).hexdigest()+'.json'); path.write_bytes(self.body)
        (server.ROOT/'api_integrity.json').write_text(json.dumps({url:{**self.record,'source':url,'content_type':'application/json'}}))
        self.assertEqual(self.req(target='/api/release-notes?os=windows&app=synapse')[::2],(200,self.body))
        for q in ('os=windows&app=synapse&token=private','os=windows&app=chroma','os=windows&app=synapse&app=synapse'):
            self.assertEqual(self.req(target='/api/release-notes?'+q)[0],404)
    def test_credentials(self):
        self.assertEqual(self.get('?pindex=1',Authorization='private')[0],403)


import hashlib,http.client,json,tempfile,threading,unittest
from pathlib import Path
from unittest.mock import patch
import host_policy as h,diagnostics,external_tls,server,feedback,recovery as r

class _CompatibilityHTTP(unittest.TestCase):
    def start_http(self,handler):
        self.srv=http_fixture(handler)
        # server_close must join the workers that emit diagnostics after the response.
        self.srv.daemon_threads=False
        self.t=threading.Thread(target=self.srv.serve_forever,daemon=True)
        self.t.start()
        self.addCleanup(self.stop)

    def stop(self):
        if self.srv is None:return
        self.srv.shutdown()
        self.srv.server_close()
        self.t.join()
        self.srv=None

    def req(self,q='',method='GET',path=None,headers=None):
        c=http.client.HTTPConnection('127.0.0.1',self.srv.server_port,timeout=5)
        try:
            c.request(method,(path or self.path)+q,headers={'Host':self.host,**(headers or {})})
            res=c.getresponse()
            return res.status,res.read()
        finally:c.close()


class DeviceCompatibility(_CompatibilityHTTP):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); root=Path(tmp.name)
        self.data=root/'Resources'; self.data.mkdir(); self.host='apps.razer.com'; self.path='/synapse/products/678/mw/index.html'; self.url='https://'+self.host+self.path
        self.body=b'<html>original public page</html>'; self.file=self.data/self.host/(hashlib.sha256(self.url.encode()).hexdigest()+'.resource'); self.file.parent.mkdir(); self.file.write_bytes(self.body)
        for name in server.INDEXES: (self.data/name).write_text('{}')
        (self.data/'package_integrity.json').write_text(json.dumps({self.url:{'source':self.url,'status':200,'bytes':len(self.body),'sha256':hashlib.sha256(self.body).hexdigest()}}))
        self.events=[]
        for obj,k,v in [(server,'ROOT',self.data),(server,'OVERLAY_ENABLED',False),(r,'ROOT',root/'recovery'),(server,'resolve_exact',h.exact),(server.compatibility,'candidates',h.device_candidates),(server.compatibility,'module_base',h.module_base),(diagnostics,'describe',h.device_describe),(feedback,'privacy',h.device_local_privacy),(h,'MODE','automatic'),(diagnostics,'emit',lambda event,**fields:self.events.append(dict(event=event,**fields)))]:
            p=patch.object(obj,k,v);p.start();self.addCleanup(p.stop)
        p=patch.object(h,'request_recovery',return_value=False);self.worker=p.start();self.addCleanup(p.stop)
        self.start_http(h.DeviceHandler)
    def test_device_page(self): self.assertEqual(self.req('?containerId=synthetic-opaque'),(200,self.body));self.worker.assert_not_called()
    def test_uuid(self): self.assertEqual(self.req('?containerId=00000000-0000-0000-0000-000000000001'),(200,self.body));self.worker.assert_not_called()
    def test_head(self):self.assertEqual(self.req('?device_id=synthetic','HEAD'),(200,b''));self.worker.assert_not_called()
    def test_serial_local_only(self):self.assertEqual(self.req('?serialNumber=synthetic'),(200,self.body));self.worker.assert_not_called()
    def test_unknown_device(self):self.assertEqual(self.req('?device_id=synthetic',path='/unknown'),(404,b''));self.worker.assert_not_called()
    def test_unknown_query(self):self.assertEqual(self.req('?containerId=synthetic&unknown=1'),(404,b''));self.worker.assert_not_called()
    def test_duplicate(self):self.assertEqual(self.req('?containerId=a&containerId=b'),(404,b''));self.worker.assert_not_called()
    def test_account(self):self.assertEqual(self.req('?containerId=synthetic&account_id=secret'),(403,b''));self.worker.assert_not_called()
    def test_cookie(self):self.assertEqual(self.req('?containerId=synthetic',headers={'Cookie':'synthetic'}),(403,b''));self.worker.assert_not_called()
    def test_post(self):self.assertEqual(self.req('?containerId=synthetic','POST'),(403,b''));self.worker.assert_not_called()
    def test_corrupt(self):self.file.write_bytes(b'bad');self.assertEqual(self.req('?containerId=synthetic'),(503,b''));self.worker.assert_not_called()
    def test_logs(self):
        with patch.object(diagnostics,'extended_enabled',return_value=True):
            self.assertEqual(self.req('?containerId=unique-private-value'),(200,self.body))
            self.stop()
            self.assertNotIn('unique-private-value',json.dumps(self.events))
            self.assertTrue(any(e.get('local_device_request') for e in self.events))
    def test_recovery_unchanged(self):self.req(path='/missing.js');self.worker.assert_called_once()


class ReleaseNavigation(_CompatibilityHTTP):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); root=Path(tmp.name)
        self.data=root/'Resources'; self.data.mkdir(); self.host=h.RELEASE_HOST; self.path='/release-patch-note/'; self.body=b'<html>original notes shell</html>'
        self.digest=hashlib.sha256(self.body).hexdigest(); self.rows={}; self.events=[]
        for name in server.INDEXES: (self.data/name).write_text('{}')
        self.add(self.path,self.body); self.add(self.path+'index.html',self.body)
        for obj,k,v in [(h,'RELEASE_PIN',self.digest),(server,'ROOT',self.data),(server,'OVERLAY_ENABLED',False),(r,'ROOT',root/'recovery'),(server,'resolve_exact',h.exact),(server.compatibility,'candidates',h.release_candidates),(server.compatibility,'module_base',h.module_base),(diagnostics,'describe',h.release_describe),(feedback,'privacy',h.device_local_privacy),(h,'MODE','automatic'),(diagnostics,'emit',lambda event,**fields:self.events.append(dict(event=event,**fields)))]:
            p=patch.object(obj,k,v);p.start();self.addCleanup(p.stop)
        p=patch.object(h,'request_recovery',return_value=False);self.worker=p.start();self.addCleanup(p.stop)
        self.start_http(h.ReleaseHandler)
    def add(self,path,body):
        u='https://'+self.host+path; f=self.data/self.host/(hashlib.sha256(u.encode()).hexdigest()+'.resource');f.parent.mkdir(exist_ok=True); f.write_bytes(body)
        self.rows[u]={'source':u,'status':200,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest(),'content_type':'text/html'}
        (self.data/'package_integrity.json').write_text(json.dumps(self.rows));return f
    def test_historical_forms(self):
        for q in ('synapse','synapse4','Synapse%204','Razer%20Synapse','Razer+Synapse+4'):
            with self.subTest(q=q):self.assertEqual(self.req('?org_app_name='+q),(200,self.body))
        self.worker.assert_not_called()
    def test_observed_chroma_frontend(self):
        query='?org_app_name=chroma-app'
        self.assertEqual(self.req(query),(200,self.body))
        self.assertEqual(self.req(query,'HEAD'),(200,b''))
        self.assertEqual(self.req(query,headers={'Range':'bytes=0-3'}),(206,self.body[:4]))
        self.worker.assert_not_called()
    def test_chroma_frontend_restricts_other_queries_and_pin(self):
        for q in ('org_app_name=chroma-app&version=4.0.63','org_app_name=chroma-app&org_app_name=synapse','org_app_name=chroma-app&unknown=fixture'):
            self.assertEqual(self.req('?'+q),(404,b''))
        self.assertEqual(self.req('?org_app_name=chroma-app&account_id=synthetic'),(403,b''))
        self.assertEqual(self.req('?org_app_name=chroma-app',headers={'Authorization':'synthetic'}),(403,b''))
        self.add(self.path,b'other shell');self.add(self.path+'index.html',b'other shell')
        self.assertEqual(self.req('?org_app_name=chroma-app'),(404,b''))
    def test_observed_launcher_fields(self):self.assertEqual(self.req('?version=4.0.86.2610281118&app_name=synapse-release-patch-notes&org_app_name=synapse'),(200,self.body));self.worker.assert_not_called()
    def test_index(self):self.assertEqual(self.req('?org_app_name=synapse',path=self.path+'index.html'),(200,self.body))
    def test_head(self):self.assertEqual(self.req('?org_app_name=synapse','HEAD'),(200,b''))
    def test_range(self):self.assertEqual(self.req('?org_app_name=synapse',headers={'Range':'bytes=0-3'}),(206,self.body[:4]))
    def test_invalid_queries(self):
        for q in ('org_app_name=unknown','org_app_name=synapse&unknown=1','org_app_name=synapse&org_app_name=synapse','org_app_name=synapse&version=bad','org_app_name=synapse&app_name=other','org_app_name=synapse%','version=4.0','org_app_name=synapse%00'):
            with self.subTest(q=q):self.assertEqual(self.req('?'+q),(404,b''))
    def test_account(self):self.assertEqual(self.req('?org_app_name=synapse&account_id=synthetic'),(403,b''));self.worker.assert_not_called()
    def test_cookie(self):self.assertEqual(self.req('?org_app_name=synapse',headers={'Cookie':'synthetic'}),(403,b''));self.worker.assert_not_called()
    def test_wrong_host_path(self):
        self.assertIsNone(h.navigation('https://app-assets.razer.com/release-patch-note/?org_app_name=synapse'))
        self.assertEqual(self.req('?org_app_name=synapse',path='/not-a-shell/'),(404,b''))
    def test_pin(self):
        self.add(self.path,b'other shell'); self.add(self.path+'index.html',b'other shell')
        self.assertEqual(self.req('?org_app_name=synapse'),(404,b''));self.worker.assert_not_called()
    def test_corrupt(self):
        f=self.data/self.host/(hashlib.sha256(h.RELEASE_ROOT.encode()).hexdigest()+'.resource'); f.write_bytes(b'bad')
        self.assertEqual(self.req('?org_app_name=synapse'),(503,b''));self.worker.assert_not_called()
    def test_missing_base(self):
        del self.rows[h.RELEASE_ROOT];(self.data/'package_integrity.json').write_text(json.dumps(self.rows))
        self.assertEqual(self.req('?org_app_name=synapse'),(200,self.body));self.worker.assert_not_called()
    def test_api_not_normalized(self):
        self.assertIsNone(h.navigation('https://apps.razer.com/api/release-notes?org_app_name=synapse'))
        self.assertEqual(list(server.compatibility.release_api_candidates('https://apps.razer.com/api/release-notes?version=99.0&app=synapse&os=windows')),[])
    def test_diagnostics(self):
        with patch.object(diagnostics,'extended_enabled',return_value=True):
            self.req('?org_app_name=synapse&private_unknown=unique-secret-value')
            self.stop()
            out=json.dumps(self.events);self.assertNotIn('unique-secret-value',out);self.assertNotIn('private_unknown',out)
            self.assertTrue(any(e.get('query_shape')=='release_navigation_unrecognized' and e.get('navigation_other_fields')==1 for e in self.events))
    def test_device_retained(self):
        p='/synapse/products/678/mw/index.html';self.add(p,self.body);self.assertEqual(self.req('?containerId=synthetic',path=p),(200,self.body));self.worker.assert_not_called()
