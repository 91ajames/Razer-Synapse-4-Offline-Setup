"""Discovery functionality validation."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
import discovery as d
import acquisition as a

ROOT=d.ROOTS[0]
BASE=a.MANIFEST_BASES[a.MANIFEST_ROOTS[0]]
CHILD='https://apps.razer.com/'+BASE+'/manifest-99.0.json'
PKG='https://app-assets.razer.com/files/synapse/fixture-v99.0.exe'
BODY=b'fixture package'; DIGEST=d.sha(BODY)
JWS={'integrity':'sha256-'+a._encode_wire(bytes(32)).decode()}
def encode(obj): return json.dumps(obj).encode()
def parent(): return encode({'jws':JWS,'baseURL':BASE,'latest':{'version':'99.0','url':'manifest-99.0.json'},'archive':[]})
def module(url=PKG,body=BODY):
    return {'url':url,'size':len(body),'sha256':d.sha(body),'integrity':'sha256-'+a._encode_wire(hashlib.sha256(body).digest()).decode(),'resourceVersion':'99.0'}
def child(*items): return encode({'jws':JWS,'resources':list(items)})
def catalog(*items): return encode({'data':{'items':[{'name':'fixture','modules':list(items)}]}})
class FakeInventory:
    def __init__(self,entries=None,stable=True): self.entries=entries or {}; self.ok=stable
    def get(self,url): return self.entries.get(url,{'state':'not_indexed'})
    def stable(self): return self.ok
class Discovery(unittest.TestCase):
    def test_manifest_validation(self):
        self.assertEqual(d.manifest_entries(ROOT,parent())[0],[CHILD])
        self.assertEqual(d.manifest_entries(CHILD,child(module()))[1][0]['sha256'],DIGEST)
        obj=json.loads(parent()); obj['baseURL']='../other'
        with self.assertRaises(ValueError): d.manifest_entries(ROOT,encode(obj))
        bad=module(); bad['integrity']='sha256-invalid'
        with self.assertRaises(ValueError): d.manifest_entries(CHILD,child(bad))
        with self.assertRaises(ValueError): d.document(b'{"a":1,"a":2}',100)
    def test_scope(self):
        for url in ('https://example.com/files/a.exe','https://app-assets.razer.com/files/a.exe?token=secret','https://app-assets.razer.com/files/../a.exe','https://app-assets.razer.com/files/12345678-1234-1234-1234-123456789abc/a.exe','https://user@app-assets.razer.com/files/a.exe'):
            self.assertFalse(d.package_allowed(url)); self.assertEqual(d.manifest_entries(CHILD,child(module(url)))[2],1)
        self.assertTrue(d.package_allowed(PKG))
        with self.assertRaises(ValueError): d.fetch(PKG,'GET',0)
        with self.assertRaises(ValueError): d.fetch('https://example.com','HEAD',0)
    def test_compare(self):
        local={'state':'verified','bytes':len(BODY),'sha256':DIGEST,'etag':'"e"','last_modified':'old'}
        self.assertEqual(d.compare(local,len(BODY),DIGEST),'digest_match')
        self.assertEqual(d.compare(local,len(BODY),None),'size_match_only')
        self.assertEqual(d.compare(local,len(BODY),'0'*64),'changed_candidate')
        self.assertEqual(d.compare({'state':'invalid_local'},len(BODY),DIGEST),'local_integrity_unverified')
        self.assertEqual(d.head_compare(local,{'ETag':'"e"'}),'strong_etag_match_only')
        self.assertEqual(d.head_compare(local,{'Last-Modified':'new'}),'changed_metadata')
        self.assertEqual(d.head_compare(local,{'x-amz-meta-sha256':DIGEST}),'vendor_digest_match')
        self.assertEqual(d.head_compare(local,{'Content-Length':1}),'changed_metadata')
        self.assertEqual(d.head_compare(local,{'Content-Length':len(BODY)}),'inconclusive_metadata')
    def test_inspection(self):
        responses={d.CATALOG:catalog({'download_url':PKG,'file_size':str(len(BODY))}),ROOT:parent(),CHILD:child(module())}
        def fetch(url,method,deadline): return (200,{'Content-Length':len(BODY)},None) if method=='HEAD' else (200,{},responses[url])
        f=Mock(side_effect=fetch)
        r=d.inspect(FakeInventory(),f,roots=(ROOT,))
        self.assertTrue(r['document_scope_complete']); self.assertEqual(r['counts']['documents'],{'new_candidate':3}); self.assertEqual(r['counts']['dependencies'],{'new_candidate':1}); self.assertEqual(r['head_attempts'],1); self.assertEqual(r['resources_written'],0)
        self.assertEqual(r['dependencies'][0]['sha256'],DIGEST); self.assertEqual(len(r['dependencies'][0]['sources']),2)
        self.assertEqual([c.args[0] for c in f.call_args_list if c.args[1]=='GET'],[d.CATALOG,ROOT,CHILD])
    def test_dual_catalog_union(self):
        other=PKG.replace('fixture-v99.0','other-v99.0')
        responses={d.CATALOG:catalog({'download_url':PKG,'file_size':str(len(BODY))}),
                   a.MANIFEST_WINDOWS10_URL:catalog({'download_url':PKG,'file_size':str(len(BODY))},{'download_url':other,'file_size':str(len(BODY))})}
        def fetch(url,method,deadline):
            return (200,{'Content-Length':len(BODY)},None) if method=='HEAD' else (200,{},responses[url])
        report=d.inspect(FakeInventory(),fetch,roots=(),catalogs=d.CATALOGS)
        self.assertTrue(report['document_scope_complete'])
        self.assertEqual({row['url'] for row in report['documents']},set(d.CATALOGS))
        self.assertEqual({row['url'] for row in report['dependencies']},{PKG,other})
        self.assertEqual(set(next(row for row in report['dependencies'] if row['url']==PKG)['sources']),set(d.CATALOGS))
    def test_conflict_and_unavailable(self):
        def fetch(url,method,deadline):
            if url==d.CATALOG: return 200,{},catalog({'download_url':PKG,'file_size':999})
            if url==ROOT: return 200,{},parent()
            if url==CHILD: return 200,{},child(module())
            raise AssertionError('conflicting dependency must not be probed')
        r=d.inspect(FakeInventory(),fetch,roots=(ROOT,)); self.assertFalse(r['document_scope_complete']); self.assertEqual(r['counts']['dependencies'],{'conflicting_declaration':1}); self.assertEqual(r['head_attempts'],0)
        r=d.inspect(FakeInventory(),lambda *args:(403,{},None),roots=(ROOT,)); self.assertEqual(r['counts']['documents'],{'upstream_unavailable':2}); self.assertFalse(r['document_scope_complete'])
    def test_budget_and_inventory_change(self):
        with patch.object(d,'MAX_DOCUMENTS',1):
            r=d.inspect(FakeInventory(stable=False),lambda *args:(200,{},catalog()),roots=(ROOT,)); self.assertTrue(r['budget_truncated']); self.assertFalse(r['inventory_stable']); self.assertFalse(r['document_scope_complete'])
    def test_inventory_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); pi=root/'package_integrity.json'; ai=root/'api_integrity.json'; p=root/'body'; p.write_bytes(BODY); ai.write_text('{}'); pi.write_text(json.dumps({PKG:{'source':PKG,'bytes':len(BODY),'sha256':DIGEST}}))
            with patch.multiple(a,PACKAGE_INDEX=pi,API_INDEX=ai),patch.object(a,'package_path',return_value=p):
                inv=d.Inventory(); self.assertEqual(inv.get(PKG)['state'],'verified'); self.assertTrue(inv.stable())
                p.write_bytes(b'X'*len(BODY)); self.assertEqual(d.Inventory().get(PKG)['state'],'invalid_local'); pi.write_text('{}'); self.assertFalse(inv.stable())
    def test_publish_and_history(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(d,'reserve'),patch.object(d,'HISTORY',2):
            root=Path(tmp)
            for i in range(4): d.publish(root,{'i':i})
            self.assertEqual(json.loads((root/'latest.json').read_bytes()),{'i':3}); self.assertEqual(len(list((root/'history').glob('*.json'))),2)
            self.assertFalse(list(root.glob('.report-*')))
            with patch.object(d,'MAX_REPORT',1):
                with self.assertRaises(ValueError): d.publish(root,{'i':4})
            self.assertEqual(json.loads((root/'latest.json').read_bytes()),{'i':3})
    def test_nonpublic_peer_and_dns(self):
        with patch.object(d.socket,'getaddrinfo',return_value=[(None,None,None,None,('127.0.0.1',443))]),patch.object(d.http.client,'HTTPSConnection') as conn:
            with self.assertRaises(OSError): d.fetch(ROOT,'GET',d.time.monotonic()+10)
            conn.assert_not_called()
        with patch.object(d.socket,'getaddrinfo',return_value=[(None,None,None,None,('8.8.8.8',443))]),patch.object(d.http.client,'HTTPSConnection') as conn:
            conn.return_value.sock.getpeername.return_value=('127.0.0.1',443)
            with self.assertRaises(OSError): d.fetch(ROOT,'GET',d.time.monotonic()+10)
            conn.return_value.request.assert_not_called()
    def test_header_privacy(self):
        h=d.observation_headers({'ETag':'"arbitrary-opaque-value"','Last-Modified':'Mon, 07 Dec 2026 01:00:00 GMT','Set-Cookie':'private','Content-Length':12})
        self.assertNotIn('ETag',h); self.assertNotIn('Set-Cookie',h); self.assertEqual(h['Content-Length'],12); self.assertEqual(h['etag_sha256'],d.sha(b'"arbitrary-opaque-value"'))


import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
import discovery as d
import refresh as r

class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.storepath=self.root/'store'; self.storepath.mkdir()
        self.reserve=patch.object(r,'reserve'); self.reserve.start(); self.addCleanup(self.reserve.stop)
        self.docs={d.CATALOG:catalog(),ROOT:parent(),CHILD:child(module())}
        self.package=BODY; self.local={}; self.paths={}
        self.pathpatch=patch.object(r,'local_path',side_effect=lambda u:self.paths[u]); self.pathpatch.start(); self.addCleanup(self.pathpatch.stop)
        self.fetch_count=0
    def local_file(self,url,body):
        p=self.root/str(len(self.paths)); p.write_bytes(body); self.paths[url]=p
        self.local[url]={'state':'verified','bytes':len(body),'sha256':d.sha(body)}
    def fetch(self,url,method,deadline):
        if method=='HEAD': return 200,{'Content-Length':len(self.package),'x-amz-meta-sha256':d.sha(self.package)},None
        return 200,{},self.docs[url]
    def download(self,url,size,digest,deadline):
        self.fetch_count+=1; yield self.package
    def report(self): return d.inspect(FakeInventory(self.local),self.fetch,roots=(ROOT,))
    def stage(self,report=None,download=None,store=None):
        return r.stage(store or r.Store(self.storepath),report or self.report(),FakeInventory(self.local),self.fetch,download or self.download,roots=(ROOT,))
    def seed(self):
        for u,b in self.docs.items(): self.local_file(u,b)
        self.local_file(PKG,self.package)
    def current(self): return r.Store(self.storepath).current()
    def test_dual_catalog_stage_load(self):
        import activation
        self.docs[a.MANIFEST_WINDOWS10_URL]=catalog()
        self.seed()
        self.docs[a.MANIFEST_WINDOWS10_URL]=catalog({'download_url':PKG,'file_size':str(len(BODY))})
        report=d.inspect(FakeInventory(self.local),self.fetch,roots=(ROOT,),catalogs=d.CATALOGS)
        store=r.Store(self.storepath)
        result=r.stage(store,report,FakeInventory(self.local),self.fetch,self.download,roots=(ROOT,),catalogs=d.CATALOGS)
        entries=activation.load(result['generation'],self.storepath)
        self.assertIn(a.MANIFEST_WINDOWS10_URL,entries)
        self.assertEqual(entries[a.MANIFEST_WINDOWS10_URL][0].read_bytes(),self.docs[a.MANIFEST_WINDOWS10_URL])
    def test_no_change_and_repeat(self):
        self.seed(); a=self.stage(); b=self.stage()
        self.assertEqual(a['package_candidates'],0); self.assertEqual(a['documents_archived'],3); self.assertEqual(a['objects_added'],3); self.assertEqual(b['objects_added'],0); self.assertEqual(a['generation'],b['generation']); self.assertFalse(b['generation_changed']); self.assertEqual(self.fetch_count,0)
        self.assertEqual((a['attempted'],a['changed_resources'],b['changed_resources']),(4,0,0))
    def test_new_package(self):
        a=self.stage(); s=r.Store(self.storepath); g=s.generation(a['generation']); row=next(x for x in g['entries'] if x['url']==PKG)
        self.assertEqual(s.check(row['object']).read_bytes(),BODY); self.assertEqual(self.fetch_count,1); self.assertFalse(a['production_activation'])
    def test_changed_preserves_previous_and_rollback(self):
        self.seed(); first=self.stage(); old=self.paths[PKG].read_bytes(); olddoc=self.docs[CHILD]
        self.package=b'new version of binary'; self.docs[CHILD]=child(module(body=self.package)); second=self.stage(); s=r.Store(self.storepath); g=s.generation(second['generation'])
        for u,body in ((PKG,old),(CHILD,olddoc)):
            row=next(x for x in g['entries'] if x['url']==u); self.assertEqual(s.check(row['previous_object']).read_bytes(),body)
        self.assertEqual(second['changed_urls'],sorted([PKG,CHILD]));self.assertEqual(self.stage()['changed_resources'],0)
        self.assertEqual(self.paths[PKG].read_bytes(),old); self.assertNotEqual(first['generation'],second['generation']); s.activate(first['generation']); self.assertEqual(s.current(),first['generation']); s.generation(second['generation'])
    def test_dedup(self):
        other=PKG.replace('fixture-v99.0','other-v99.0'); self.docs[CHILD]=child(module(),module(other)); a=self.stage(); self.assertEqual(a['package_candidates'],2); self.assertEqual(self.fetch_count,1); self.assertEqual(a['objects_added'],4)
    def test_wrong_digest_and_size(self):
        self.seed(); first=self.stage(); self.package=b'new bytes'; self.docs[CHILD]=child(module(body=self.package))
        for data in (b'X'*len(self.package),self.package[:-1],self.package+b'X'):
            with self.assertRaises(ValueError): self.stage(download=lambda *args:(data,))
            self.assertEqual(self.current(),first['generation']); self.assertFalse(list((self.storepath/'staging').iterdir()))
    def test_interrupted_download(self):
        self.seed(); first=self.stage(); self.package=b'new bytes'; self.docs[CHILD]=child(module(body=self.package))
        def interrupted(*args): yield self.package[:2]; raise OSError('interrupted')
        with self.assertRaises(OSError): self.stage(download=interrupted)
        self.assertEqual(self.current(),first['generation']); self.assertFalse(list((self.storepath/'staging').iterdir())); (self.storepath/'staging'/'incoming-abandoned').write_bytes(b'partial'); self.stage(); self.assertFalse(list((self.storepath/'staging').iterdir()))
    def test_stale_and_invalid(self):
        self.seed(); first=self.stage(); old=self.report(); self.docs[CHILD]=b'bad json'
        with self.assertRaises(ValueError): self.stage(old)
        with self.assertRaises(ValueError): self.stage()
        self.assertEqual(self.current(),first['generation'])
    def test_conflict_and_missing_digest(self):
        self.docs[d.CATALOG]=catalog({'download_url':PKG,'file_size':999})
        with self.assertRaises(ValueError): self.stage()
        self.docs[CHILD]=child(); self.docs[d.CATALOG]=catalog({'download_url':PKG,'file_size':len(BODY)})
        def metadata(url,method,deadline):
            if method=='HEAD': return 200,{'Content-Length':len(BODY)},None
            return self.fetch(url,method,deadline)
        inv=FakeInventory(); report=d.inspect(inv,metadata,roots=(ROOT,))
        with self.assertRaises(ValueError): r.stage(r.Store(self.storepath),report,inv,metadata,self.download,roots=(ROOT,))
        self.assertIsNone(self.current())
    def test_capacity_and_reserve(self):
        with patch.object(r,'MAX_STORE',1),self.assertRaises(ValueError): self.stage()
        with patch.object(r,'reserve',side_effect=OSError('disk reserve')),self.assertRaises(OSError): self.stage()
        self.assertIsNone(self.current())
    def test_pointer_interruption(self):
        self.seed(); first=self.stage(); self.package=b'new version'; self.docs[CHILD]=child(module(body=self.package)); original=r.atomic
        def fail(path,body):
            if path.name=='current.json': raise OSError('before pointer commit')
            original(path,body)
        with patch.object(r,'atomic',side_effect=fail),self.assertRaises(OSError): self.stage()
        self.assertEqual(self.current(),first['generation']); second=self.stage(); self.assertNotEqual(second['generation'],first['generation'])
    def test_tampered_object(self):
        first=self.stage(); s=r.Store(self.storepath); (s.objects/d.sha(BODY)).write_bytes(b'corrupt')
        with self.assertRaises(ValueError): s.current()
        with self.assertRaises(ValueError): s.activate(first['generation'])
    def test_inventory_changed_at_commit(self):
        self.seed(); first=self.stage(); inv=FakeInventory(self.local); inv.stable=Mock(side_effect=[True,False]); report=self.report()
        with self.assertRaises(ValueError): r.stage(r.Store(self.storepath),report,inv,self.fetch,self.download,roots=(ROOT,))
        self.assertEqual(self.current(),first['generation'])
    def test_network_scope(self):
        for url in ('http://app-assets.razer.com/files/a.exe','https://example.com/a.exe',PKG+'?token=abc'):
            with self.assertRaises(ValueError): list(r.stream_package(url,len(BODY),d.sha(BODY),r.time.monotonic()+5))
        with patch.object(r.socket,'getaddrinfo',return_value=[(None,None,None,None,('127.0.0.1',443))]),patch.object(r.http.client,'HTTPSConnection') as c:
            with self.assertRaises(OSError): list(r.stream_package(PKG,len(BODY),d.sha(BODY),r.time.monotonic()+5))
            c.assert_not_called()


import json
import unittest
from unittest.mock import patch,Mock
import graph_discovery as g
import discovery as d
from tools import verify_discovery as v
A='https://apps.razer.com/synapse/dashboard/'
W=A+'service-worker.js'; J=A+'chunk.js'; C=A+'style.css'; X=A+'new.png'; P='https://app-assets.razer.com/files/synapse/test.dll'
class Fake:
    def __init__(self,bodies): self.bodies=bodies; self.index={u:{'bytes':len(b),'sha256':d.sha(b)} for u,b in bodies.items()}
    def body(self,u): return ('verified',self.bodies[u]) if u in self.bodies else ('not_indexed',None)
    def stable(self): return True
class GraphDiscovery(unittest.TestCase):
    def test_scope(self):
        for ref in ('https://example.com/a.js','//apps.razer.com/synapse/dashboard/a.js','../a.js','a.js?token=x','a%2ejs','/synapse/dashboard/account/info.json','/synapse/dashboard/12345678-1234-1234-1234-123456789abc.js','https://user@apps.razer.com/synapse/dashboard/a.js'):
            self.assertIsNone(g.resolve(A,ref,{A}))
        self.assertEqual(g.resolve(A,'./chunk.js',{A}),J)
    def test_html(self):
        refs=g.extract(A,b'<script src="chunk.js"></script><link rel="stylesheet" href="style.css"><a href="private.html">link</a>')
        self.assertEqual([r[0] for r in refs],['chunk.js','style.css'])
        with self.assertRaises(ValueError): g.extract(A,b'<base href="https://elsewhere.example/">')
    def test_worker(self):
        refs=g.extract(W,b'importScripts("chunk.js"); self.precache([{revision:"abcd",url:"new.png"},{url:"style.css",revision:null}]);')
        self.assertEqual({(r[0],r[1]) for r in refs},{('chunk.js','js_worker_import_literal'),('new.png','js_precache_literal'),('style.css','js_precache_literal')})
    def test_css(self): self.assertEqual({r[0] for r in g.extract(C,b'@import "chunk.css"; x{background:url(new.png)}')},{'chunk.css','new.png'})
    def test_json(self):
        u=A+'installer-manifest.json'; b=json.dumps({'baseURL':'synapse/dashboard/manifests','latest':{'version':'9.0','url':'manifest-9.0.json'}}).encode()
        self.assertEqual(g.extract(u,b)[0][0],'/synapse/dashboard/manifests/manifest-9.0.json')
        with self.assertRaises(ValueError): g.extract(u,b'{"baseURL":1,"baseURL":2}')
    def test_cycle_and_provenance(self):
        inv=Fake({A:b'<script src="chunk.js"></script>',J:b'import("./chunk.js"); import("./unindexed.js");'})
        f=Mock(side_effect=lambda u,*_: (200,inv.bodies[u])); r=g.inspect(inv,f,roots=[A]); self.assertEqual(len(r['documents']),3); self.assertEqual(f.call_count,2); self.assertEqual(r['counts']['nodes']['new_candidate'],1)
        self.assertTrue(all(e['origins']==['verified_local','upstream_observed'] for e in r['edges'])); self.assertEqual(v.audit(r,inv)['counts']['failed'],0)
    def test_changed_and_unavailable(self):
        inv=Fake({A:b'<script src="chunk.js"></script>',J:b'// old'})
        r=g.inspect(inv,lambda u,*_: (200,b'<img src="new.png">') if u==A else (404,None),roots=[A]); self.assertEqual(r['counts']['upstream'],{'changed_candidate':1,'upstream_unavailable':1}); self.assertTrue(any(e['target']==X and e['origins']==['upstream_observed'] for e in r['edges']))
    def test_conflicts(self):
        data=json.dumps({'dependencies':[{'url':P,'size':1,'sha256':'1'*64},{'url':P,'size':2,'sha256':'2'*64}]}).encode(); u=A+'manifest.json'; inv=Fake({u:data}); r=g.inspect(inv,live=False,roots=[u]); self.assertEqual(r['counts']['nodes']['conflicting_declaration'],1)
    def test_budget(self):
        inv=Fake({A:b'<script src="chunk.js"></script>',J:b'//x'})
        with patch.object(g,'MAX_LOCAL',1),patch.object(g,'MAX_LIVE',0):
            r=g.inspect(inv,roots=[A]); self.assertEqual(r['limits_reached'],['document_limit','live_requests']); self.assertEqual(r['live_attempts'],0)
    def test_local_only(self):
        inv=Fake({A:b'<img src="new.png">'}); f=Mock(); r=g.inspect(inv,f,live=False,roots=[A]); f.assert_not_called(); self.assertEqual(r['resources_written'],0); self.assertFalse(r['production_activation'])
    def test_network_scope(self):
        with patch.object(g.socket,'getaddrinfo',return_value=[(None,None,None,None,('127.0.0.1',443))]),patch.object(g.http.client,'HTTPSConnection') as c:
            with self.assertRaises(OSError): g.fetch(A,{A},g.time.monotonic()+5)
            c.assert_not_called()
    def test_audit_rejection(self):
        inv=Fake({A:b'<img src="new.png">'}); r=g.inspect(inv,live=False,roots=[A]); r['nodes'][0]['indexed']=False; self.assertGreater(v.audit(r,inv)['counts']['failed'],0)


    def test_export_inventory_and_selector_rules(self):
        import device_catalog as dc
        inv=dc.load(Path('/nonexistent-device-catalog-test'))
        self.assertEqual(len(inv),455)
        self.assertEqual(len(dc.models(inv)),336)
        mouse=dc.models(inv)[170]
        self.assertEqual(mouse['dongleIds'],[171])
        self.assertEqual(mouse['bleIds'],[172])
        self.assertEqual(mouse['editionIds'],[0,128])
        urls=dc.seeds(inv)
        self.assertIn('https://apps.razer.com/synapse/products/1313/ui/index.html',urls)
        self.assertNotIn('https://apps.razer.com/synapse/products/171/ui/index.html',urls)
        self.assertIn('https://apps.razer.com/synapse/products/170/mw/lighting-manifests/DeviceManifest_170_128.json',urls)
        self.assertFalse(dc.path_allowed('/synapse/products/99999999/ui/index.html',inv))
        self.assertFalse(dc.path_allowed('/synapse/products/170/mw/lighting-manifests/DeviceManifest_678_0.json',inv))
    def test_catalog_revisions_and_removed_models(self):
        import device_catalog as dc
        with tempfile.TemporaryDirectory() as td:
            control=Path(td)
            for i in range(4):
                pid=90000+i
                def transport(url,known,deadline):
                    return (200,json.dumps([{'productId':pid}]).encode()) if url==dc.BASE+dc.CURRENT else (404,None)
                dc.update(control,transport)
            inv=dc.load(control)
            self.assertTrue(set(range(90000,90004))<=set(dc.models(inv)))
            root=control/'device_catalog_revisions'/dc.CURRENT
            revisions=json.loads((root/'revisions.json').read_bytes())['revisions']
            self.assertEqual(len(revisions),3)
            self.assertEqual({x.name for x in root.iterdir()},{'revisions.json',*(gid+'.json' for gid in revisions)})
            self.assertEqual(json.loads((root/(revisions[-1]+'.json')).read_bytes()),[{'productId':90001}])
            before=(control/'device_catalog.json').read_bytes()
            dc.update(control,lambda *args:(200,b'[{"productId":"bad"}]'))
            self.assertEqual((control/'device_catalog.json').read_bytes(),before)
    def test_lighting_identity(self):
        import device_catalog as dc
        url='https://apps.razer.com/synapse/lighting-engine/manifest/DeviceManifest_170_128.json'
        dc.validate_resource(url,b'{"vendorId":5426,"productId":170,"editionId":128,"ledConfig":{"test":1}}')
        with self.assertRaises(ValueError):dc.validate_resource(url,b'{"vendorId":5426,"productId":678,"ledConfig":{"test":1}}')
    def test_graph_catalog_scope(self):
        import graph_discovery as g
        self.assertTrue(g.allowed('https://apps.razer.com/synapse/products/1313/ui/static/js/example.js',set()))
        self.assertFalse(g.allowed('https://apps.razer.com/synapse/products/99999999/ui/static/js/example.js',set()))
        self.assertFalse(g.allowed('https://apps.razer.com/synapse/products/1313/ui/account/token.json',set()))
        import recovery as recovery_worker
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);catalog=recovery_worker.Catalog(root,root,root/'absent.json').refresh()
            self.assertIsNotNone(catalog.eligible('https://apps.razer.com/synapse/products/1313/ui/index.html'))
            self.assertIsNone(catalog.eligible('https://apps.razer.com/synapse/products/99999999/ui/index.html'))




import json,os,tempfile,threading,unittest,hashlib,http.client,time
from pathlib import Path
from unittest.mock import patch,Mock
import activation as act
import orchestrator as o
import discovery as d
import refresh as r
import graph_discovery as g
import dynamic_compatibility as dyn
import server
import scheduler
import operation


class Integration(unittest.TestCase):
    # Reuse the shared synthetic fixture without inheriting its tests.
    def setUp(self):
        self.fixture=RefreshTests('test_new_package'); self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        self.f=self.fixture; self.control=self.f.root/'control'; self.control.mkdir()
        p=patch.object(act,'reserve');p.start();self.addCleanup(p.stop)
    def stage(self): return self.f.stage()['generation']
    def select(self,gid,rollback=False): return act.select(gid,self.control,self.f.storepath,rollback)
    def test_no_change_overlay(self):
        self.f.seed(); gid=self.stage(); self.assertEqual(self.select(gid)['overlay_entries'],0); self.assertEqual(self.select(gid)['changed'],False)
    def test_changed_and_rollback(self):
        self.f.seed(); first=self.stage(); self.select(first); self.f.package=b'new binary'; self.f.docs[CHILD]=child(module(body=self.f.package)); second=self.stage(); result=self.select(second); self.assertEqual(result['overlay_entries'],2);self.assertEqual(result['changed_resources'],2);self.assertEqual(set(result['changed_urls']),{PKG,CHILD});self.assertEqual(self.select(second)['changed_resources'],0)
        rows=act.load(second,self.f.storepath); self.assertEqual(rows[PKG][0].read_bytes(),self.f.package); self.assertEqual(self.f.paths[PKG].read_bytes(),BODY)
        with self.assertRaises(ValueError): self.select(first)
        self.select(first,True); self.assertEqual(act.load(first,self.f.storepath),{}); self.assertEqual(act.pointer(self.control/'active.json'),first)
    def test_corrupt_pointer_persistent_recovery(self):
        gid=self.stage(); self.select(gid); loader=act.Loader(self.control,self.f.storepath); self.assertIn(PKG,loader.current()); (self.control/'active.json').write_bytes(b'bad'); self.assertIn(PKG,loader.current()); self.assertIn(PKG,act.Loader(self.control,self.f.storepath).current()); self.select(None,True); self.assertEqual(loader.current(),{})
    def test_corrupt_object_rejected(self):
        self.f.seed(); first=self.stage(); self.select(first); self.f.package=b'changed'; self.f.docs[CHILD]=child(module(body=self.f.package)); second=self.stage(); (self.f.storepath/'objects'/d.sha(self.f.package)).write_bytes(b'bad')
        with self.assertRaises(ValueError): self.select(second)
        self.assertEqual(act.pointer(self.control/'active.json'),first)
    def test_pointer_failure(self):
        self.f.seed(); first=self.stage(); self.select(first); self.f.package=b'changed'; self.f.docs[CHILD]=child(module(body=self.f.package)); second=self.stage(); original=r.atomic
        def fail(path,body):
            if path.name=='active.json': raise OSError('interrupted')
            original(path,body)
        with patch.object(r,'atomic',side_effect=fail),self.assertRaises(OSError): self.select(second)
        self.assertEqual(act.pointer(self.control/'active.json'),first); self.assertEqual(act.pointer(self.control/'last_good.json'),first)
    def test_live_http_overlay_range_privacy(self):
        gid=self.stage(); self.select(gid); loader=act.Loader(self.control,self.f.storepath); loader.current()
        root=self.f.root/'base';root.mkdir(); [(root/x).write_text('{}') for x in server.INDEXES]
        with patch.object(server,'ROOT',root),patch.object(server,'OVERLAY_ENABLED',True),patch.object(act,'LOADER',loader):
            srv=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler); t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
            def req(path,host,**headers):
                c=http.client.HTTPConnection('127.0.0.1',srv.server_port,timeout=5);c.request('GET',path,headers={'Host':host,**headers});resp=c.getresponse(); result=(resp.status,resp.read());c.close();return result
            from urllib.parse import urlsplit
            u=urlsplit(PKG)
            try:
                self.assertEqual(req(u.path,u.netloc),(200,BODY)); self.assertEqual(req(u.path,u.netloc,Range='bytes=0-2'),(206,BODY[:3])); self.assertEqual(req(u.path,u.netloc,Cookie='synthetic'),(403,b''));self.assertEqual(req(u.path+'?unexpected=1',u.netloc),(404,b''))
                self.select(None,True); loader.current(); self.assertEqual(req(u.path,u.netloc),(404,b''))
            finally:srv.shutdown();srv.server_close();t.join()
    def test_previous_generation_after_corruption(self):
        self.f.seed(); first=self.stage(); self.select(first); self.f.package=b'changed'; self.f.docs[CHILD]=child(module(body=self.f.package)); second=self.stage(); self.select(second)
        (self.f.storepath/'objects'/d.sha(self.f.package)).write_bytes(b'bad')
        loader=act.Loader(self.control,self.f.storepath); self.assertEqual(loader.current(),{}); self.assertEqual(loader.gid,first)
    def test_https_concurrent_activation(self):
        import ssl,external_tls,https_server
        self.f.seed(); first=self.stage(); self.select(first); self.f.package=b'new binary'; self.f.docs[CHILD]=child(module(body=self.f.package)); second=self.stage()
        loader=act.Loader(self.control,self.f.storepath); loader.current()
        root=self.f.root/'base';root.mkdir(); host='app-assets.razer.com'; from urllib.parse import urlsplit
        path=root/host/urlsplit(PKG).path.lstrip('/');path.parent.mkdir(parents=True);path.write_bytes(BODY)
        [(root/x).write_text('{}') for x in server.INDEXES];(root/'package_integrity.json').write_text(json.dumps({PKG:{'source':PKG,'bytes':len(BODY),'sha256':d.sha(BODY)}}))
        with patch.object(server,'ROOT',root),patch.object(server,'OVERLAY_ENABLED',True),patch.object(act,'LOADER',loader):
            external_tls.issue(self.f.root/'ca',self.f.root/'tls'); tls=https_server.ReloadingTLS(self.f.root/'tls'); srv=https_server.TLSHTTPServer(('127.0.0.1',0),server.Handler,tls); t=threading.Thread(target=srv.serve_forever,daemon=True);t.start(); ctx=ssl.create_default_context(cafile=str(self.f.root/'tls'/'ca.crt'))
            def request():
                c=http.client.HTTPSConnection('127.0.0.1',srv.server_port,context=ctx,timeout=5);c.request('GET',urlsplit(PKG).path,headers={'Host':host});resp=c.getresponse();result=(resp.status,resp.read());c.close();return result
            try:
                self.assertEqual(request(),(200,BODY)); results=[]
                worker=threading.Thread(target=lambda:results.extend(request() for _ in range(20))); worker.start(); self.select(second);loader.current();worker.join();self.assertEqual(len(results),20);self.assertTrue(all(x in [(200,BODY),(200,self.f.package)] for x in results));self.assertEqual(request(),(200,self.f.package));self.select(first,True);loader.current();self.assertEqual(request(),(200,BODY))
            finally:srv.shutdown();srv.server_close();t.join()
    def test_complete_cycle_and_failure_retains_active(self):
        self.f.docs[a.MANIFEST_WINDOWS10_URL]=catalog(); self.f.seed(); root=self.f.root; obs=root/'discovery';obs.mkdir(); graph=root/'graph';graph.mkdir(); (root/'.acquisition.lock').touch()
        (root/dyn.FILENAME).write_bytes(r.encode({'schema':1,'aliases':{}}))
        inv=FakeInventory(self.f.local); gi=Fake({A:b'<script src="chunk.js"></script>',J:b'// fixture'})
        inspect=d.inspect; stage=r.stage; rotate=o.rotate
        with patch.object(o,'DISCOVERY',obs),patch.object(o,'GRAPH',graph),patch.object(o.a,'ROOT',root),patch.object(o,'reserve'),patch.object(d,'reserve'),patch.object(d,'Inventory',return_value=inv),patch.object(g,'Inventory',return_value=gi),patch.object(d,'inspect',side_effect=lambda inventory,*args,**kwargs:inspect(inventory,*(args or (self.f.fetch,)),**{**kwargs,'roots':(ROOT,)})),patch.object(r,'stage',side_effect=lambda store,report,inventory,**kwargs:stage(store,report,inventory,self.f.fetch,self.f.download,roots=(ROOT,),**kwargs)),patch.object(o,'rotate',side_effect=lambda inventory,control:rotate(inventory,control,lambda u,*_:(200,gi.bodies[u]))),patch.dict(os.environ,{'MIRROR_AUTO_ACTIVATE':'0'}):
            disabled=o.cycle(self.control,self.f.storepath); self.assertIsNone(disabled['activation']); self.assertFalse((self.control/'active.json').exists())
            os.environ['MIRROR_AUTO_ACTIVATE']='1'
            first=o.cycle(self.control,self.f.storepath); self.assertEqual(first['activation']['overlay_entries'],0); self.assertTrue(first['dynamic_backup_saved']);gid=first['stage']['generation'];self.assertEqual(act.pointer(self.control/'active.json'),gid)
            self.f.docs[CHILD]=b'invalid';
            with self.assertRaises(ValueError):o.cycle(self.control,self.f.storepath)
            self.assertEqual(act.pointer(self.control/'active.json'),gid)
    def test_changed_local_reference_blocks(self):
        self.f.seed(); gid=self.stage(); self.f.paths[PKG].write_bytes(b'corrupt')
        with self.assertRaises(ValueError): self.select(gid)
    def test_dynamic_persistent_recovery_and_withdrawal(self):
        p=self.control/'current'; b=self.control/'backup'; url='https://apps.razer.com/synapse/dashboard/a.js?__WB_REVISION__='+'1'*32; b.write_bytes(r.encode({'schema':1,'aliases':{url:'2'*64}})); p.write_bytes(b'bad'); loader=dyn.ReloadingRules();self.assertEqual(loader.current(p,b)[url],'2'*64);p.write_bytes(r.encode({'schema':1,'aliases':{}}));self.assertEqual(loader.current(p,b),{});p.unlink();self.assertEqual(loader.current(p,b),{})

    def test_two_previous_activation_generations(self):
        import activation as act
        with tempfile.TemporaryDirectory() as td:
            control=Path(td)
            ids=['a'*64,'b'*64,'c'*64,'d'*64]
            def loader(gid,root):return {}
            for gid in ids:act.select(gid,control,control,loader=loader)
            self.assertEqual(act.pointer(control/'active.json'),ids[-1])
            self.assertEqual(act.pointer(control/'previous_good.json'),ids[-2])
            self.assertEqual(act.pointer(control/'second_previous_good.json'),ids[-3])
            act.select(ids[-1],control,control,loader=loader)
            self.assertEqual(act.pointer(control/'second_previous_good.json'),ids[-3])
            (control/'active.json').write_text('invalid')
            (control/'last_good.json').write_text('invalid')
            (control/'previous_good.json').write_text('invalid')
            loader_obj=act.Loader(control,control,loader=lambda gid,root: {gid:True})
            self.assertEqual(loader_obj.current(),{ids[-3]:True})


class Orchestration(unittest.TestCase):
    def test_rotation_persists_and_wraps(self):
        with tempfile.TemporaryDirectory() as td,patch.object(o,'BATCH',2),patch.object(o,'reserve'):
            root=Path(td); inv=Fake({A+f'{i}.js':b'// fixture' for i in range(5)}); seen=[]
            def fetch(u,*_):seen.append(u);return 200,inv.bodies[u]
            a,s=o.rotate(inv,root,fetch); self.assertEqual(s['remaining'],3); b,s=o.rotate(inv,root,fetch);self.assertEqual(s['remaining'],1); c,s=o.rotate(inv,root,fetch);self.assertEqual(s['remaining'],0);self.assertEqual(len(set(seen)),5);self.assertEqual(len(seen),5); _,s=o.rotate(inv,root,fetch);self.assertEqual(s['sweep'],2)
    def test_graph_conditional_rotation_preserves_dependency_evidence(self):
        tag='"'+'a'*32+'"';body=b'self.x=1;';url='https://apps.razer.com/sophie/fixture.js';calls=[]
        def transport(u,known,deadline,*,if_none_match=None,observation=None):
            calls.append(if_none_match)
            if if_none_match:return 304,None
            observation['ETag']=tag;return 200,body
        with tempfile.TemporaryDirectory() as td,patch.object(o,'reserve'),patch.object(g,'fetch',side_effect=transport):
            root=Path(td);inv=Fake({url:body});first,_=o.rotate(inv,root);second,_=o.rotate(inv,root)
            self.assertEqual(calls,[None,tag]);row=second['documents'][0]
            self.assertEqual(row['http_status'],304);self.assertEqual(row['upstream_status'],'digest_match');self.assertTrue(row['conditional_reuse'])
            self.assertEqual(row['upstream_sha256'],d.sha(body))
            state=root/'graph_validators.json';data=json.loads(state.read_bytes());data['validators'][url]['checked']-=o.REVALIDATE_SECONDS;r.atomic(state,r.encode(data))
            o.rotate(inv,root);self.assertEqual(calls,[None,tag,None])
    def test_identical_graph_body_checked_only_within_same_pass(self):
        url='https://apps.razer.com/sophie/fixture.js'
        inv=Fake({url:b'const a=1'})
        def fetch(url,known,deadline,**options):return 200,b'const a=1'
        with tempfile.TemporaryDirectory() as td,patch.object(o,'reserve'),patch.object(o,'GRAPH',Path(td)), \
                patch.dict(os.environ,MIRROR_FARM_PASS='pass-one'),patch.object(g,'fetch',side_effect=fetch) as get:
            root=Path(td)
            base=o.conditional_graph(inv,root/'validators.json',inv.index,roots=[url])
            base['maintenance_pass']='pass-one'
            r.atomic(root/'latest.json',r.encode(base))
            report,_=o.rotate(inv,root)
            self.assertEqual(get.call_count,1)
            self.assertEqual(report['live_attempts'],0)
            self.assertTrue(report['documents'][0]['verified_this_cycle'])
            o.rotate(Fake({url:b'const a=2'}),root)
            self.assertEqual(get.call_count,2)
            with patch.dict(os.environ,MIRROR_FARM_PASS='pass-two'):
                o.rotate(inv,root)
            self.assertEqual(get.call_count,3)

    def test_candidate_provenance_and_rejection(self):
        u='https://apps.razer.com/sophie/precache-manifest.fd1b5258bad2c72fbcd91bee6255bb8a.js'; source='https://apps.razer.com/sophie/service-worker.js';inv=Fake({source:('importScripts("'+u+'");').encode()}); graph=g.inspect(inv,live=False,roots=[source]); transport=Mock(return_value=(200,{'Content-Length':12})); rows=o.candidates(inv,graph,transport); self.assertEqual(transport.call_count,1);self.assertEqual(next(x for x in rows if x['url']==u)['status'],'available_metadata_only');self.assertTrue(all(not x['authorized_for_publication'] for x in rows))
    def test_probe_private_destination(self):
        with patch.object(o.socket,'getaddrinfo',return_value=[(None,None,None,None,('127.0.0.1',443))]),patch.object(o.http.client,'HTTPSConnection') as c:
            with self.assertRaises(OSError):o.probe(next(iter(o.CANDIDATES)),time.monotonic()+1)
            c.assert_not_called()
    def test_writer_lock(self):
        with tempfile.TemporaryDirectory() as td,patch.object(o.a,'ROOT',Path(td)):
            p=Path(td)/'.acquisition.lock'
            with operation.exclusive(p):
                with self.assertRaises(operation.Busy):
                    with o.freeze_acquisition(): pass
            with o.freeze_acquisition():
                with self.assertRaises(operation.Busy):
                    with operation.exclusive(p):pass
    def test_scheduler_retry_and_recovery(self):
        with tempfile.TemporaryDirectory() as td:
            for code in (1,0):
                self.assertEqual(scheduler.schedule('control',td,86400,300,threading.Event(),['python','-c',f'raise SystemExit({code})'],True),code)
            state=json.loads((Path(td)/'control_status.json').read_bytes());self.assertEqual([x['exit_code'] for x in state['history']],[1,0]);self.assertEqual(state['next_delay_seconds'],86400)
    def test_accelerated_scheduler_and_stop(self):
        with tempfile.TemporaryDirectory() as td:
            stop=threading.Event();calls=[]; real=scheduler.run_child
            def run(command,event):
                code=real(command,event);calls.append(code)
                if len(calls)==2: stop.set()
                return code
            timer=threading.Timer(10,stop.set);timer.start()
            try:
                with patch.object(scheduler,'run_child',side_effect=run): scheduler.schedule('control',td,1,1,stop,['python','-c','pass'])
            finally:timer.cancel()
            self.assertEqual(calls,[0,0]);self.assertEqual(json.loads((Path(td)/'control_status.json').read_bytes())['state'],'stopped')
    def test_dynamic_backup_preserves_good_on_invalid(self):
        with tempfile.TemporaryDirectory() as td,patch.object(o,'reserve'):
            root=Path(td);control=root/'control';control.mkdir(); p=root/dyn.FILENAME;p.write_bytes(r.encode({'schema':1,'aliases':{}}));self.assertTrue(o.save_dynamic(control,root));before=(control/'dynamic_good.json').read_bytes();p.write_bytes(b'bad');self.assertFalse(o.save_dynamic(control,root));self.assertEqual((control/'dynamic_good.json').read_bytes(),before)
    def test_graph_alias_digest(self):
        with tempfile.TemporaryDirectory() as td,patch.object(o,'reserve'),patch.object(o.a,'ROOT',Path(td)):
            root=Path(td); b=b'// new fixture'; md=hashlib.md5(b,usedforsecurity=False).hexdigest();source=A+'service-worker.js'; inv=Fake({J:b,source:('self.precache([{revision:"'+md+'",url:"'+J+'"}]);').encode()}); report=g.inspect(inv,live=False,roots=[source]);self.assertEqual(o.graph_aliases(root,inv,report),1);self.assertEqual(dyn.decode((root/'graph_aliases.json').read_bytes())[J+'?__WB_REVISION__='+md],d.sha(b))


import contextlib,io,json,os,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import optional_domains as optional
import service as runtime
import console
import host as ctl

URL='https://apps.razer.com/synapse/test.js'
MEDIA='https://axon-assets-cdn.razerzone.com/wallpapers/space.jpg'
class Inventory:
    def __init__(self,docs,stable=True):
        self.docs=docs;self.index={u:{'bytes':len(b)} for u,b in docs.items()};self._stable=stable
    def body(self,u):return 'verified',self.docs[u]
    def stable(self):return self._stable

class Domains(unittest.TestCase):
    def test_registry(self):
        self.assertEqual(len(optional.registry()),19);self.assertTrue(all(not r['hosting_enabled'] and not r['http_acquisition_enabled'] for r in optional.registry()))
    def test_report_read_preserves_archived_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'report.json'; rows=optional.registry()
            from log_display import AWS_KINESIS_HOSTS, AWS_KINESIS_HOST
            self.assertEqual({row['host'] for row in rows if row['evidence']==optional.REGIONAL_REFERENCE_LABEL},AWS_KINESIS_HOSTS-{AWS_KINESIS_HOST})
            self.assertEqual(len([row for row in rows if row['evidence']==optional.OBSERVATION_LABEL]),8)
            rows[0]['evidence']='Archived system-wide DNS cache observation; not process attribution'
            rows[1]['evidence']='Independent observation'
            path.write_text(json.dumps({'schema':1,'domains':rows}));before=path.read_bytes()
            view=optional.read_report(path)
            self.assertEqual(view,{'schema':1,'domains':rows})
            self.assertEqual(path.read_bytes(),before)
    def test_media(self):self.assertTrue(optional.eligible_media(MEDIA))
    def test_reject_private_and_untrusted(self):
        for u in [MEDIA+'?token=x',MEDIA+'#x',MEDIA+'?',MEDIA.replace('https:','http:'),MEDIA.replace('wallpapers','user'),MEDIA.replace('wallpapers','../wallpapers'),MEDIA.replace('wallpapers','%2e%2e'),MEDIA.replace('.jpg','.exe'),MEDIA.replace('razerzone.com','razerzone.com.evil'),MEDIA.replace('razerzone.com','razerzone.com:443'),MEDIA.replace('axon-assets-cdn','axon-api'),MEDIA.replace('wallpapers','a//b')]:
            self.assertFalse(optional.eligible_media(u),u)
    def test_scan_literal(self):
        body=('"'+MEDIA+'" "https://axon-api.razer.com/private?token=secret"').encode();r=optional.scan(Inventory({URL:body}));self.assertEqual(r['public_media_candidates'],[MEDIA]);self.assertEqual(r['documents_attempted'],1);self.assertNotIn('token=secret',json.dumps(r))
    def test_scan_no_query_prefix(self):
        r=optional.scan(Inventory({URL:('"'+MEDIA+'?token=secret"').encode()}));self.assertEqual(r['public_media_candidates'],[])
    def test_host_boundary(self):
        r=optional.scan(Inventory({URL:b'notaxon-api.razer.com axon-api.razer.com.evil'}));self.assertEqual(sum(x['verified_documents_mentioning'] for x in r['domains']),0)
    def test_unverified_body(self):
        inv=Inventory({URL:MEDIA.encode()});inv.body=lambda _:('local_integrity_unverified',None);r=optional.scan(inv);self.assertEqual(r['public_media_candidates'],[]);self.assertEqual(r['outcomes']['local_integrity_unverified'],1)
    def test_doc_limit(self):
        r=optional.scan(Inventory({URL:b'x',URL.replace('test','test2'):b'y'}),max_docs=1);self.assertEqual(r['documents_remaining'],1);self.assertFalse(r['bounded_scan_complete'])
    def test_byte_limit(self):self.assertEqual(optional.scan(Inventory({URL:b'xxx'}),max_bytes=2)['documents_attempted'],0)
    def test_index_change(self):
        with self.assertRaises(RuntimeError):optional.scan(Inventory({URL:b'x'},stable=False))
    def test_report_atomic(self):
        with tempfile.TemporaryDirectory() as temp,patch.object(optional,'reserve'),patch.object(optional.graph,'Inventory',return_value=Inventory({URL:b'axon-api.razer.com'})):
            p=Path(temp)/'report.json';self.assertEqual(optional.read_report(p)['state'],'not_scanned');result=optional.run_scan(p);self.assertEqual(optional.read_report(p),result)
    def test_dns_fixed_hosts_no_ip(self):
        with patch.object(optional.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout='{"address_count":2,"global_count":2}')) as fn:
            r=optional.dns_check();self.assertEqual(len(r['domains']),19);self.assertEqual([x.args[0][-1] for x in fn.call_args_list],list(optional.DOMAINS));self.assertTrue(all(x.kwargs['timeout']==5 for x in fn.call_args_list))
    def test_dns_offline(self):
        with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'offline'}),patch.object(optional,'dns_check') as fn:
            with self.assertRaises(RuntimeError):optional.main(['dns'])
            fn.assert_not_called()
    def test_console(self):
        with patch.object(optional,'main',return_value=0) as fn,contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            console.main(['domains'])
        fn.assert_not_called()
    def test_core_failure_no_scan(self):
        with patch.object(runtime,'execute') as fn:self.assertEqual(runtime.maintenance(lambda:74),74);fn.assert_not_called()
    def test_optional_failure_nonfatal(self):
        with patch.object(runtime,'execute',return_value=75) as fn,patch.object(runtime.STOP,'is_set',return_value=False),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(runtime.maintenance(lambda:0),0);fn.assert_called_once_with('optional_domains.py','scan-quiet')
    def test_optional_launch_failure_nonfatal(self):
        with patch.object(runtime,'execute',side_effect=OSError('launch')),patch.object(runtime.STOP,'is_set',return_value=False),contextlib.redirect_stdout(io.StringIO()):self.assertEqual(runtime.maintenance(lambda:0),0)
    def test_existing_certificate_names(self):
        import external_tls
        self.assertEqual(len(external_tls.NAMES),8);self.assertFalse(set(optional.DOMAINS)&set(external_tls.NAMES))
        from log_display import AWS_KINESIS_HOSTS
        self.assertEqual(set(external_tls.SAN_NAMES)-set(external_tls.NAMES),{'id.razer.com','kinesis-debug-api.razerapi.com','ec.razer.com','u05srooyhc.execute-api.us-east-1.amazonaws.com'}|AWS_KINESIS_HOSTS)
        self.assertEqual(len(external_tls.OBSERVATION_HOSTS),15)
        self.assertEqual(optional.DOMAINS['id.razer.com'][1],'no_forwarding')
    def test_supervisor_only_maintenance_redirected(self):
        with patch.object(runtime._WorkerSupervisor,'spawn') as fn:
            s=runtime.Supervisor();s.spawn('hosting','hosting.py');s.spawn('maintenance','service.py','schedule');self.assertEqual([x.args for x in fn.call_args_list],[('hosting','hosting.py'),('maintenance','service.py','schedule')])
    def test_compose_rollback_overlay(self):
        # Both forward and rollback deployments use the exact same canonical Compose contract.
        with patch.object(ctl,'call') as fn:
            ctl.compose({'MIRROR_VOLUME_PREFIX':'foreign-test'},'up','-d')
            args=fn.call_args.args;self.assertEqual(args.count('-f'),1);self.assertIn(ctl.ROOT/'compose.yaml',args)
            self.assertEqual(fn.call_args.kwargs['env']['MIRROR_IMAGE'],ctl.IMAGE)
            self.assertEqual(fn.call_args.kwargs['env']['MIRROR_VOLUME_PREFIX'],'foreign-test')

class StaticRevisionReview(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.control=self.root/'control'; self.control.mkdir()
        self.storepath=self.root/'refresh'; self.storepath.mkdir()
        self.base=A+'revision-fixture.html'; self.old=b'<html>historical</html>'; self.new=b'<html><script src="chunk.js"></script>current</html>'
        self.oldrev=hashlib.md5(self.old,usedforsecurity=False).hexdigest(); self.newrev=hashlib.md5(self.new,usedforsecurity=False).hexdigest()
        self.manifest=A+'precache-manifest.12345678.js'; self.current_manifest=A+'precache-manifest.87654321.js'
        self.oldworker=b'importScripts("precache-manifest.12345678.js");'; self.newworker=b'importScripts("precache-manifest.87654321.js");'
        self.inv=Fake({W:self.oldworker,self.manifest:self.declaration(self.oldrev),self.base:self.old,J:b'// fixture'})
        self.remote={W:self.newworker,self.current_manifest:self.declaration(self.newrev),self.base:self.new}
        self.reserve=patch.object(r,'reserve'); self.reserve.start(); self.addCleanup(self.reserve.stop)
    def declaration(self,revision):
        return ('self.precache([{"url":"revision-fixture.html","revision":"'+revision+'"}]);').encode()
    def review(self):
        return o.review_static(r.Store(self.storepath),self.inv,self.control,[(self.base,self.oldrev)],lambda u,*_:(200,self.remote[u]))
    def test_fresh_declared_replacement_staged_and_previous_preserved(self):
        result=self.review(); self.assertEqual(result['staged'],1)
        files=list((self.storepath/'static_candidates').glob('*.json')); self.assertEqual(len(files),1)
        row=json.loads(files[0].read_bytes()); self.assertEqual(row['revision'],self.newrev); self.assertFalse(row['production_activation'])
        store=r.Store(self.storepath); self.assertEqual(store.check(row['object']).read_bytes(),self.new); self.assertEqual(store.check(row['previous_object']).read_bytes(),self.old)
        self.assertEqual(row['dependencies'],[{'url':J,'state':'verified_local'}]); self.assertEqual(self.inv.bodies[self.base],self.old)
        self.assertFalse((self.control/'active.json').exists()); repeat=self.review(); self.assertEqual(repeat['staged'],0); self.assertEqual(repeat['outcomes'][self.base],'candidate_reused'); self.assertEqual(len(list((self.storepath/'static_candidates').glob('*.json'))),1)
    def test_mismatched_current_bytes_not_staged(self):
        self.remote[self.base]=b'<html>wrong</html>'; self.assertEqual(self.review()['outcomes'][self.base],'current_digest_mismatch')
        self.assertEqual(list((self.storepath/'static_candidates').glob('*.json')),[])
    def test_historical_revision_not_relabelled(self):
        self.remote[self.current_manifest]=self.declaration(self.oldrev); self.assertEqual(self.review()['outcomes'][self.base],'historical_declaration_unchanged')
    def test_missing_dependency_is_explicit(self):
        self.inv.bodies.pop(J); self.inv.index.pop(J); self.assertEqual(self.review()['staged'],1)
        row=json.loads(next((self.storepath/'static_candidates').glob('*.json')).read_bytes()); self.assertEqual(row['dependencies'],[{'url':J,'state':'unresolved'}]); self.assertFalse(row['production_activation'])
    def test_conflicting_current_declarations_rejected(self):
        self.remote[self.current_manifest]+=self.declaration('1'*32); self.assertEqual(self.review()['outcomes'][self.base],'conflicting_current_declarations')
    def test_unverified_local_source_not_used(self):
        self.inv.bodies.pop(W); self.assertEqual(self.review()['outcomes'][self.base],'no_current_declaration')
    def test_immutable_source_pin_retained(self):
        with patch.dict(a.STATIC_KNOWN,{self.base:(d.sha(self.old),len(self.old),{})}): self.assertEqual(self.review()['outcomes'][self.base],'immutable_source_pin')
    def test_deferred_report_only_historical_digest_changes(self):
        p=self.root/'static_candidate_report.json'; p.write_bytes(r.encode({'deferred_revisions':[{'base':self.base,'revision':self.oldrev,'reason':'historical_digest_mismatch'},{'base':self.base+'?token=private','revision':self.oldrev,'reason':'historical_digest_mismatch'},{'base':self.base,'revision':'1'*32,'reason':'historical_unavailable'}]}))
        self.assertEqual(o.static_deferred(self.root),[(self.base,self.oldrev)])

    def visual_fixture(self):
        import struct,zlib
        def png(rgb):
            def chunk(tag,body):return struct.pack('>I',len(body))+tag+body+struct.pack('>I',zlib.crc32(tag+body))
            return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',1,1,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0'+rgb))+chunk(b'IEND',b'')
        target='/Synapse/logo.png'; url='https://'+a.CDN+target
        self.old_png=png(b'\x10\x20\x30');self.new_png=png(b'\x30\x20\x10');self.png=png
        resources=self.root/'Resources';resources.mkdir(); self.path=resources/a.CDN/target.lstrip('/');self.path.parent.mkdir(parents=True);self.path.write_bytes(self.old_png)
        self.index=resources/'visual_integrity.json';self.index.write_bytes(r.encode({target:{'source':url,'bytes':len(self.old_png),'sha256':d.sha(self.old_png)}}));self.url=url
        for module,key,value in ((a,'INDEX',self.index),(a,'RESOURCE_ROOT',resources),(act,'reserve',Mock()),(server,'ROOT',resources)):
            p=patch.object(module,key,value);p.start();self.addCleanup(p.stop)
        self.index_raw=self.index.read_bytes()
        self.loader=act.Loader(self.control,self.storepath,prefix=act.VISUAL_PREFIX,loader=act.load_visual)
    def visual_pass(self,body=None,enabled=True,status='recovered'):
        return o.refresh_visuals(r.Store(self.storepath),self.control,enabled,lambda u,*_:(status,body))
    def test_visual_same_size_change_served_and_original_preserved(self):
        self.visual_fixture();self.assertEqual(len(self.old_png),len(self.new_png));self.assertNotEqual(d.sha(self.old_png),d.sha(self.new_png))
        result=self.visual_pass(self.new_png);self.assertEqual((result['changed'],result['activated']),(1,1)); rows=self.loader.current();self.assertEqual(rows[self.url][0].read_bytes(),self.new_png)
        with patch.object(server,'OVERLAY_ENABLED',True),patch.object(act,'VISUAL_LOADER',self.loader):
            self.assertEqual(server.resolve_exact(a.CDN,'/Synapse/logo.png')[0].read_bytes(),self.new_png)
            self.assertIsNone(server.resolve_exact(a.CDN,'/Synapse/logo.png?__WB_REVISION__=123'))
        self.assertEqual(self.path.read_bytes(),self.old_png);self.assertEqual(self.index.read_bytes(),self.index_raw)
        self.assertEqual(self.visual_pass(self.new_png)['changed'],0)
        self.assertEqual(self.visual_pass(self.old_png)['activated'],1);self.assertEqual(self.loader.current()[self.url][0].read_bytes(),self.old_png)
        self.assertEqual((self.storepath/'objects'/d.sha(self.new_png)).read_bytes(),self.new_png)
    def test_visual_opt_out_stages_without_serving(self):
        self.visual_fixture();result=self.visual_pass(self.new_png,False);self.assertEqual((result['changed'],result['activated']),(1,0));self.assertEqual(self.loader.current(),{});self.assertTrue((self.control/'visual_staged.json').exists())
        self.assertEqual(self.visual_pass(self.new_png)['activated'],1)
    def test_visual_invalid_and_unavailable_do_not_withdraw_active(self):
        self.visual_fixture();self.visual_pass(self.new_png);first=self.loader.current()[self.url][0]
        for body,status in [(b'<html>error</html>','recovered'),(self.new_png[:-1],'recovered'),(None,'upstream_404')]:
            self.assertEqual(self.visual_pass(body,status=status)['activated'],0);self.assertEqual(self.loader.current()[self.url][0],first)
    def test_visual_only_exact_unversioned_catalog_scope(self):
        self.visual_fixture();self.assertTrue(act.visual_scope(self.url))
        for u in (self.url+'?v=1',self.url.replace('logo.png','logo.12345678.png'),self.url.replace('.png','.js'),self.url.replace(a.CDN,'apps.razer.com'),self.url.replace(a.CDN,'example.org')):self.assertFalse(act.visual_scope(u))
        self.assertTrue(act.visual_scope(self.url.replace('.png','.jpg')));self.assertTrue(act.visual_scope(self.url.replace('.png','.mp4')))
        with patch.dict(a.STATIC_KNOWN,{self.url:(d.sha(self.old_png),len(self.old_png),{})}):self.assertFalse(act.visual_scope(self.url))
    def test_visual_bad_baseline_never_downloaded(self):
        self.visual_fixture();self.path.write_bytes(b'corrupt');fetch=Mock();result=o.refresh_visuals(r.Store(self.storepath),self.control,True,fetch);fetch.assert_not_called();self.assertEqual(result['outcomes'][self.url],'validation_deferred')
    def test_visual_history_fallback_after_corruption(self):
        self.visual_fixture();self.visual_pass(self.new_png);self.visual_pass(self.png(b'\x01\x02\x03'));latest=self.loader.current()[self.url][0];latest.write_bytes(b'bad')
        fresh=act.Loader(self.control,self.storepath,prefix=act.VISUAL_PREFIX,loader=act.load_visual);self.assertEqual(fresh.current()[self.url][0].read_bytes(),self.new_png)

    def test_visual_rollback_is_independent_of_package_pointer(self):
        self.visual_fixture();self.visual_pass(self.new_png)
        (self.control/'active.json').write_bytes(r.encode({'generation':None}));pkg=(self.control/'active.json').read_bytes()
        act.select(None,self.control,self.storepath,rollback=True,prefix=act.VISUAL_PREFIX,loader=act.load_visual)
        self.assertEqual(self.loader.current(),{});self.assertEqual((self.control/'active.json').read_bytes(),pkg);self.assertEqual(self.path.read_bytes(),self.old_png)

    def catalog_fixture(self,ext,old,new):
        self.visual_fixture();target='/Synapse/media.'+ext;self.url='https://'+a.CDN+target
        self.path=self.path.with_name('media.'+ext);self.path.write_bytes(old)
        self.index.write_bytes(r.encode({target:{'source':self.url,'bytes':len(old),'sha256':d.sha(old)}}));self.index_raw=self.index.read_bytes()
        return target

    def test_jpeg_overlay_real_fixture(self):
        import base64
        old,new=(base64.b64decode(x) for x in (JPEG_A,JPEG_B))
        target=self.catalog_fixture('jpg',old,new);self.assertEqual(len(old),len(new))
        self.assertEqual(self.visual_pass(new)['activated'],1);self.loader.current()
        with patch.object(server,'OVERLAY_ENABLED',True),patch.object(act,'VISUAL_LOADER',self.loader):
            path,rec,_=server.resolve_exact(a.CDN,target);self.assertEqual(path.read_bytes(),new);self.assertEqual(rec['content_type'],'image/jpeg')
        self.assertEqual(self.path.read_bytes(),old);self.assertEqual(self.visual_pass(new[:-1])['activated'],0)

    def test_mp4_overlay_real_fixture(self):
        import base64
        old,new=(base64.b64decode(x) for x in (MP4_A,MP4_B))
        self.catalog_fixture('mp4',old,new);self.assertEqual(self.visual_pass(new)['activated'],1)
        path,rec,_=self.loader.current()[self.url];self.assertEqual(path.read_bytes(),new);self.assertEqual(rec['content_type'],'video/mp4')
        self.assertEqual(self.visual_pass(new[:-1])['activated'],0);self.assertEqual(self.path.read_bytes(),old)

    def indexed_fixture(self,files):
        resources=self.root/'Resources';resources.mkdir();p=patch.object(a,'RESOURCE_ROOT',resources);p.start();self.addCleanup(p.stop)
        inv=Fake(files)
        for url,body in files.items():
            path=a.package_path(url);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(body);inv.index[url]['source']=url
        return inv

    def test_indexed_application_changes_staged_not_activated(self):
        js='https://apps.razer.com/sophie/static/js/fixture.js';css='https://apps.razer.com/sophie/static/css/fixture.css';html='https://apps.razer.com/sophie/static/fixture.html';meta='https://apps.razer.com/sophie/static/fixture.json'
        old={js:b'self.old=1;',css:b'body{color:red}',html:b'<html>old</html>',meta:b'{"name":"old"}'}
        new={js:b'self.old=2;',css:b'body{color:blue}',html:b'<html><script src="js/fixture.js"></script></html>',meta:b'{"name":"new"}'}
        inv=self.indexed_fixture(old);fetch=lambda u,*_ : ('recovered',new[u]);store=r.Store(self.storepath)
        result=o.review_indexed(store,inv,self.control,fetch);self.assertEqual(result['staged'],4)
        rows=[json.loads(p.read_bytes()) for p in (self.storepath/'indexed_candidates').glob('*.json')];self.assertEqual(len(rows),4)
        row=next(x for x in rows if x['url']==html);self.assertEqual(row['dependencies'][0]['url'],js);self.assertFalse(row['production_activation'])
        for row in rows:
            self.assertEqual(store.check(row['object']).read_bytes(),new[row['url']]);self.assertEqual(a.package_path(row['url']).read_bytes(),old[row['url']])
        self.assertFalse((self.control/'active.json').exists());self.assertFalse((self.control/'visual_active.json').exists())
        audit=result['dependency_preflight'][html];self.assertEqual(audit['verified_candidate'],1);self.assertTrue(audit['declared_graph_complete']);self.assertFalse(audit['activation_ready']);self.assertTrue(audit['dynamic_runtime_unproven'])
        self.assertEqual(o.review_indexed(store,inv,self.control,fetch)['staged'],0)

    def test_dependency_preflight_detects_transitive_missing_and_conflicting_revision(self):
        html=A+'preflight.html';js=A+'preflight.js';missing=A+'missing.png';css=A+'preflight.css'
        raw={html:b'<html><script src="preflight.js"></script></html>',js:b'importScripts("preflight.css"); self.precache([{url:"missing.png",revision:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]);'}
        inv=Fake({css:b'body{color:red}',missing:b'wrong'});store=r.Store(self.storepath)
        refs={u:store.put({'bytes':len(b),'sha256':d.sha(b)},(b,)) for u,b in raw.items()}
        result=o.dependency_preflight(store,inv,refs,time.monotonic()+5)[html]
        self.assertEqual(result['verified_candidate'],1);self.assertEqual(result['verified_local'],1);self.assertGreater(result['unresolved'],0)
        self.assertFalse(result['declared_graph_complete']);self.assertFalse(result['activation_ready'])
        inv.bodies.pop(missing);inv.index.pop(missing)
        result=o.dependency_preflight(store,inv,refs,time.monotonic()+5)[html];self.assertGreater(result['unresolved'],0)

    def test_indexed_pins_and_bad_response_rejected(self):
        u='https://apps.razer.com/sophie/static/fixture.json';old=b'{"a":1}';inv=self.indexed_fixture({u:old});store=r.Store(self.storepath)
        with patch.dict(a.STATIC_KNOWN,{u:(d.sha(old),len(old),{})}):
            self.assertEqual(o.review_indexed(store,inv,self.control,lambda *_:('recovered',b'{"a":2}'))['outcomes'][u],'historical_pin_conflict')
        for raw in (b'<html>oops</html>',b'{"a":1,"a":2}',b'{"a":NaN}'):
            self.assertEqual(o.review_indexed(store,inv,self.control,lambda *_:('recovered',raw))['staged'],0)
        self.assertEqual(list((self.storepath/'indexed_candidates').glob('*.json')),[])
        self.assertEqual(a.package_path(u).read_bytes(),old)

    def test_indexed_rotation_and_unavailable_preservation(self):
        files={'https://apps.razer.com/sophie/static/'+str(i)+'.json':b'{"a":1}' for i in range(3)};inv=self.indexed_fixture(files);store=r.Store(self.storepath);seen=[]
        def fetch(u,*_):seen.append(u);return 'upstream_404',None
        with patch.object(o,'INDEXED_BATCH',2):
            for _ in range(2):self.assertEqual(o.review_indexed(store,inv,self.control,fetch)['staged'],0)
        self.assertEqual(set(seen),set(files));self.assertEqual(len(seen),4)

    def test_additional_format_envelopes_and_text_validation(self):
        import struct,base64
        prefix='https://apps.razer.com/sophie/static/media/fixture.'
        wave=b'RIFF'+struct.pack('<I',38)+b'WAVEfmt '+struct.pack('<IHHIIHH',16,1,1,8000,16000,2,16)+b'data'+struct.pack('<I',2)+b'\0\0'
        self.visual_fixture();png=self.old_png
        ico=b'\0\0\1\0\1\0'+bytes([1,1,0,0])+struct.pack('<HHII',1,32,len(png),22)+png
        # Two MPEG1 layer III frames; envelope test, not an audio decoder test.
        mp3=(bytes.fromhex('fffb9000')+bytes(413))*2
        webm=b'\x1aE\xdf\xa3'+b'webm'+b'\x18S\x80g'+b'\x1fC\xb6u'+b'fixture'
        woff=struct.pack('>4sIIHHIIIIIII',b'wOFF',0x10000,68,1,0,32,0,0,0,0,0,0)+b'head'+struct.pack('>IIII',64,4,4,0)+b'1234'
        woff2=struct.pack('>4sIIHHIIIIIIII',b'wOF2',0x10000,54,1,0,32,2,0,0,0,0,0,0)+b'123456'
        ttf=struct.pack('>IHHHH',0x10000,3,0,0,0)+b''.join(tag+struct.pack('>III',0,60+i*4,4) for i,tag in enumerate((b'head',b'maxp',b'cmap')))+b'1234'*3
        jws=b'.'.join(base64.urlsafe_b64encode(x).rstrip(b'=') for x in (b'{"alg":"RS256"}',b'{"a":1}',b'fixture'))
        samples={'wav':wave,'ico':ico,'mp3':mp3,'webm':webm,'woff':woff,'woff2':woff2,'ttf':ttf,'svg':b'<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>','json':b'{"ok":true}','xml':b'<root/>','jws':jws,'html':b'<html>fixture</html>','js':b'self.x=1;','css':b'body{color:red}'}
        for ext,body in samples.items():
            with self.subTest(ext=ext):act.validate_candidate(prefix+ext,body)
        for ext in ('wav','ico','mp3','woff','woff2','ttf','svg','json','xml','jws'):
            with self.subTest(invalid=ext),self.assertRaises(ValueError):act.validate_candidate(prefix+ext,b'<html>wrong file</html>')
        for ext,body in (('svg',b'<svg><script>x</script></svg>'),('svg',b'<svg><image href="https://example.com/x"/></svg>'),('xml',b'<!DOCTYPE x [<!ENTITY y "z">]><x>&y;</x>')):
            with self.assertRaises(ValueError):act.validate_candidate(prefix+ext,body)

    def test_api_review_only_exact_declared_public_selectors(self):
        url=a.RELEASE_NOTES_API;old=b'{"title":"old","firstPost":"old"}';new=b'{"title":"new","firstPost":"new"}'
        resources=self.root/'Resources';resources.mkdir()
        with patch.object(a,'RESOURCE_ROOT',resources):
            path=a.api_path(url);path.parent.mkdir(parents=True);path.write_bytes(old)
            inv=Fake({url:old});inv.index[url]['source']=url;store=r.Store(self.storepath)
            result=o.review_indexed(store,inv,self.control,lambda *_:('recovered',new),api=True);self.assertEqual(result['staged'],1)
            row=json.loads(next((self.storepath/'api_candidates').glob('*.json')).read_bytes());self.assertEqual(row['mode'],'api_update_candidate');self.assertEqual(store.check(row['object']).read_bytes(),new);self.assertEqual(path.read_bytes(),old)
            self.assertEqual(o.review_indexed(store,inv,self.control,lambda *_:('recovered',b'{"title":"wrong"}'),api=True)['staged'],0)
        for bad in (url+'&token=hidden',d.CATALOG,'https://discovery.razerapi.com/user/endpoints?product=arbitrary'):
            self.assertFalse(act.api_candidate_scope(bad))
        self.assertTrue(act.api_candidate_scope(a.DISCOVERY_URL))

    def test_worker_update_records_declared_dependencies_without_live_activation(self):
        worker='https://apps.razer.com/sophie/service-worker.js';dep='https://apps.razer.com/sophie/precache-manifest.12345678.js';old=b'self.old=1;';new=b'importScripts("precache-manifest.12345678.js");'
        inv=self.indexed_fixture({worker:old});store=r.Store(self.storepath)
        result=o.review_indexed(store,inv,self.control,lambda *_:('recovered',new));self.assertEqual(result['staged'],1)
        row=json.loads(next((self.storepath/'indexed_candidates').glob('*.json')).read_bytes());self.assertEqual(row['dependencies'][0]['url'],dep);self.assertFalse(row['dependencies'][0]['indexed']);self.assertFalse(row['production_activation']);self.assertEqual(a.package_path(worker).read_bytes(),old)

    def test_opt_out_accumulates_staged_visuals_across_rotations(self):
        self.visual_fixture();url2=self.url.replace('logo.png','other.png');target2='/Synapse/other.png'
        self.path.with_name('other.png').write_bytes(self.old_png)
        rows=json.loads(self.index.read_bytes());rows[target2]={'source':url2,'bytes':len(self.old_png),'sha256':d.sha(self.old_png)};self.index.write_bytes(r.encode(rows))
        with patch.object(o,'VISUAL_BATCH',1):
            for _ in range(2):self.assertEqual(self.visual_pass(self.new_png,False)['changed'],1)
            pending=act.pointer(self.control/'visual_staged.json');self.assertEqual(set(act.load_visual(pending,self.storepath)),{self.url,url2});self.assertEqual(self.loader.current(),{})
            for _ in range(2):self.assertEqual(self.visual_pass(self.new_png,True)['activated'],1)
        self.assertEqual(set(self.loader.current()),{self.url,url2})

    def test_catalog_gif_webp_and_mp3_activation(self):
        import base64
        fixtures={
            'gif':('R0lGODdhAgACAIEAAAoUHgAAAAAAAAAAACwAAAAAAgACAAAIBgABCAQQEAA7','R0lGODdhAgACAIEAAB4UCgAAAAAAAAAAACwAAAAAAgACAAAIBgABCAQQEAA7'),
            'webp':('UklGRh4AAABXRUJQVlA4TBEAAAAvAUAAAAdQiirUo/+BiOh/AAA=','UklGRh4AAABXRUJQVlA4TBEAAAAvAUAAAAdQinpUof+BiOh/AAA=')}
        self.visual_fixture();index={};data={}
        for ext,pair in fixtures.items():
            old,new=map(base64.b64decode,pair);target='/Synapse/fixture.'+ext;url='https://'+a.CDN+target
            self.path.with_name('fixture.'+ext).write_bytes(old);index[target]={'source':url,'bytes':len(old),'sha256':d.sha(old)};data[url]=(old,new)
        # Minimal valid MPEG frame envelope fixture, not a decoded audio test.
        frame=b'\xff\xfb\x90\x64'+b'\0'*413;old=frame*2;new=frame+frame[:-1]+b'\x01';target='/Synapse/fixture.mp3';url='https://'+a.CDN+target
        self.path.with_name('fixture.mp3').write_bytes(old);index[target]={'source':url,'bytes':len(old),'sha256':d.sha(old)};data[url]=(old,new)
        self.index.write_bytes(r.encode(index))
        result=o.refresh_visuals(r.Store(self.storepath),self.control,True,lambda u,*_:('recovered',data[u][1]))
        self.assertEqual(result['activated'],3)
        for url,(old,new) in data.items():self.assertEqual(self.loader.current()[url][0].read_bytes(),new);self.assertEqual((self.storepath/'objects'/d.sha(old)).read_bytes(),old)
        for url,(_,new) in data.items():
            with self.assertRaises(ValueError):act.validate_asset(url,new[:-2])

    def test_independent_leaf_activation_and_pins(self):
        import base64
        old,new=map(base64.b64decode,('R0lGODdhAgACAIEAAAoUHgAAAAAAAAAAACwAAAAAAgACAAAIBgABCAQQEAA7','R0lGODdhAgACAIEAAB4UCgAAAAAAAAAAACwAAAAAAgACAAAIBgABCAQQEAA7'))
        url='https://apps.razer.com/sophie/static/media/fixture.gif';pinned=url.replace('fixture.gif','pinned.gif');worker='https://apps.razer.com/sophie/service-worker.js'
        inv=self.indexed_fixture({url:old,pinned:old,worker:b'self.old=1;'});index=self.root/'Resources/package_integrity.json';index.write_bytes(r.encode(inv.index))
        store=r.Store(self.storepath);loader=act.Loader(self.control,self.storepath,prefix=act.LEAF_PREFIX,loader=act.load_leaf)
        with patch.object(a,'PACKAGE_INDEX',index),patch.object(server,'ROOT',index.parent),patch.object(server,'OVERLAY_ENABLED',True),patch.object(act,'LEAF_LOADER',loader),patch.object(act,'reserve'),patch.dict(a.STATIC_REVISIONS,{pinned:{'1'*32}}):
            self.assertTrue(act.mutable_leaf(url));self.assertFalse(act.mutable_leaf(pinned));self.assertFalse(act.mutable_leaf(worker));self.assertFalse(act.mutable_leaf(url.replace('.gif','.12345678.gif')))
            fetch=Mock(return_value=('recovered',new));result=o.refresh_independent(store,self.control,True,fetch,leaf=True)
            self.assertEqual(result['activated'],1);self.assertEqual(fetch.call_count,1);self.assertEqual(fetch.call_args.args[0],url)
            loader.current();self.assertEqual(server.resolve_exact(a.APP_HOST,url.removeprefix('https://'+a.APP_HOST))[0].read_bytes(),new);self.assertEqual(a.package_path(url).read_bytes(),old)
            self.assertEqual(o.refresh_independent(store,self.control,True,lambda *_:('upstream_404',None),leaf=True)['activated'],0)
            act.select(None,self.control,self.storepath,rollback=True,prefix=act.LEAF_PREFIX,loader=act.load_leaf);self.assertEqual(loader.current(),{})

    def test_current_public_api_overlay_preserves_historical_version(self):
        import host_policy as policy
        url=a.RELEASE_NOTES_API;version=a.RELEASE_NOTES_SNAPSHOT_URL;old=b'{"title":"old","firstPost":"old"}';new=b'{"title":"new","firstPost":"new"}'
        resources=self.root/'Resources';resources.mkdir();index=resources/'api_integrity.json';rows={}
        with patch.object(a,'RESOURCE_ROOT',resources),patch.object(a,'API_INDEX',index),patch.object(server,'ROOT',resources),patch.object(server,'OVERLAY_ENABLED',True),patch.object(act,'reserve'):
            for u in (url,version):
                path=a.api_path(u);path.parent.mkdir(exist_ok=True);path.write_bytes(old);rows[u]={'source':u,'bytes':len(old),'sha256':d.sha(old),'content_type':'application/json'}
            index.write_bytes(r.encode(rows));store=r.Store(self.storepath);loader=act.Loader(self.control,self.storepath,prefix=act.PUBLIC_PREFIX,loader=act.load_public)
            fetch=Mock(return_value=('recovered',new));result=o.refresh_independent(store,self.control,False,fetch,api=True);self.assertEqual(result['activated'],0);self.assertEqual(loader.current(),{})
            result=o.refresh_independent(store,self.control,True,fetch,api=True);self.assertEqual(result['activated'],1);self.assertEqual({c.args[0] for c in fetch.call_args_list},{url})
            with patch.object(act,'PUBLIC_LOADER',loader),patch.dict(policy.API_PINS,{url:d.sha(old),version:d.sha(old)}):
                loader.current();target=url.removeprefix('https://'+a.APP_HOST);self.assertTrue(policy.public_api(a.APP_HOST,target));self.assertEqual(server.resolve(a.APP_HOST,target)[0].read_bytes(),new)
                self.assertEqual(server.resolve(a.APP_HOST,version.removeprefix('https://'+a.APP_HOST))[0].read_bytes(),old)
                self.assertFalse(policy.public_api(a.APP_HOST,target+'&token=private'));self.assertEqual(a.api_path(url).read_bytes(),old)
                result=o.refresh_independent(store,self.control,True,lambda *_:('recovered',b'{"title":"invalid"}'),api=True);self.assertEqual(result['activated'],0);self.assertEqual(loader.current()[url][0].read_bytes(),new)
                result=o.refresh_independent(store,self.control,True,lambda *_:('recovered',old),api=True);self.assertEqual(result['activated'],1);self.assertEqual(loader.current()[url][0].read_bytes(),old)

    def test_font_table_checksum_rejects_changed_table(self):
        import struct
        url='https://apps.razer.com/sophie/static/media/fixture.ttf';head=b'\0'*54;tables=((b'head',head),(b'maxp',b'abcd'),(b'cmap',b'efgh'));off=60;directory=[];payload=b''
        for tag,data in tables:
            padded=data+b'\0'*((-len(data))%4);checksum=sum(x[0] for x in struct.iter_unpack('>I',padded))&0xffffffff
            directory.append(tag+struct.pack('>III',checksum,off,len(data)));off+=len(padded);payload+=padded
        raw=struct.pack('>IHHHH',0x10000,3,0,0,0)+b''.join(directory)+payload
        act.validate_leaf(url,raw)
        with self.assertRaisesRegex(ValueError,'checksum'):act.validate_leaf(url,raw[:-1]+b'x')


    def test_conditional_catalog_revalidation_and_expiry(self):
        import recovery
        self.visual_fixture();store=r.Store(self.storepath);tag='"'+'1'*32+'"';calls=[]
        def transport(url,expected,tmp,deadline,room,**kw):
            calls.append(kw.get('if_none_match'))
            if calls[-1]:return 'not_modified',None
            tmp.write_bytes(self.old_png)
            return 'recovered',{'bytes':len(self.old_png),'sha256':d.sha(self.old_png),'original_headers':{'ETag':tag}}
        with patch.object(recovery,'fetch',side_effect=transport):
            self.assertEqual(o.refresh_visuals(store,self.control,True)['outcomes'][self.url],'digest_match')
            self.assertEqual(o.refresh_visuals(store,self.control,True)['outcomes'][self.url],'not_modified')
            state=self.control/'visual_review.json';saved=json.loads(state.read_bytes());saved['validators'][self.url]['checked']-=o.REVALIDATE_SECONDS;r.atomic(state,r.encode(saved))
            self.assertEqual(o.refresh_visuals(store,self.control,True)['outcomes'][self.url],'digest_match')
        self.assertEqual(calls,[None,tag,None]);self.assertEqual(self.loader.current(),{})

    def test_pending_change_forces_fresh_body_when_enabled(self):
        import recovery
        self.visual_fixture();store=r.Store(self.storepath);tag='"'+'2'*32+'"';calls=[]
        def transport(url,expected,tmp,deadline,room,**kw):
            calls.append(kw.get('if_none_match'))
            if calls[-1]:return 'not_modified',None
            tmp.write_bytes(self.new_png)
            return 'recovered',{'bytes':len(self.new_png),'sha256':d.sha(self.new_png),'original_headers':{'ETag':tag}}
        with patch.object(recovery,'fetch',side_effect=transport):
            self.assertEqual(o.refresh_visuals(store,self.control,False)['activated'],0)
            self.assertEqual(o.refresh_visuals(store,self.control,False)['outcomes'][self.url],'not_modified')
            self.assertEqual(o.refresh_visuals(store,self.control,True)['activated'],1)
        self.assertEqual(calls,[None,tag,None]);self.assertEqual(self.loader.current()[self.url][0].read_bytes(),self.new_png)

    def test_graph_digest_match_skips_second_indexed_download(self):
        url='https://apps.razer.com/sophie/fixture.js';body=b'self.x=1;';inv=self.indexed_fixture({url:body});fetch=Mock()
        result=o.review_indexed(r.Store(self.storepath),inv,self.control,fetch,observed={url:{'bytes':len(body),'sha256':d.sha(body)}})
        fetch.assert_not_called();self.assertEqual(result['outcomes'][url],'verified_this_cycle')
        fetch=Mock(return_value=('recovered',body));o.review_indexed(r.Store(self.storepath),inv,self.control,fetch,observed={url:{'bytes':len(body),'sha256':'0'*64}});fetch.assert_called_once()

    def test_conditional_staged_candidate_reuse_and_missing_object(self):
        import recovery
        url='https://apps.razer.com/sophie/fixture.js';old=b'self.x=1;';new=b'self.x=2;';inv=self.indexed_fixture({url:old});store=r.Store(self.storepath);tag='"'+'3'*32+'"';calls=[]
        def transport(url,expected,tmp,deadline,room,**kw):
            calls.append(kw.get('if_none_match'))
            if calls[-1]:return 'not_modified',None
            tmp.write_bytes(new)
            return 'recovered',{'bytes':len(new),'sha256':d.sha(new),'original_headers':{'ETag':tag}}
        with patch.object(recovery,'fetch',side_effect=transport):
            self.assertEqual(o.review_indexed(store,inv,self.control)['staged'],1)
            self.assertEqual(o.review_indexed(store,inv,self.control)['outcomes'][url],'not_modified')
            for path in (self.storepath/'indexed_candidates').glob('*.json'):path.unlink()
            self.assertEqual(o.review_indexed(store,inv,self.control)['staged'],1)
        self.assertEqual(calls,[None,tag,None]);self.assertEqual(a.package_path(url).read_bytes(),old)

    def test_conditional_same_size_changed_response_is_activated(self):
        import recovery
        self.visual_fixture();store=r.Store(self.storepath);tag='"'+'4'*32+'"';calls=[]
        def transport(url,expected,tmp,deadline,room,**kw):
            calls.append(kw.get('if_none_match'));body=self.old_png if len(calls)==1 else self.new_png
            tmp.write_bytes(body)
            return 'recovered',{'bytes':len(body),'sha256':d.sha(body),'original_headers':{'ETag':tag if len(calls)==1 else '"'+'5'*32+'"'}}
        self.assertEqual(len(self.old_png),len(self.new_png))
        with patch.object(recovery,'fetch',side_effect=transport):
            self.assertEqual(o.refresh_visuals(store,self.control,True)['changed'],0)
            self.assertEqual(o.refresh_visuals(store,self.control,True)['activated'],1)
        self.assertEqual(calls,[None,tag]);self.assertEqual(self.loader.current()[self.url][0].read_bytes(),self.new_png)

    def test_webm_catalog_activation_and_truncation(self):
        import base64
        # Two locally generated 16x16 VP8/WebM clips (red and blue).
        old,new=map(base64.b64decode,('GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQJChYECGFOAZwEAAAAAAAIXEU2bdLpNu4tTq4QVSalmU6yBoU27i1OrhBZUrmtTrIHWTbuMU6uEElTDZ1OsggEjTbuMU6uEHFO7a1OsggIB7AEAAAAAAABZAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAVSalmsCrXsYMPQkBNgIxMYXZmNjEuNy4xMDNXQYxMYXZmNjEuNy4xMDNEiYhAj0AAAAAAABZUrmvIrgEAAAAAAAA/14EBc8WIfJ44hGerH/ucgQAitZyDdW5kiIEAhoVWX1ZQOIOBASPjg4QdzWUA4JCwgRC6gRCagQJVsIRVuYEBElTDZ/tzc59jwIBnyJlFo4dFTkNPREVSRIeMTGF2ZjYxLjcuMTAzc3PWY8CLY8WIfJ44hGerH/tnyKFFo4dFTkNPREVSRIeUTGF2YzYxLjE5LjEwMSBsaWJ2cHhnyKFFo4hEVVJBVElPTkSHkzAwOjAwOjAxLjAwMDAwMDAwMAAfQ7Z12eeBAKO9gQAAgPACAJ0BKhAAEAAARwiFhYiFhIgCAgJ1qgP4A/oCDU0YAP79bvP/45k3MMT/jm3/8WE8DijI//FRAKOVgQH0ALEBAAEQEAAYABhYL/QACAAAHFO7a5G7j7OBALeK94EB8YIBo/CBAw==','GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQJChYECGFOAZwEAAAAAAAIWEU2bdLpNu4tTq4QVSalmU6yBoU27i1OrhBZUrmtTrIHWTbuMU6uEElTDZ1OsggEjTbuMU6uEHFO7a1OsggIA7AEAAAAAAABZAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAVSalmsCrXsYMPQkBNgIxMYXZmNjEuNy4xMDNXQYxMYXZmNjEuNy4xMDNEiYhAj0AAAAAAABZUrmvIrgEAAAAAAAA/14EBc8WIAxWlrd0mw1icgQAitZyDdW5kiIEAhoVWX1ZQOIOBASPjg4QdzWUA4JCwgRC6gRCagQJVsIRVuYEBElTDZ/tzc59jwIBnyJlFo4dFTkNPREVSRIeMTGF2ZjYxLjcuMTAzc3PWY8CLY8WIAxWlrd0mw1hnyKFFo4dFTkNPREVSRIeUTGF2YzYxLjE5LjEwMSBsaWJ2cHhnyKFFo4hEVVJBVElPTkSHkzAwOjAwOjAxLjAwMDAwMDAwMAAfQ7Z12OeBAKO8gQAAgLACAJ0BKhAAEAAARwiFhYiFhIgCAgJ1qgP4Agz9KAD+/00S//xYV/FhX8WFf/FhX/z8zu3F/OYAo5WBAfQAsQEAARAQABgAGFgv9AAIAAAcU7trkbuPs4EAt4r3gQHxggGj8IED'))
        self.visual_fixture();target='/Synapse/fixture.webm';url='https://'+a.CDN+target;path=self.path.with_name('fixture.webm');path.write_bytes(old)
        self.index.write_bytes(r.encode({target:{'source':url,'bytes':len(old),'sha256':d.sha(old)}}));store=r.Store(self.storepath)
        self.assertEqual(o.refresh_visuals(store,self.control,True,lambda *_:('recovered',new))['activated'],1)
        self.assertEqual(self.loader.current()[url][0].read_bytes(),new);self.assertEqual(path.read_bytes(),old)
        self.assertEqual(o.refresh_visuals(store,self.control,True,lambda *_:('recovered',new[:-1]))['activated'],0)
        self.assertEqual(self.loader.current()[url][0].read_bytes(),new)
        with self.assertRaises(ValueError):act.validate_catalog(url,b'\x1aE\xdf\xa3webm\x18S\x80g\x1fC\xb6ufixture')

    def test_woff2_leaf_activation_and_corrupt_compression(self):
        from fontTools.fontBuilder import FontBuilder
        from fontTools.pens.ttGlyphPen import TTGlyphPen
        import io
        def font(name):
            builder=FontBuilder(1000,isTTF=True);builder.setupGlyphOrder(['.notdef','A']);builder.setupCharacterMap({65:'A'})
            pen=TTGlyphPen(None);empty=pen.glyph();pen=TTGlyphPen(None);pen.moveTo((0,0));pen.lineTo((100,200));pen.lineTo((200,0));pen.closePath()
            builder.setupGlyf({'.notdef':empty,'A':pen.glyph()});builder.setupHorizontalMetrics({'.notdef':(400,0),'A':(500,0)});builder.setupHorizontalHeader(ascent=800,descent=-200);builder.setupNameTable({'familyName':name,'styleName':'Regular'});builder.setupOS2();builder.setupPost();builder.font.flavor='woff2'
            out=io.BytesIO();builder.font.save(out);return out.getvalue()
        old,new=font('FixtureOne'),font('FixtureTwo');url='https://apps.razer.com/sophie/static/media/fixture.woff2'
        inv=self.indexed_fixture({url:old});index=self.root/'Resources/package_integrity.json';index.write_bytes(r.encode(inv.index));store=r.Store(self.storepath)
        with patch.object(a,'PACKAGE_INDEX',index),patch.object(act,'reserve'):
            result=o.refresh_independent(store,self.control,True,lambda *_:('recovered',new),leaf=True);self.assertEqual(result['activated'],1)
            gid=act.pointer(self.control/'leaf_active.json');self.assertEqual(act.load_leaf(gid,self.storepath)[url][0].read_bytes(),new);self.assertEqual(a.package_path(url).read_bytes(),old)
            damaged=bytearray(new);damaged[60:80]=b'\xff'*20
            self.assertEqual(o.refresh_independent(store,self.control,True,lambda *_:('recovered',bytes(damaged)),leaf=True)['activated'],0)
            self.assertEqual(act.pointer(self.control/'leaf_active.json'),gid)

    def test_active_overlay_audit_detects_object_corruption(self):
        self.visual_fixture();self.assertEqual(o.active_overlays(self.control,self.storepath),{'package':0,'catalog':0,'indexed':0,'public_api':0,'bundle':0})
        self.visual_pass(self.new_png);self.assertEqual(o.active_overlays(self.control,self.storepath)['catalog'],1)
        self.loader.current()[self.url][0].write_bytes(b'bad')
        with self.assertRaises(ValueError):o.active_overlays(self.control,self.storepath)

    def test_review_summary_compact_and_public_query_filtered(self):
        import log_display
        url=a.RELEASE_NOTES_API;unknown=url+'&token=secret';result={}
        summary={'attempted':3,'eligible':3,'changed':1,'activated':1,'staged':0,'outcomes':{url:'validated_change',unknown:'validation_deferred','https://apps.razer.com/sophie/static/media/fixture.png':'digest_match'},'changed_urls':[url]}
        with patch.object(log_display,'message') as log:
            o.review_step(result,'api_review','Public API review',lambda:summary)
            log.assert_called_once();line=log.call_args.args[1];self.assertEqual(log.call_args.args[2],'WARNING')
            self.assertIn('attempted=3 | changed=1',line);self.assertIn('Synapse current',line)
            for redundant in ('activated=','staged=','eligible=','digest_match','secret'):
                self.assertNotIn(redundant,line)
            self.assertIn('validation_deferred=1',line)
        self.assertEqual(result['api_review'],summary)

    def test_review_summary_unchanged_only_two_fields(self):
        import log_display
        outcomes={f'https://apps.razer.com/sophie/{i}.js':kind for i,kind in enumerate(('digest_match','not_modified','verified_this_cycle','candidate_reused','historical_declaration_unchanged','current_bytes_already_preserved'))}
        summary={'reviewed':6,'eligible':10,'activated':0,'staged':0,'outcomes':outcomes}
        with patch.object(log_display,'message') as log:
            o.review_step({},'static_review','Historical revision review',lambda:summary)
            log.assert_called_once_with('UPDATE','Historical revision review | attempted=6 | changed=0')

    def test_review_summary_counts_distinct_new_staged_and_active_changes(self):
        import log_display
        u='https://apps.razer.com/sophie/static/media/fixture.png';v='https://apps.razer.com/sophie/static/js/fixture.js';w='https://apps.razer.com/sophie/static/js/previous.js'
        summary={'attempted':3,'changed':1,'activated':1,'staged':1,'changed_urls':[u,u],'outcomes':{u:'validated_change',v:'staged_for_dependency_review',w:'candidate_reused'}}
        with patch.object(log_display,'message') as log:
            o.review_step({},'indexed_review','Indexed resource review',lambda:summary)
            log.assert_called_once();line=log.call_args.args[1]
            self.assertIn('attempted=3 | changed=2',line);self.assertIn('fixture.png',line);self.assertIn('fixture.js',line);self.assertNotIn('previous.js',line)


    def bundle_fixture(self):
        # Independent revision-named image dependencies; actual PNG bytes.
        import struct,zlib
        def png(rgb):
            def chunk(tag,b):return struct.pack('>I',len(b))+tag+b+struct.pack('>I',zlib.crc32(tag+b))
            return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',1,1,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0'+rgb))+chunk(b'IEND',b'')
        url='https://apps.razer.com/sophie/static/fixture.json';old_url='https://apps.razer.com/sophie/static/media/icon.12345678.png';new_url=old_url.replace('12345678','87654321');old_png=png(b'\x01\x02\x03');new_png=png(b'\x03\x02\x01')
        def manifest(u,body,version):return r.encode({'version':version,'resources':[{'url':u,'size':len(body),'sha256':d.sha(body)}]})
        old=manifest(old_url,old_png,'1.0');new=manifest(new_url,new_png,'2.0')
        inv=self.indexed_fixture({url:old,old_url:old_png});index=self.root/'package_integrity.json';index.write_bytes(r.encode(inv.index))
        for mod,key,value in ((a,'PACKAGE_INDEX',index),(act,'reserve',Mock())):
            p=patch.object(mod,key,value);p.start();self.addCleanup(p.stop)
        import recovery
        p=patch.object(recovery,'ROOT',self.root/'recovery');p.start();self.addCleanup(p.stop)
        return inv,url,old,new,old_url,new_url,new_png

    def test_haptic_update_requires_verified_matching_zip_and_newer_version(self):
        import io,zipfile,recovery
        def archive(name):
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,'w') as z:z.writestr(name,b'{}')
            return buf.getvalue()
        def manifest(version,body):
            return r.encode({'file':'hapticFolders-v'+version+'.zip','sha256':d.sha(body)})
        url=a.HAPTIC_INDEX
        old=manifest('1.0',archive('old.json'));zipbody=archive('data.json');new=manifest('1.1',zipbody)
        inv=self.indexed_fixture({url:old});index=self.root/'package_integrity.json';index.write_bytes(r.encode(inv.index))
        store=r.Store(self.storepath)
        with patch.object(a,'PACKAGE_INDEX',index),patch.object(act,'reserve',Mock()),patch.object(recovery,'ROOT',self.root/'recovery'):
            review=o.review_indexed(store,inv,self.control,lambda *_:('recovered',new))
            candidates=review['bundle_candidates']
            self.assertIn(url,candidates)
            bad=o.refresh_bundles(store,self.control,inv,True,candidates,Mock(return_value=b'broken'))
            self.assertEqual(bad['activated'],0);self.assertIn(url,bad['deferred'])
            good=o.refresh_bundles(store,self.control,inv,True,candidates,Mock(return_value=zipbody))
            self.assertEqual(good['activated'],1,good)
            live=act.load_bundle(act.pointer(self.control/'bundle_active.json'),self.storepath)
            self.assertEqual(live[url][0].read_bytes(),new)
            self.assertEqual(live[url.rsplit('/',1)[0]+'/hapticFolders-v1.1.zip'][0].read_bytes(),zipbody)
            self.assertEqual(a.package_path(url).read_bytes(),old)
            for version in ('0.9','1.0'):
                with self.assertRaises(ValueError):act.check_haptic_change(old,act.bundle_declarations(url,manifest(version,zipbody)))
            with self.assertRaises(ValueError):act.validate_haptic(archive('../unsafe'))

    def test_bundle_atomic_activation_missing_member_and_reversion(self):
        inv,url,old,new,old_url,new_url,body=self.bundle_fixture();store=r.Store(self.storepath)
        review=o.review_indexed(store,inv,self.control,lambda u,*_:('recovered',new if u==url else inv.bodies[u]))
        fetch=Mock(return_value=body)
        result=o.refresh_bundles(store,self.control,inv,True,review['bundle_candidates'],fetch)
        self.assertEqual(result['activated'],1);fetch.assert_called_once();self.assertEqual(fetch.call_args.args[0],new_url)
        gid=act.pointer(self.control/'bundle_active.json');live=act.load_bundle(gid,self.storepath)
        self.assertEqual(live[url][0].read_bytes(),new);self.assertEqual(live[new_url][0].read_bytes(),body)
        self.assertEqual(a.package_path(url).read_bytes(),old);self.assertFalse(a.package_path(new_url).exists())
        # No new transfer when a previously archived member is reused.
        self.assertEqual(o.refresh_bundles(store,self.control,inv,True,review['bundle_candidates'],fetch)['attempted'],0)
        fetch.assert_called_once()
        # Resolve the exact live HTTP route using the same immutable loader.
        import server
        with patch.object(act.BUNDLE_LOADER,'rows',live),patch.object(server,'OVERLAY_ENABLED',True):
            self.assertEqual(server.resolve_exact(a.APP_HOST,'/sophie/static/fixture.json')[0].read_bytes(),new)
        # Actual reversion to baseline retains previously activated named assets.
        review=o.review_indexed(store,inv,self.control,lambda u,*_:('recovered',inv.bodies[u]),bundle_active={url})
        self.assertEqual(o.refresh_bundles(store,self.control,inv,True,review['bundle_candidates'],fetch)['activated'],1)
        current=act.load_bundle(act.pointer(self.control/'bundle_active.json'),self.storepath)
        self.assertEqual(current[url][0].read_bytes(),old);self.assertIn(new_url,current);self.assertIn(old_url,current);fetch.assert_called_once()
        self.assertEqual(act.load_bundle(gid,self.storepath)[url][0].read_bytes(),new)

    def test_bundle_wrong_digest_or_unavailable_keeps_baseline(self):
        inv,url,old,new,old_url,new_url,body=self.bundle_fixture();store=r.Store(self.storepath)
        review=o.review_indexed(store,inv,self.control,lambda u,*_:('recovered',new if u==url else inv.bodies[u]))
        result=o.refresh_bundles(store,self.control,inv,True,review['bundle_candidates'],lambda *_:b'wrong')
        self.assertEqual(result['activated'],0);self.assertIn(url,result['deferred']);self.assertFalse((self.control/'bundle_active.json').exists())
        self.assertEqual(a.package_path(url).read_bytes(),old)
        self.assertEqual(o.refresh_bundles(store,self.control,inv,True,review['bundle_candidates'],lambda *_:body)['activated'],1)

    def test_bundle_opt_out_and_conflicting_dependency(self):
        inv,url,old,new,old_url,new_url,body=self.bundle_fixture();store=r.Store(self.storepath)
        review=o.review_indexed(store,inv,self.control,lambda u,*_:('recovered',new if u==url else inv.bodies[u]));fetch=Mock(return_value=body)
        result=o.refresh_bundles(store,self.control,inv,False,review['bundle_candidates'],fetch)
        self.assertEqual(result['activated'],0);self.assertFalse((self.control/'bundle_active.json').exists());self.assertTrue((self.control/'bundle_staged.json').exists());fetch.assert_called_once()
        self.assertEqual(o.refresh_bundles(store,self.control,inv,True,review['bundle_candidates'],fetch)['activated'],1);fetch.assert_called_once()
        gid=act.pointer(self.control/'bundle_active.json')
        changed=json.loads(new);changed['resources'][0]['sha256']='1'*64;raw=r.encode(changed);ref=store.put({'bytes':len(raw),'sha256':d.sha(raw)},(raw,))
        result=o.refresh_bundles(store,self.control,inv,True,{url:ref},fetch)
        self.assertIn(url,result['deferred']);self.assertEqual(act.pointer(self.control/'bundle_active.json'),gid);fetch.assert_called_once()

    def test_bundle_rejects_dynamic_private_and_unhashed_members(self):
        inv,url,old,new,old_url,new_url,body=self.bundle_fixture()
        for target in ('https://example.org/icon.87654321.png','media/main.87654321.js','media/logo.png','media/icon.87654321.png?token=secret','../icon.87654321.png'):
            changed=json.loads(new);changed['resources'][0]['url']=target
            with self.assertRaises(ValueError):act.bundle_declarations(url,r.encode(changed))
        changed=json.loads(new);changed['script']='code.js'
        with self.assertRaises(ValueError):act.bundle_declarations(url,r.encode(changed))
        with patch.dict(a.STATIC_KNOWN,{url:(d.sha(old),len(old),{})}):self.assertFalse(act.bundle_scope(url))

    def test_review_reason_codes_and_compact_warning(self):
        import log_display
        u=A+'fixture.json';inv=self.indexed_fixture({u:b'{}'});store=r.Store(self.storepath)
        def fetch(*_):raise TimeoutError('private raw text')
        result=o.review_indexed(store,inv,self.control,fetch)
        self.assertEqual(result['rejections'],{u:'transport_timeout'})
        with patch.object(log_display,'message') as log:
            o.review_step({},'review','Indexed resource review',lambda:result)
            log.assert_called_once_with('UPDATE','Indexed resource review | attempted=1 | changed=0 | validation_deferred=1 | reasons=transport_timeout:1','WARNING')


    def test_declared_workbox_dependencies_acquired_once_without_publication(self):
        worker='https://apps.razer.com/sophie/service-worker.js';chunk='https://apps.razer.com/sophie/static/js/chunk.12345678.js';raw=b'self.fixture=2;'
        rev=hashlib.md5(raw,usedforsecurity=False).hexdigest()
        declaration=('self.precache([{"url":"static/js/chunk.12345678.js","revision":"'+rev+'"},{"url":"unverified.js","revision":null},{"url":"https://example.org/other.js","revision":"'+rev+'"}]);').encode()
        inv=self.indexed_fixture({worker:b'self.fixture=1;'});store=r.Store(self.storepath)
        ref=store.put({'bytes':len(declaration),'sha256':d.sha(declaration)},(declaration,));fetch=Mock(return_value=raw)
        result,refs=o.stage_declared_dependencies(store,inv,{worker:ref},fetch)
        self.assertEqual(result['changed_urls'],[chunk]);self.assertEqual(result['dependency_downloads'],1);fetch.assert_called_once();self.assertEqual(fetch.call_args.args[0],chunk)
        self.assertEqual(fetch.call_args.args[1],{'bytes':None,'sha256':None,'md5':rev});self.assertEqual(store.check(refs[chunk]).read_bytes(),raw)
        self.assertFalse(a.package_path(chunk).exists());self.assertFalse((self.control/'bundle_active.json').exists())
        result,refs=o.stage_declared_dependencies(store,inv,{worker:ref},fetch)
        self.assertEqual(result['changed_urls'],[]);self.assertEqual(result['outcomes'][chunk],'candidate_reused');fetch.assert_called_once()
        audit=o.dependency_preflight(store,inv,refs,time.monotonic()+5,root_urls=[worker]);self.assertFalse(audit[worker]['activation_ready']);self.assertTrue(audit[worker]['dynamic_runtime_unproven'])

    def test_bundle_partial_transfer_retains_original_and_reuses_archive(self):
        inv,url,old,new,old_url,new_url,body=self.bundle_fixture();store=r.Store(self.storepath)
        second=new_url.replace('87654321','98765432');other=inv.bodies[old_url]
        changed=json.loads(new);changed['resources'].append({'url':second,'size':len(other),'sha256':d.sha(other)});raw=r.encode(changed)
        # The two members must be different objects; the first download may
        # survive a failed transaction but no manifest pointer may switch.
        ref=store.put({'bytes':len(raw),'sha256':d.sha(raw)},(raw,));calls=[]
        def fail(u,*_):
            calls.append(u)
            if u==second:raise OSError('fixture unavailable')
            return body
        result=o.refresh_bundles(store,self.control,inv,True,{url:ref},fail)
        self.assertEqual(result['activated'],0);self.assertFalse((self.control/'bundle_active.json').exists());self.assertEqual(calls,[new_url,second]);self.assertEqual(a.package_path(url).read_bytes(),old)
        fetch=Mock(return_value=other)
        result=o.refresh_bundles(store,self.control,inv,True,{url:ref},fetch)
        self.assertEqual(result['activated'],1);fetch.assert_called_once();self.assertEqual(fetch.call_args.args[0],second)
        live=act.load_bundle(act.pointer(self.control/'bundle_active.json'),self.storepath)
        self.assertEqual(live[url][0].read_bytes(),raw);self.assertEqual(live[new_url][0].read_bytes(),body);self.assertEqual(live[second][0].read_bytes(),other)

    def test_bundle_loader_recovers_after_dependency_corruption(self):
        inv,url,old,new,old_url,new_url,body=self.bundle_fixture();store=r.Store(self.storepath)
        ref=store.put({'bytes':len(new),'sha256':d.sha(new)},(new,))
        self.assertEqual(o.refresh_bundles(store,self.control,inv,True,{url:ref},lambda *_:body)['activated'],1)
        gid=act.pointer(self.control/'bundle_active.json');loader=act.Loader(self.control,self.storepath,prefix=act.BUNDLE_PREFIX,loader=act.load_bundle)
        self.assertIn(new_url,loader.current());self.assertEqual(loader.gid,gid)
        store.check({'bytes':len(body),'sha256':d.sha(body)}).write_bytes(b'corrupt')
        with self.assertRaises(ValueError):act.load_bundle(gid,self.storepath)
        fresh=act.Loader(self.control,self.storepath,prefix=act.BUNDLE_PREFIX,loader=act.load_bundle)
        self.assertEqual(fresh.current(),{});self.assertIsNone(fresh.gid)

    def test_bundle_live_http_serves_members_and_rejects_private_requests(self):
        inv,url,old,new,old_url,new_url,body=self.bundle_fixture();store=r.Store(self.storepath)
        ref=store.put({'bytes':len(new),'sha256':d.sha(new)},(new,))
        self.assertEqual(o.refresh_bundles(store,self.control,inv,True,{url:ref},lambda *_:body)['activated'],1)
        loader=act.Loader(self.control,self.storepath,prefix=act.BUNDLE_PREFIX,loader=act.load_bundle);loader.current()
        from urllib.parse import urlsplit
        with patch.object(server,'ROOT',a.RESOURCE_ROOT),patch.object(server,'OVERLAY_ENABLED',True),patch.object(act,'BUNDLE_LOADER',loader):
            srv=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler);t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
            def req(u,**headers):
                c=http.client.HTTPConnection('127.0.0.1',srv.server_port,timeout=5);c.request('GET',urlsplit(u).path,headers={'Host':a.APP_HOST,**headers});response=c.getresponse();result=response.status,response.read();c.close();return result
            try:
                self.assertEqual(req(url),(200,new));self.assertEqual(req(new_url),(200,body));self.assertEqual(req(new_url,Range='bytes=0-2'),(206,body[:3]));self.assertEqual(req(new_url,Cookie='fixture'),(403,b''))
            finally:srv.shutdown();srv.server_close();t.join()


    def test_bundle_maintenance_integration_uses_conditional_and_dependency_store(self):
        import recovery
        inv,url,old,new,old_url,new_url,body=self.bundle_fixture();store=r.Store(self.storepath);tag='"'+'a'*32+'"';calls=[]
        def transport(u,expected,tmp,deadline,room,**kw):
            calls.append((u,kw.get('if_none_match'),expected.get('sha256')))
            if kw.get('if_none_match'):return 'not_modified',None
            payload=new if u==url else body if u==new_url else inv.bodies[u]
            tmp.write_bytes(payload);return 'recovered',{'bytes':len(payload),'sha256':d.sha(payload),'original_headers':{'ETag':tag}}
        with patch.object(recovery,'fetch',side_effect=transport):
            result=o.review_with_activation(store,self.control,True,inv)
            self.assertEqual(result['bundle_review']['activated'],1);self.assertEqual(result['declared_dependency_review']['dependency_downloads'],1);self.assertEqual(result['bundle_review']['dependency_downloads'],0)
            self.assertEqual(act.load_bundle(act.pointer(self.control/'bundle_active.json'),self.storepath)[new_url][0].read_bytes(),body)
            repeat=o.review_with_activation(store,self.control,True,inv)
            self.assertEqual(repeat['bundle_review']['activated'],0);self.assertEqual(repeat['declared_dependency_review']['dependency_downloads'],0)
        self.assertEqual(sum(c[0]==new_url for c in calls),1)
        self.assertEqual([c[1] for c in calls if c[0]==url],[None,tag])


    def workbox_fixture(self, *, strong=True, missing=False, changed_worker=False):
        base='https://apps.razer.com/sophie/';worker=base+'service-worker.js';html=base+'index.html'
        old_manifest=base+'precache-manifest.11111111.js';new_manifest=base+'precache-manifest.22222222.js'
        old_js=base+'static/js/fixture.11111111.js';new_js=base+'static/js/fixture.22222222.js'
        old_css=base+'static/css/fixture.11111111.css';new_css=base+'static/css/fixture.22222222.css'
        old_html=b'<html><link rel="stylesheet" href="static/css/fixture.11111111.css"><script src="static/js/fixture.11111111.js"></script></html>'
        new_html=b'<html><link rel="stylesheet" href="static/css/fixture.22222222.css"><script src="static/js/fixture.22222222.js"></script></html>'
        if missing:new_html=new_html.replace(b'22222222.js',b'33333333.js')
        before={html:old_html,old_js:b'window.fixture=1;',old_css:b'body{color:red}'}
        after={html:new_html,new_js:b'window.fixture=2;',new_css:b'body{color:blue}'}
        def manifest(members,with_sha=True):
            rows=[{'url':u,'revision':hashlib.md5(b,usedforsecurity=False).hexdigest(),**({'sha256':d.sha(b),'size':len(b)} if with_sha else {})} for u,b in members.items()]
            return ('self.__precacheManifest = (self.__precacheManifest || []).concat('+json.dumps(rows)+');').encode()
        def sw(m):return ('importScripts("'+m.rsplit('/',1)[-1]+'"); self.fixture=1;').encode()
        before[old_manifest]=manifest(before);before[worker]=sw(old_manifest)
        after[new_manifest]=manifest(after,strong);after[worker]=sw(new_manifest)+(b' self.changed=1;' if changed_worker else b'')
        inv=self.indexed_fixture(before);index=self.root/'package_integrity.json';index.write_bytes(r.encode(inv.index))
        import recovery
        for mod,key,value in ((a,'PACKAGE_INDEX',index),(act,'reserve',Mock()),(recovery,'ROOT',self.root/'recovery')):
            p=patch.object(mod,key,value);p.start();self.addCleanup(p.stop)
        store=r.Store(self.storepath);ref=store.put({'bytes':len(after[worker]),'sha256':d.sha(after[worker])},(after[worker],))
        return inv,store,worker,ref,before,after,new_manifest,html

    def test_workbox_group_activation_and_prior_revision_preservation(self):
        inv,store,worker,ref,before,after,manifest,html=self.workbox_fixture();fetch=Mock(side_effect=lambda u,*_:after[u])
        result=o.refresh_bundles(store,self.control,inv,True,{worker:ref},workbox_transport=fetch)
        self.assertEqual(result['activated'],1,result);self.assertEqual(fetch.call_count,4)
        gid=act.pointer(self.control/'bundle_active.json');live=act.load_bundle(gid,self.storepath)
        for u,b in after.items():self.assertEqual(live[u][0].read_bytes(),b)
        rev=hashlib.md5(after[html],usedforsecurity=False).hexdigest();alias=html+'?__WB_REVISION__='+rev
        self.assertEqual(live[alias][0].read_bytes(),after[html]);self.assertEqual(a.package_path(html).read_bytes(),before[html])
        self.assertEqual(o.refresh_bundles(store,self.control,inv,True,{worker:ref},workbox_transport=fetch)['attempted'],0);self.assertEqual(fetch.call_count,4)
        old_ref={'bytes':len(before[worker]),'sha256':d.sha(before[worker])}
        result=o.refresh_bundles(store,self.control,inv,True,{worker:old_ref},workbox_transport=fetch)
        self.assertEqual(result['activated'],1,result);self.assertEqual(fetch.call_count,4)
        reverted=act.load_bundle(act.pointer(self.control/'bundle_active.json'),self.storepath)
        self.assertEqual(reverted[html][0].read_bytes(),before[html]);self.assertEqual(reverted[alias][0].read_bytes(),after[html])
        self.assertEqual(act.load_bundle(gid,self.storepath)[html][0].read_bytes(),after[html])

    def test_workbox_missing_transitive_resource_never_activates(self):
        inv,store,worker,ref,before,after,manifest,html=self.workbox_fixture(missing=True);fetch=Mock(side_effect=lambda u,*_:after[u])
        result=o.refresh_bundles(store,self.control,inv,True,{worker:ref},workbox_transport=fetch)
        self.assertEqual(result['activated'],0);self.assertIn(worker,result['deferred']);self.assertFalse((self.control/'bundle_active.json').exists());self.assertEqual(a.package_path(html).read_bytes(),before[html])
        n=fetch.call_count;o.refresh_bundles(store,self.control,inv,True,{worker:ref},workbox_transport=fetch);self.assertEqual(fetch.call_count,n)

    def test_workbox_md5_only_changed_code_does_not_activate(self):
        inv,store,worker,ref,before,after,manifest,html=self.workbox_fixture(strong=False);fetch=Mock(side_effect=lambda u,*_:after[u])
        result=o.refresh_bundles(store,self.control,inv,True,{worker:ref},workbox_transport=fetch)
        self.assertEqual(result['activated'],0);self.assertIn(worker,result['deferred']);self.assertFalse((self.control/'bundle_active.json').exists())

    def test_workbox_modified_worker_runtime_rejected_before_transfer(self):
        inv,store,worker,ref,before,after,manifest,html=self.workbox_fixture(changed_worker=True);fetch=Mock()
        result=o.refresh_bundles(store,self.control,inv,True,{worker:ref},workbox_transport=fetch)
        self.assertEqual(result['activated'],0);self.assertIn(worker,result['deferred']);fetch.assert_not_called()

    def test_workbox_partial_transfer_resumes_and_opt_out(self):
        inv,store,worker,ref,before,after,manifest,html=self.workbox_fixture();calls=[]
        def fetch(u,*_):
            calls.append(u)
            if u.endswith('fixture.22222222.js') and calls.count(u)==1:raise OSError('fixture unavailable')
            return after[u]
        first=o.refresh_bundles(store,self.control,inv,True,{worker:ref},workbox_transport=fetch)
        self.assertEqual(first['activated'],0);self.assertFalse((self.control/'bundle_active.json').exists())
        second=o.refresh_bundles(store,self.control,inv,False,{worker:ref},workbox_transport=fetch)
        self.assertEqual(second['activated'],0);self.assertTrue((self.control/'bundle_staged.json').exists(),second);self.assertEqual(calls.count(manifest),1)
        third=o.refresh_bundles(store,self.control,inv,True,{worker:ref},workbox_transport=fetch)
        self.assertEqual(third['activated'],1,third);self.assertEqual(calls.count(manifest),1);self.assertEqual(calls.count(html),1)

    def test_workbox_http_routes_and_corrupt_generation_fallback(self):
        inv,store,worker,ref,before,after,manifest,html=self.workbox_fixture()
        result=o.refresh_bundles(store,self.control,inv,True,{worker:ref},workbox_transport=lambda u,*_:after[u]);self.assertEqual(result['activated'],1,result)
        self.assertEqual(set(result['changed_urls']),set(after))
        loader=act.Loader(self.control,self.storepath,prefix=act.BUNDLE_PREFIX,loader=act.load_bundle);loader.current()
        from urllib.parse import urlsplit
        with patch.object(server,'ROOT',a.RESOURCE_ROOT),patch.object(server,'OVERLAY_ENABLED',True),patch.object(act,'BUNDLE_LOADER',loader):
            srv=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler);thread=threading.Thread(target=srv.serve_forever,daemon=True);thread.start()
            def get(u,**headers):
                p=urlsplit(u);c=http.client.HTTPConnection('127.0.0.1',srv.server_port,timeout=5)
                try:
                    c.request('GET',p.path+('?' +p.query if p.query else ''),headers={'Host':a.APP_HOST,**headers});resp=c.getresponse();return resp.status,resp.read()
                finally:c.close()
            try:
                for u,b in after.items():self.assertEqual(get(u),(200,b))
                rev=hashlib.md5(after[html],usedforsecurity=False).hexdigest();self.assertEqual(get(html+'?__WB_REVISION__='+rev),(200,after[html]));self.assertEqual(get(html+'?__WB_REVISION__='+'0'*32),(404,b''));self.assertEqual(get(html,Cookie='fixture'),(403,b''))
                old_rev=hashlib.md5(before[html],usedforsecurity=False).hexdigest()
                self.assertEqual(get(html+'?__WB_REVISION__='+old_rev),(200,before[html]))
                chunk=next(u for u in after if '/static/js/' in u);self.assertEqual(get(chunk,Range='bytes=0-2'),(206,after[chunk][:3]))
                # A corrupted generation may not be selected by a fresh loader.
                store.check({'bytes':len(after[chunk]),'sha256':d.sha(after[chunk])}).write_bytes(b'corrupt')
                fresh=act.Loader(self.control,self.storepath,prefix=act.BUNDLE_PREFIX,loader=act.load_bundle);self.assertEqual(fresh.current(),{})
                self.assertIsNone(fresh.gid)
            finally:srv.shutdown();srv.server_close();thread.join()

    def test_workbox_manifest_rejects_executable_or_private_declarations(self):
        inv,store,worker,ref,before,after,manifest,html=self.workbox_fixture()
        with self.assertRaises(ValueError):act.workbox_declarations(worker,manifest,after[manifest]+b'alert(1);')
        with self.assertRaises(ValueError):act.workbox_declarations(worker,manifest,after[manifest].replace(b'/sophie/index.html',b'/sophie/account/index.html'))


JPEG_A='/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQFxQYGBcUFhYaHSUfGhsjHBYWICwgIyYnKSopGR8tMC0oMCUoKSj/2wBDAQcHBwoIChMKChMoGhYaKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCj/wAARCAAIAAgDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDgKKKK+eP2E//Z'

JPEG_B='/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQFxQYGBcUFhYaHSUfGhsjHBYWICwgIyYnKSopGR8tMC0oMCUoKSj/2wBDAQcHBwoIChMKChMoGhYaKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCj/wAARCAAIAAgDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwB9FFFfn5+XH//Z'

MP4_A='AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAAIZnJlZQAAAt9tZGF0AAACrQYF//+p3EXpvebZSLeWLNgg2SPu73gyNjQgLSBjb3JlIDE2NCByMzEwOCAzMWUxOWY5IC0gSC4yNjQvTVBFRy00IEFWQyBjb2RlYyAtIENvcHlsZWZ0IDIwMDMtMjAyMyAtIGh0dHA6Ly93d3cudmlkZW9sYW4ub3JnL3gyNjQuaHRtbCAtIG9wdGlvbnM6IGNhYmFjPTEgcmVmPTMgZGVibG9jaz0xOjA6MCBhbmFseXNlPTB4MzoweDExMyBtZT1oZXggc3VibWU9NyBwc3k9MSBwc3lfcmQ9MS4wMDowLjAwIG1peGVkX3JlZj0xIG1lX3JhbmdlPTE2IGNocm9tYV9tZT0xIHRyZWxsaXM9MSA4eDhkY3Q9MSBjcW09MCBkZWFkem9uZT0yMSwxMSBmYXN0X3Bza2lwPTEgY2hyb21hX3FwX29mZnNldD0tMiB0aHJlYWRzPTEgbG9va2FoZWFkX3RocmVhZHM9MSBzbGljZWRfdGhyZWFkcz0wIG5yPTAgZGVjaW1hdGU9MSBpbnRlcmxhY2VkPTAgYmx1cmF5X2NvbXBhdD0wIGNvbnN0cmFpbmVkX2ludHJhPTAgYmZyYW1lcz0zIGJfcHlyYW1pZD0yIGJfYWRhcHQ9MSBiX2JpYXM9MCBkaXJlY3Q9MSB3ZWlnaHRiPTEgb3Blbl9nb3A9MCB3ZWlnaHRwPTIga2V5aW50PTI1MCBrZXlpbnRfbWluPTIgc2NlbmVjdXQ9NDAgaW50cmFfcmVmcmVzaD0wIHJjX2xvb2thaGVhZD00MCByYz1jcmYgbWJ0cmVlPTEgY3JmPTIzLjAgcWNvbXA9MC42MCBxcG1pbj0wIHFwbWF4PTY5IHFwc3RlcD00IGlwX3JhdGlvPTEuNDAgYXE9MToxLjAwAIAAAAAWZYiEABT//uzafgU2PdfnxTQ3tZS2gQAAAAhBmiFsQS/+4AAAAzBtb292AAAAbG12aGQAAAAAAAAAAAAAAAAAAAPoAAAD6AABAAABAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAACW3RyYWsAAABcdGtoZAAAAAMAAAAAAAAAAAAAAAEAAAAAAAAD6AAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAEAAAABAAAAAAACRlZHRzAAAAHGVsc3QAAAAAAAAAAQAAA+gAAAAAAAEAAAAAAdNtZGlhAAAAIG1kaGQAAAAAAAAAAAAAAAAAAEAAAABAAFXEAAAAAAAtaGRscgAAAAAAAAAAdmlkZQAAAAAAAAAAAAAAAFZpZGVvSGFuZGxlcgAAAAF+bWluZgAAABR2bWhkAAAAAQAAAAAAAAAAAAAAJGRpbmYAAAAcZHJlZgAAAAAAAAABAAAADHVybCAAAAABAAABPnN0YmwAAAC+c3RzZAAAAAAAAAABAAAArmF2YzEAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAEAAQAEgAAABIAAAAAAAAAAEVTGF2YzYxLjE5LjEwMSBsaWJ4MjY0AAAAAAAAAAAAAAAY//8AAAA0YXZjQwFkAAr/4QAXZ2QACqzZXsBEAAADAAQAAAMAEDxIllgBAAZo6+PLIsD9+PgAAAAAEHBhc3AAAAABAAAAAQAAABRidHJ0AAAAAAAAFrgAAAAAAAAAGHN0dHMAAAAAAAAAAQAAAAIAACAAAAAAFHN0c3MAAAAAAAAAAQAAAAEAAAAcc3RzYwAAAAAAAAABAAAAAQAAAAIAAAABAAAAHHN0c3oAAAAAAAAAAAAAAAIAAALLAAAADAAAABRzdGNvAAAAAAAAAAEAAAAwAAAAYXVkdGEAAABZbWV0YQAAAAAAAAAhaGRscgAAAAAAAAAAbWRpcmFwcGwAAAAAAAAAAAAAAAAsaWxzdAAAACSpdG9vAAAAHGRhdGEAAAABAAAAAExhdmY2MS43LjEwMw=='

MP4_B='AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAAIZnJlZQAAAt9tZGF0AAACrQYF//+p3EXpvebZSLeWLNgg2SPu73gyNjQgLSBjb3JlIDE2NCByMzEwOCAzMWUxOWY5IC0gSC4yNjQvTVBFRy00IEFWQyBjb2RlYyAtIENvcHlsZWZ0IDIwMDMtMjAyMyAtIGh0dHA6Ly93d3cudmlkZW9sYW4ub3JnL3gyNjQuaHRtbCAtIG9wdGlvbnM6IGNhYmFjPTEgcmVmPTMgZGVibG9jaz0xOjA6MCBhbmFseXNlPTB4MzoweDExMyBtZT1oZXggc3VibWU9NyBwc3k9MSBwc3lfcmQ9MS4wMDowLjAwIG1peGVkX3JlZj0xIG1lX3JhbmdlPTE2IGNocm9tYV9tZT0xIHRyZWxsaXM9MSA4eDhkY3Q9MSBjcW09MCBkZWFkem9uZT0yMSwxMSBmYXN0X3Bza2lwPTEgY2hyb21hX3FwX29mZnNldD0tMiB0aHJlYWRzPTEgbG9va2FoZWFkX3RocmVhZHM9MSBzbGljZWRfdGhyZWFkcz0wIG5yPTAgZGVjaW1hdGU9MSBpbnRlcmxhY2VkPTAgYmx1cmF5X2NvbXBhdD0wIGNvbnN0cmFpbmVkX2ludHJhPTAgYmZyYW1lcz0zIGJfcHlyYW1pZD0yIGJfYWRhcHQ9MSBiX2JpYXM9MCBkaXJlY3Q9MSB3ZWlnaHRiPTEgb3Blbl9nb3A9MCB3ZWlnaHRwPTIga2V5aW50PTI1MCBrZXlpbnRfbWluPTIgc2NlbmVjdXQ9NDAgaW50cmFfcmVmcmVzaD0wIHJjX2xvb2thaGVhZD00MCByYz1jcmYgbWJ0cmVlPTEgY3JmPTIzLjAgcWNvbXA9MC42MCBxcG1pbj0wIHFwbWF4PTY5IHFwc3RlcD00IGlwX3JhdGlvPTEuNDAgYXE9MToxLjAwAIAAAAAWZYiEABT//uzafgU3DFb59dMhveABgQAAAAhBmiFsQS/+4AAAAzBtb292AAAAbG12aGQAAAAAAAAAAAAAAAAAAAPoAAAD6AABAAABAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAACW3RyYWsAAABcdGtoZAAAAAMAAAAAAAAAAAAAAAEAAAAAAAAD6AAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAEAAAABAAAAAAACRlZHRzAAAAHGVsc3QAAAAAAAAAAQAAA+gAAAAAAAEAAAAAAdNtZGlhAAAAIG1kaGQAAAAAAAAAAAAAAAAAAEAAAABAAFXEAAAAAAAtaGRscgAAAAAAAAAAdmlkZQAAAAAAAAAAAAAAAFZpZGVvSGFuZGxlcgAAAAF+bWluZgAAABR2bWhkAAAAAQAAAAAAAAAAAAAAJGRpbmYAAAAcZHJlZgAAAAAAAAABAAAADHVybCAAAAABAAABPnN0YmwAAAC+c3RzZAAAAAAAAAABAAAArmF2YzEAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAEAAQAEgAAABIAAAAAAAAAAEVTGF2YzYxLjE5LjEwMSBsaWJ4MjY0AAAAAAAAAAAAAAAY//8AAAA0YXZjQwFkAAr/4QAXZ2QACqzZXsBEAAADAAQAAAMAEDxIllgBAAZo6+PLIsD9+PgAAAAAEHBhc3AAAAABAAAAAQAAABRidHJ0AAAAAAAAFrgAAAAAAAAAGHN0dHMAAAAAAAAAAQAAAAIAACAAAAAAFHN0c3MAAAAAAAAAAQAAAAEAAAAcc3RzYwAAAAAAAAABAAAAAQAAAAIAAAABAAAAHHN0c3oAAAAAAAAAAAAAAAIAAALLAAAADAAAABRzdGNvAAAAAAAAAAEAAAAwAAAAYXVkdGEAAABZbWV0YQAAAAAAAAAhaGRscgAAAAAAAAAAbWRpcmFwcGwAAAAAAAAAAAAAAAAsaWxzdAAAACSpdG9vAAAAHGRhdGEAAAABAAAAAExhdmY2MS43LjEwMw=='
