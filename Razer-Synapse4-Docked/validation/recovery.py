"""Recovery functionality validation."""

import contextlib,hashlib,http.client,io,json,tempfile,threading,unittest
from validation import http_fixture
from pathlib import Path
from unittest.mock import patch,Mock
import server,external_tls,diagnostics,host_policy as h,recovery as r,discovery as d

# Separate test class, not inherited from RuntimeDiagnostics to avoid duplicating prior tests.
class Serving(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup); root=Path(self.temp.name)
        self.data=root/'Resources'; self.data.mkdir(); self.host='app-assets.razer.com'; self.target='/files/synapse/futureLauncher_v2.0.0.exe'; self.url='https://'+self.host+self.target; self.body=b'MZ0123456789'
        self.path=self.data/self.host/self.target.lstrip('/'); self.path.parent.mkdir(parents=True); self.path.write_bytes(self.body)
        for i in server.INDEXES: (self.data/i).write_text('{}')
        self.rec={'source':self.url,'bytes':len(self.body),'sha256':d.sha(self.body),'status':200}
        (self.data/'package_integrity.json').write_text(json.dumps({self.url:self.rec}))
        for obj,k,v in [(server,'ROOT',self.data),(server,'OVERLAY_ENABLED',False),(r,'ROOT',root/'recovery'),(server,'resolve_exact',h.exact),(server.compatibility,'candidates',h.recovery_candidates),(server.compatibility,'module_base',h.module_base),(diagnostics,'describe',h.recovery_describe),(h,'MODE','offline')]:
            q=patch.object(obj,k,v);q.start();self.addCleanup(q.stop)
        self.events=[];q=patch.object(diagnostics,'emit',side_effect=lambda event,**fields:self.events.append(dict(event=event,**fields)));q.start();self.addCleanup(q.stop)
        self.srv=http_fixture(h.RecoveryHandler);self.t=threading.Thread(target=self.srv.serve_forever,daemon=True);self.t.start();self.addCleanup(self.stop)
        self.cors={'Origin':'https://apps.razer.com','Access-Control-Request-Method':'GET','Access-Control-Request-Headers':'range,x-customer-header'}
    def stop(self): self.srv.shutdown(); self.srv.server_close(); self.t.join()
    def req(self,method='GET',query='',headers=None,path=None):
        c=http.client.HTTPConnection('127.0.0.1',self.srv.server_port,timeout=5)
        try:
            c.request(method,(path or self.target)+query,headers={'Host':self.host,**(headers or {})}); res=c.getresponse(); return res.status,dict(res.getheaders()),res.read()
        finally:c.close()
    def test_device_lighting_fallback_only_same_model_and_edition(self):
        original='https://apps.razer.com/synapse/products/170/mw/lighting-manifests/DeviceManifest_170_0.json'
        expected='https://apps.razer.com/synapse/lighting-engine/manifest/DeviceManifest_170_0.json'
        data=json.dumps(dict(vendorId=5426,productId=170,ledConfig={'x':1})).encode()
        path=self.data/'lighting.json';path.write_bytes(data)
        record={'sha256':d.sha(data),'bytes':len(data)}
        with patch.object(h,'indexed',return_value=(path,record,'package_integrity.json')):
            self.assertEqual(h.lighting_alias(original),(expected,'sha256',d.sha(data)))
            for other in (original+'?debug=1',original.replace('170','171'),original.replace('_0','_1')):
                self.assertIsNone(h.lighting_alias(other))
            path.write_bytes(b'{}')
            self.assertIsNone(h.lighting_alias(original))

    def test_verified_delivery_inventory(self):
        import time,usage
        with patch.dict(r.os.environ,{'MIRROR_CONTROL_DIR':self.temp.name}):
            self.assertEqual(self.req('HEAD')[0],200)
            self.assertEqual(self.req(path='/unknown.exe')[0],404)
            self.assertEqual(usage.rows(),[])
            self.assertEqual(self.req(query='?pindex=1',headers={'Range':'bytes=2-5'})[0],206)
            for _ in range(100):
                if usage.rows():break
                time.sleep(.01)
            self.assertEqual([row['source'] for row in usage.rows()],[self.url])
            self.assertEqual(self.req()[0],200)
            self.assertEqual(len(usage.rows()),1)
    def test_dynamic_preflight(self):
        self.assertNotIn(self.url,server.compatibility.RULES['modules'])
        code,head,b=self.req('OPTIONS','?pindex=1',self.cors); self.assertEqual(code,200);self.assertEqual(head['Access-Control-Allow-Origin'],'https://apps.razer.com');self.assertNotIn('Access-Control-Allow-Credentials',head)
    def test_segment_range(self):
        code,head,b=self.req(query='?pindex=1',headers={'Range':'bytes=2-5','Origin':'https://apps.razer.com'});self.assertEqual((code,b),(206,self.body[2:6])); self.assertEqual(head['Access-Control-Allow-Origin'],'https://apps.razer.com')
    def test_exact_head(self): self.assertEqual(self.req('HEAD')[0],200)
    def test_bad_query(self):
        for q in ('?pindex=01','?pindex=1&x=1','?pindex=-1','?arbitrary=42'): self.assertEqual(self.req(query=q)[0],404)
    def test_bad_origin(self): self.assertEqual(self.req('OPTIONS','?pindex=0',dict(self.cors,Origin='https://evil.invalid'))[0],403)
    def test_bad_headers(self): self.assertEqual(self.req('OPTIONS','?pindex=0',dict(self.cors,**{'Access-Control-Request-Headers':'authorization'}))[0],403)
    def test_privacy(self):
        with patch.object(h,'request_recovery') as recover:
            with patch.object(h,'MODE','automatic'):
                self.assertEqual(self.req(headers={'Cookie':'synthetic-private'})[0],403); self.assertEqual(self.req(query='?device_id=synthetic')[0],403);self.assertEqual(self.req('POST')[0],403)
            recover.assert_not_called()
    def test_corruption(self):
        self.path.write_bytes(b'bad');self.assertEqual(self.req('OPTIONS','?pindex=0',self.cors)[0],503);self.assertEqual(self.req(query='?pindex=0')[0],503)
    def test_offline_no_recovery(self):
        with patch.object(h,'request_recovery') as call:
            self.assertEqual(self.req(path='/files/unknown.exe')[0],404); call.assert_not_called()
    def test_miss_recovery(self):
        with patch.object(h,'MODE','automatic'),patch.object(h,'request_recovery',return_value=False) as call:
            self.assertEqual(self.req(path='/files/unknown.exe')[0],404);call.assert_called_once_with('https://app-assets.razer.com/files/unknown.exe')
    def test_unknown_query_not_forwarded(self):
        with patch.object(h,'MODE','automatic'),patch.object(h,'request_recovery',wraps=h.request_recovery) as call:
            self.assertEqual(self.req(query='?unknown=secret')[0],404);call.assert_not_called()
    def test_pending_response(self):
        with patch.object(h,'MODE','automatic'),patch.object(h,'request_recovery',return_value='pending'):
            code,headers,_=self.req(path='/files/unknown.exe'); self.assertEqual(code,503);self.assertEqual(headers['Retry-After'],'15')
            import time
            for _ in range(100):
                if self.events:break
                time.sleep(.01)
            self.assertEqual(self.events[-1]['category'],'recovery_pending')
    def test_model_survives_pending_to_served_commit_between_queries(self):
        import usage,sqlite3
        from contextlib import closing
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            url='https://apps.razer.com/synapse/products/101/mw/manifest.json'
            self.assertTrue(usage.record_pending(url,root))
            original=usage.connection
            with closing(original(root)) as db:
                self.assertEqual(db.execute('PRAGMA journal_mode=WAL').fetchone()[0],'wal')
            committed=[]
            def concurrent_reader(folder,*,readonly=False):
                db=original(folder,readonly=readonly)
                if readonly:
                    def commit_on_pending(sql):
                        if 'FROM pending' in sql and not committed:
                            committed.append(usage.record(dict(source=url,bytes=12,sha256='1'*64),root))
                    db.set_trace_callback(commit_on_pending)
                return db
            with patch.object(usage,'connection',side_effect=concurrent_reader):
                result=usage.requested_models(root=root)
            self.assertEqual(committed,[True])
            self.assertEqual(result,{'101'})
            self.assertEqual(usage.pending(root),[])

    def test_first_device_request_and_range_share_committed_bytes(self):
        from concurrent.futures import ThreadPoolExecutor
        import usage
        self.host='apps.razer.com'
        path='/synapse/products/101/mw/manifest.json'
        url='https://'+self.host+path
        body=b'{"deviceName":"Test fixture","productId":101,"version":"1.0.0"}'
        response=Mock(status=200)
        headers={'Content-Type':'application/json','Content-Length':str(len(body))}
        response.getheader.side_effect=headers.get
        upstream=Mock()
        upstream.getresponse.return_value=response
        started=threading.Event(); joined=threading.Event(); release=threading.Event()
        def chunks():
            yield body[:25]
            started.set()
            if not release.wait(4):raise TimeoutError()
            yield body[25:]
            yield b''
        response.read1.side_effect=chunks()
        with patch.dict(r.os.environ,{'MIRROR_CONTROL_DIR':self.temp.name,'MIRROR_RECOVERY_MODE':'bypass'}), \
             patch.object(h,'MODE','bypass'), patch.object(r,'MIN_FREE',0), \
             patch.object(r,'PinnedHTTPS',return_value=upstream) as origin:
            worker=r.TypedRecovery(r.ROOT,self.data)
            usage.record_sweep(True,'no_candidates')
            def in_process(source,timeout):
                return worker.get(source) in ('recovered','available')
            class ObservedJob(h.Future):
                waiting=threading.Barrier(2,action=joined.set,timeout=4)
                def result(self,timeout=None):
                    self.waiting.wait()
                    return super().result(timeout)
            with patch.object(h,'_worker_reply',side_effect=in_process) as bridge, \
                 patch.object(h,'Future',ObservedJob), ThreadPoolExecutor(2) as pool:
                first=pool.submit(self.req,path=path)
                try:
                    self.assertTrue(started.wait(4))
                    second=pool.submit(self.req,path=path,headers={'Range':'bytes=5-12'})
                    self.assertTrue(joined.wait(3))
                    self.assertIsNone(r.read_record(r.ROOT,url))
                    self.assertFalse(list((r.ROOT/'objects').iterdir()))
                    self.assertFalse(first.done() or second.done())
                finally:release.set()
                self.assertEqual(first.result()[::2],(200,body))
                self.assertEqual(second.result()[::2],(206,body[5:13]))
                self.assertEqual(r.read_record(r.ROOT,url)[1]['sha256'],d.sha(body))
                self.assertEqual(usage.requested_models(),{'101'})
                self.assertEqual(usage.sweep()['stop'],'scope_changed')
                self.assertEqual(self.req(path=path)[::2],(200,body))
                with patch.object(h,'MODE','offline'):
                    self.assertEqual(self.req(path=path)[::2],(200,body))
                self.assertEqual((bridge.call_count,origin.call_count),(1,1))

    def test_unix_ipc(self):
        root=r.ROOT;root.mkdir(); worker=Mock();worker.get.return_value='recovered';service=r.Service(str(root/'worker.sock'),r.Request);service.worker=worker
        t=threading.Thread(target=service.serve_forever,daemon=True);t.start()
        try:
            with patch.object(h,'MODE','automatic'):
                self.assertTrue(h.request_recovery(self.url));worker.get.assert_called_once_with(self.url)
        finally:service.shutdown();service.server_close();t.join()
    def test_recovered_delivery(self):
        url='https://'+self.host+'/files/new.exe';root=r.ROOT;(root/'records').mkdir(parents=True);(root/'objects').mkdir();(root/'objects'/self.rec['sha256']).write_bytes(self.body)
        r.record_path(root,url).write_text(json.dumps(dict(self.rec,source=url)))
        self.assertEqual(self.req(path='/files/new.exe',query='?pindex=0')[::2],(200,self.body));self.assertEqual(self.req('OPTIONS','?pindex=0',self.cors,path='/files/new.exe')[0],200)

class RecoveryMissCache(unittest.TestCase):
    def setUp(self):
        self.url='https://apps.razer.com/synapse/dashboard/missing-fixture.js'
        self.patches=[patch.object(h,'MODE','automatic'),patch.object(h,'RECOVERY_MISSES',{}),patch.object(h,'RECOVERY_INFLIGHT',set()),patch.object(h.socket,'socket')]
        for p in self.patches:p.start();self.addCleanup(p.stop)
        self.socket=h.socket.socket
        self.connection=self.socket.return_value.__enter__.return_value
    def test_definitive_miss_cache_and_expiry(self):
        self.connection.recv.return_value=b'ineligible\n'
        with patch.object(h.time,'monotonic',return_value=100) as clock:
            self.assertFalse(h.request_recovery(self.url));self.assertFalse(h.request_recovery(self.url));self.socket.assert_called_once()
            clock.return_value=399;self.assertFalse(h.request_recovery(self.url));self.socket.assert_called_once()
            clock.return_value=401;self.assertFalse(h.request_recovery(self.url));self.assertEqual(self.socket.call_count,2)
    def test_confirmed_upstream_miss_matches_worker_cooldown(self):
        self.connection.recv.return_value=b'upstream_404\n'
        with patch.object(h.time,'monotonic',return_value=100) as clock:
            self.assertFalse(h.request_recovery(self.url));clock.return_value=399
            self.assertFalse(h.request_recovery(self.url));self.socket.assert_called_once()
            clock.return_value=401;self.assertFalse(h.request_recovery(self.url));self.assertEqual(self.socket.call_count,2)
    def test_pending_and_transient_not_negative_cached(self):
        self.connection.recv.side_effect=[TimeoutError(),b'recovery_failed\n',b'recovered\n']
        self.assertEqual(h.request_recovery(self.url),'pending');self.assertFalse(h.request_recovery(self.url));self.assertTrue(h.request_recovery(self.url));self.assertEqual(self.socket.call_count,3)
        self.assertNotIn(self.url,h.RECOVERY_MISSES)
    def test_inflight_duplicate_and_private_rejected(self):
        h.RECOVERY_INFLIGHT.add(self.url);self.assertEqual(h.request_recovery(self.url),'pending')
        self.assertFalse(h.request_recovery(self.url+'?token=fixture'));self.socket.assert_not_called()
    def test_device_timeout_does_not_cancel_or_duplicate_recovery(self):
        base='https://apps.razer.com/synapse/products/101/mw/manifest.json'
        release=threading.Event()
        with patch.object(h,'DEVICE_WAIT',.1),patch.object(h,'DEVICE_QUEUE',1), \
             patch.object(h,'_worker_reply',side_effect=lambda *a:release.wait(3)) as call:
            try:
                self.assertEqual(h.request_recovery(base),'pending')
                job=h.DEVICE_FLIGHTS[base]
                self.assertEqual(h.request_recovery(base),'pending')
                self.assertEqual(h.request_recovery(base.replace('/101/','/102/')),'pending')
                self.assertIs(h.DEVICE_FLIGHTS[base],job)
            finally:release.set()
            self.assertTrue(job.result(timeout=2))
            call.assert_called_once()
            self.assertNotIn(base,h.DEVICE_FLIGHTS)

    def test_manifest_releases_only_undeclared_children_of_its_model(self):
        root='https://apps.razer.com/synapse/products/101/'
        children=[root+'ui/new.js',root+'ui/absent.js',root.replace('/101/','/102/')+'ui/new.js']
        self.connection.recv.side_effect=[b'ineligible',b'upstream_404',b'ineligible',b'recovered']
        with patch.object(h,'UNDECLARED',set()):
            for url in children:self.assertFalse(h.request_recovery(url))
            self.assertTrue(h.request_recovery(root+'mw/manifest.json'))
            self.assertEqual(set(h.RECOVERY_MISSES),set(children[1:]))
            self.assertEqual(h.UNDECLARED,{children[2]})

    def test_negative_cache_bounded(self):
        self.connection.recv.return_value=b'upstream_404\n'
        with patch.object(h,'RECOVERY_MISS_LIMIT',2):
            for n in range(3):self.assertFalse(h.request_recovery(self.url.replace('fixture',str(n))))
        self.assertEqual(len(h.RECOVERY_MISSES),2)

class Worker(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)/'recovery';self.data=Path(self.tmp.name)/'Resources';self.data.mkdir(); self.url=r.a.SIGNED_FLAGS_URL;self.body=b'fixture';self.calls=[]
        def fake(url,expected,tmp,deadline,room):
            self.calls.append(url);tmp.write_bytes(self.body);return 'recovered',{'source':url,'status':200,'bytes':len(self.body),'sha256':d.sha(self.body),'content_type':'application/jose'}
        self.worker=r.Recovery(self.root,self.data,fake)
        q=patch.object(r,'MIN_FREE',0);q.start();self.addCleanup(q.stop)
    def test_manifest_priority_only_within_approved_candidates(self):
        root='https://apps.razer.com/synapse/products/101/'
        parent=root+'mw/manifest.json';child=root+'ui/manifest.json'
        other=child.replace('/101/','/100/')
        self.body=json.dumps({'dependencies':[{'url':u} for u in (child,other)]}).encode()
        with patch.dict(r.os.environ,{'MIRROR_CONTROL_DIR':self.tmp.name}):
            self.assertEqual(self.worker.get(parent),'recovered')
            self.worker.catalog.refresh()
            self.assertIn(child,self.worker.catalog.dependencies[parent])
            self.assertEqual(r.next_candidate(self.worker,[other,child],''),child)
            self.assertEqual(r.next_candidate(self.worker,[other],''),other)
            self.assertEqual(self.calls,[parent])

    def test_recovery_and_dedup(self):
        self.assertEqual(self.worker.get(self.url),'recovered'); self.assertEqual(self.worker.get(self.url),'available');self.assertEqual(self.calls,[self.url]);self.assertEqual(r.read_record(self.root,self.url)[0].read_bytes(),self.body)
    def test_undeclared_and_private_denied(self):
        for u in ('https://apps.razer.com/synapse/dashboard/unknown-secret.js','https://apps.razer.com/synapse/dashboard/x.js?secret=1','https://example.com/a.js','https://apps.razer.com/../x.js','https://apps.razer.com/account/x.js','https://apps.razer.com/synapse//x.js'):
            self.assertEqual(self.worker.get(u),'ineligible')
        self.assertEqual(self.calls,[])
    def test_declared_binary_pin(self):
        u='https://app-assets.razer.com/files/synapse/wLauncher_v1.0.5.0.exe';self.assertEqual(self.worker.get(u),'recovery_failed');self.assertIsNone(r.read_record(self.root,u))
    def test_budget(self):
        with patch.object(r,'MAX_STORE',0):self.assertEqual(self.worker.get(self.url),'budget')
        self.assertEqual(self.calls,[])
    def test_cooldown(self):
        self.worker.transport=lambda *a:('upstream_404',None);self.assertEqual(self.worker.get(self.url),'upstream_404');self.assertEqual(self.worker.get(self.url),'cooldown')
    def test_corrupt_recovered(self):
        self.assertEqual(self.worker.get(self.url),'recovered');r.read_record(self.root,self.url)[0].write_bytes(b'bad');self.assertEqual(self.worker.get(self.url),'integrity_failed')
    def test_graph_new_dependency(self):
        url='https://apps.razer.com/synapse/dashboard/service-worker.js';child='https://apps.razer.com/synapse/dashboard/future.js';body=b'importScripts("future.js");';p=self.data/'apps.razer.com';p.mkdir();(p/(d.sha(url.encode())+'.resource')).write_bytes(body);(self.data/'package_integrity.json').write_text(json.dumps({url:{'source':url,'bytes':len(body),'sha256':d.sha(body)}}))
        self.assertEqual(self.worker.get(child),'recovered');self.assertEqual(self.calls,[child])
    def test_indexed_not_refetched(self):
        (self.data/'package_integrity.json').write_text(json.dumps({self.url:{'source':self.url,'bytes':len(self.body),'sha256':d.sha(self.body)}}));self.assertEqual(self.worker.get(self.url),'already_indexed');self.assertEqual(self.calls,[])
    def test_binary_without_digest_rejected(self):
        c=Mock();res=Mock(status=200);res.getheader.side_effect=lambda k,default=None:{'Content-Type':'application/octet-stream','Content-Length':'7'}.get(k,default);c.getresponse.return_value=res
        with patch.object(r,'PinnedHTTPS',return_value=c):
            with self.assertRaises(ValueError):r.fetch('https://app-assets.razer.com/files/new.exe',{'bytes':None,'sha256':None,'md5':None},self.root/'tmp',1e12,1000)
        res.read1.assert_not_called()
    def test_redirect_not_followed(self):
        c=Mock();c.getresponse.return_value=Mock(status=302)
        with patch.object(r,'PinnedHTTPS',return_value=c):self.assertEqual(r.fetch(self.url,{},self.root/'tmp',1e12,1000),('upstream_302',None))
        self.assertEqual(c.request.call_count,1)
    def test_missing_recovered_object_no_replacement(self):
        self.assertEqual(self.worker.get(self.url),'recovered');r.read_record(self.root,self.url)[0].unlink();self.assertEqual(self.worker.get(self.url),'integrity_failed');self.assertEqual(len(self.calls),1)
    def test_successful_original_jws_transport(self):
        import base64
        body=b'.'.join(base64.urlsafe_b64encode(x).rstrip(b'=') for x in (b'{"alg":"RS256"}',b'{"feature":true}',b'fixture-signature'))
        c=Mock();res=Mock(status=200);res.getheader.side_effect=lambda k,default=None:{'Content-Type':'application/jose','Content-Length':str(len(body))}.get(k,default);res.read1.side_effect=[body,b''];c.getresponse.return_value=res
        with patch.object(r,'PinnedHTTPS',return_value=c):
            status,rec=r.fetch(self.url,{'bytes':None,'sha256':None,'md5':None},self.root/'tmp',1e12,1000)
        self.assertEqual(status,'recovered');self.assertEqual(rec['sha256'],d.sha(body));self.assertEqual(rec['verification'],'vendor_tls_observation');self.assertEqual((self.root/'tmp').read_bytes(),body)
        self.assertEqual(c.request.call_args.args,('GET','/ff/appengine-prod-flags.jws'))
        self.assertNotIn('Cookie',c.request.call_args.kwargs['headers'])
    def media_fixture(self,url,body,media,expected=None,vendor=None):
        c=Mock();res=Mock(status=200);headers={'Content-Type':media,'Content-Length':str(len(body))}
        if vendor: headers['x-amz-meta-sha256']=vendor
        res.getheader.side_effect=lambda k,default=None:headers.get(k,default);res.read1.side_effect=[body,b''];c.getresponse.return_value=res
        with patch.object(r,'PinnedHTTPS',return_value=c):
            return r.fetch(url,expected or {'bytes':None,'sha256':None,'md5':None},self.root/'tmp',1e12,100000)
    def wave_fixture(self):
        import wave
        stream=io.BytesIO()
        with wave.open(stream,'wb') as w:
            w.setnchannels(1);w.setsampwidth(2);w.setframerate(44100);w.writeframes(b'\x00\x01'*8)
        return stream.getvalue()
    def test_generic_wav_verified_and_original_mime_retained(self):
        u='https://apps.razer.com/sophie/static/media/fixture.wav';body=self.wave_fixture()
        for mime in ('application/octet-stream','binary/octet-stream'):
            with self.subTest(mime=mime):
                status,rec=self.media_fixture(u,body,mime)
                self.assertEqual(status,'recovered');self.assertEqual(rec['content_type'],'audio/wav');self.assertEqual(rec['original_headers']['Content-Type'],mime);self.assertEqual(rec['sha256'],d.sha(body));self.assertEqual((self.root/'tmp').read_bytes(),body)
    def test_generic_wav_rejects_html_truncation_and_false_signature(self):
        u='https://apps.razer.com/sophie/static/media/fixture.wav';body=self.wave_fixture()
        for bad in (b'<html>error</html>',body[:-2],b'RIFF'+b'\x04\x00\x00\x00WAVE'):
            with self.subTest(body=bad),self.assertRaisesRegex(ValueError,'payload format'):
                self.media_fixture(u,bad,'application/octet-stream')
    def test_generic_wav_does_not_relax_historical_or_vendor_digest(self):
        u='https://apps.razer.com/sophie/static/media/fixture.wav';body=self.wave_fixture()
        for expected,vendor in (({'bytes':len(body),'sha256':'0'*64,'md5':None},None),({'bytes':None,'sha256':None,'md5':'0'*32},None),(None,'0'*64)):
            with self.subTest(expected=expected,vendor=vendor),self.assertRaisesRegex(ValueError,'integrity'):
                self.media_fixture(u,body,'application/octet-stream',expected,vendor)
    def test_generic_ico_preserves_bytes_and_typed_media(self):
        import base64,struct
        png=base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAACklEQVR4nGNgAAIAAAUAAarVyFEAAAAASUVORK5CYII=')
        body=struct.pack('<HHHBBBBHHII',0,1,1,1,1,0,0,1,32,len(png),22)+png
        u='https://apps.razer.com/app-launcher/favicon.ico'
        status,rec=self.media_fixture(u,body,'application/octet-stream')
        self.assertEqual(status,'recovered');self.assertEqual(rec['sha256'],d.sha(body));self.assertTrue(h.media_ok(u,rec));self.assertEqual(rec['original_headers']['Content-Type'],'application/octet-stream')
        with self.assertRaisesRegex(ValueError,'payload format'):self.media_fixture(u,body[:-1],'application/octet-stream')
    def test_fallback_never_accepts_html_header_or_generic_scripts(self):
        for url,body,media in (('https://apps.razer.com/sophie/static/media/fixture.wav',self.wave_fixture(),'text/html'),('https://apps.razer.com/app-launcher/service-worker.js',b'self.fixture=1;','application/octet-stream'),('https://apps.razer.com/app-launcher/manifest.json',b'{"name":"fixture"}','application/octet-stream')):
            with self.subTest(url=url),self.assertRaisesRegex(ValueError,'asset MIME'):self.media_fixture(url,body,media)
    def test_historical_app_shell_responses_are_not_assets(self):
        # Synthetic fallback shell: each exact historical URL must reject HTML,
        # not reinterpret the file or reset the prior recovery history.
        body=b'<!doctype html><html><head><title>Fixture shell</title></head><body></body></html>'
        for path in ('/app-launcher/favicon.ico','/app-launcher/manifest.json',
                     '/app-launcher/service-worker.js','/app-launcher/static/js/2.77df43ea.chunk.js',
                     '/app-launcher/static/js/main.aefccdf3.chunk.js','/sophie-lite/installer-manifest.json'):
            with self.subTest(path=path),self.assertRaises(r.MIMEFailure) as cm:
                self.media_fixture('https://apps.razer.com'+path,body,'text/html')
            self.assertEqual(cm.exception.diagnostic['payload'],'html')
            self.assertEqual(r.error_kind(cm.exception),'mime_mismatch')
    def test_jws_known_mime_byte_preservation_and_empty_rejection(self):
        import base64
        body=b'.'.join(base64.urlsafe_b64encode(x).rstrip(b'=') for x in (b'{"alg":"EdDSA"}',b'{"feature":true}',b'fixture-signature'))
        for mime in ('application/jose','application/octet-stream','text/plain'):
            with self.subTest(mime=mime):
                status,rec=self.media_fixture(self.url,body,mime)
                self.assertEqual(status,'recovered')
                self.assertEqual(rec['sha256'],d.sha(body))
                self.assertEqual((self.root/'tmp').read_bytes(),body)
                self.assertTrue(h.media_ok(self.url,rec))
                with self.assertRaises(ValueError): self.media_fixture(self.url,b'',mime)
    def test_mime_rejection_diagnostic_does_not_log_raw_header_or_body(self):
        url='https://apps.razer.com/sophie/static/media/fixture.wav'
        with self.assertRaises(r.MIMEFailure) as cm:self.media_fixture(url,b'<html>private body</html>','text/html; secret=hidden')
        self.assertEqual(cm.exception.diagnostic['received'],'text/html');self.assertEqual(cm.exception.diagnostic['payload'],'html');self.assertIn('audio/wav',cm.exception.diagnostic['expected'])
        with self.assertRaises(r.MIMEFailure) as cm:self.media_fixture(url,b'private body','application/x-private-value')
        self.assertEqual(cm.exception.diagnostic['received'],'other');self.assertEqual(cm.exception.diagnostic['payload'],'unknown')
        self.assertEqual(r.error_kind(cm.exception),'mime_mismatch')
    def test_visual_png_transport_scope_mime_and_digest(self):
        import struct,zlib
        def chunk(tag,body):return struct.pack('>I',len(body))+tag+body+struct.pack('>I',zlib.crc32(tag+body))
        body=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',1,1,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0\x01\x02\x03'))+chunk(b'IEND',b'')
        url='https://'+r.a.CDN+'/Synapse/logo.png';expected={'bytes':None,'sha256':None,'md5':None}
        def fetch(payload,media,vendor,url=url):
            c=Mock();res=Mock(status=200);headers={'Content-Type':media,'Content-Length':str(len(payload)),'x-amz-meta-sha256':vendor};res.getheader.side_effect=lambda k,default=None:headers.get(k,default);res.read1.side_effect=[payload,b''];c.getresponse.return_value=res
            with patch.object(r,'PinnedHTTPS',return_value=c):return r.fetch(url,expected,self.root/'tmp',1e12,100000,visual_png=True)
        status,rec=fetch(body,'application/octet-stream',d.sha(body));self.assertEqual(status,'recovered');self.assertEqual(rec['content_type'],'image/png');self.assertEqual(rec['sha256'],d.sha(body))
        with self.assertRaisesRegex(ValueError,'integrity'):fetch(body,'image/png','0'*64)
        bad=b'<html>not an image</html>'
        with self.assertRaisesRegex(ValueError,'PNG'):fetch(bad,'application/octet-stream',d.sha(bad))
        with self.assertRaisesRegex(ValueError,'scope'):fetch(body,'image/png',d.sha(body),url+'?v=1')
    def test_review_verified_original_can_skip_new_format_gate(self):
        # Historical SVG was accepted before the stricter independent validator.
        # Exact local SHA-256 identity is a reuse, not activation of a new file.
        url='https://apps.razer.com/sophie/static/media/fixture.svg'
        old=b'<svg xmlns="http://www.w3.org/2000/svg"><script>red</script></svg>'
        new=old.replace(b'red',b'tan');reference={'bytes':len(old),'sha256':d.sha(old)}
        def run(body,ref=None):
            expected={'bytes':None,'sha256':None,'md5':None};c=Mock();res=Mock(status=200)
            headers={'Content-Type':'image/svg+xml','Content-Length':str(len(body)),'x-amz-meta-sha256':d.sha(body)}
            res.getheader.side_effect=lambda k,default=None:headers.get(k,default);res.read1.side_effect=[body,b''];c.getresponse.return_value=res
            with patch.object(r,'PinnedHTTPS',return_value=c):return r.fetch(url,expected,self.root/'tmp',1e12,100000,asset_review=True,verified_reference=ref)
        with self.assertRaisesRegex(ValueError,'SVG active'):run(old)
        status,record=run(old,reference);self.assertEqual(status,'recovered');self.assertEqual(record['sha256'],reference['sha256'])
        with self.assertRaisesRegex(ValueError,'SVG active'):run(new,reference)
        with self.assertRaisesRegex(ValueError,'review reference'):run(old,{'bytes':len(old),'sha256':'bad'})

    def test_api_review_transport_uses_fixed_query_and_validates_body(self):
        url=r.a.RELEASE_NOTES_API;body=b'{"title":"fixture","firstPost":"fixture"}'
        expected={'bytes':None,'sha256':None,'md5':None};c=Mock();res=Mock(status=200)
        headers={'Content-Type':'application/octet-stream','Content-Length':str(len(body)),'x-amz-meta-sha256':d.sha(body)}
        res.getheader.side_effect=lambda k,default=None:headers.get(k,default);res.read1.side_effect=[body,b''];c.getresponse.return_value=res
        with patch.object(r,'PinnedHTTPS',return_value=c):
            status,rec=r.fetch(url,expected,self.root/'tmp',1e12,100000,api_review=True)
            self.assertEqual(status,'recovered');self.assertEqual(rec['content_type'],'application/json');self.assertEqual(rec['sha256'],d.sha(body))
            self.assertEqual(c.request.call_args.args[:2],('GET','/api/release-notes?app=synapse&os=windows'))
            with self.assertRaisesRegex(ValueError,'scope'):r.fetch(url+'&token=private',expected,self.root/'tmp',1e12,100000,api_review=True)
    def test_conditional_304_only_for_verified_review_transport(self):
        url='https://'+r.a.CDN+'/Synapse/logo.png';tag='"'+'a'*32+'"';c=Mock();res=Mock(status=304);res.getheader.side_effect=lambda k,default=None:{'ETag':tag}.get(k,default);c.getresponse.return_value=res
        with patch.object(r,'PinnedHTTPS',return_value=c):
            self.assertEqual(r.fetch(url,{},self.root/'tmp',1e12,1000,visual_png=True,if_none_match=tag),('not_modified',None));res.read1.assert_not_called();self.assertEqual(c.request.call_args.kwargs['headers']['If-None-Match'],tag)
            self.assertEqual(r.fetch(url,{},self.root/'tmp',1e12,1000,visual_png=True),('upstream_304',None))
            with self.assertRaises(ValueError):r.fetch(url,{},self.root/'tmp',1e12,1000,if_none_match=tag)
            with self.assertRaises(ValueError):r.fetch(url,{},self.root/'tmp',1e12,1000,visual_png=True,if_none_match='W/'+tag)
            res.getheader.side_effect=lambda k,default=None:{'ETag':'"'+'b'*32+'"'}.get(k,default)
            with self.assertRaises(ValueError):r.fetch(url,{},self.root/'tmp',1e12,1000,visual_png=True,if_none_match=tag)

    def test_private_dns(self):
        with patch.object(r.socket,'getaddrinfo',return_value=[(None,None,None,None,('127.0.0.1',443))]),patch.object(r.socket,'create_connection') as call:
            with self.assertRaises(OSError):r.PinnedHTTPS('apps.razer.com').connect()
            call.assert_not_called()

class RecoveryCache(unittest.TestCase):
    def test_recent_maintenance_miss_skips_worker_contact(self):
        u=next(iter(r.a.OBSERVED_DEVICE_RESOURCES))
        with patch.object(h,'MODE','automatic'),patch.object(r.a,'maintenance_miss',return_value=404),patch.object(h.socket,'socket') as s:
            self.assertFalse(h.request_recovery(u));s.assert_not_called()
    def test_worker_recent_miss_does_not_spend_budget_or_fetch(self):
        u=next(iter(r.a.OBSERVED_DEVICE_RESOURCES))
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); transport=Mock();w=r.Recovery(root/'recovery',root/'Resources',transport)
            with patch.object(r.a,'maintenance_miss',return_value=404):
                self.assertEqual(w.get(u),'upstream_404');transport.assert_not_called();self.assertEqual(w.attempts,[])
                self.assertEqual(w.get('https://apps.razer.com/account/private.js'),'ineligible')

class _BackgroundRecovery(unittest.TestCase):
    """Stable upgrade-suite identifier; tests maintenance-only proactive recovery."""
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.worker=Mock(); self.worker.root=self.root; self.worker.last=100; self.worker.cooldown={}
        self.catalog=Mock(); self.worker.catalog=self.catalog; self.catalog.root=self.root; self.catalog.indexed=set()
        self.a='https://apps.razer.com/sophie/a.js'; self.b='https://apps.razer.com/sophie/b.js'
        self.catalog.rows={u:{'bytes':None,'sha256':None,'md5':None} for u in (self.a,self.b)}
        self.catalog.eligible.side_effect=self.catalog.rows.get; self.worker.get.return_value='upstream_404'
        p=patch.object(r.time,'monotonic',return_value=101); p.start(); self.addCleanup(p.stop)
        p=patch.object(r,'MAINTENANCE_LIMIT',60);p.start();self.addCleanup(p.stop)
        # Existing cycle tests exercise ordinary retry semantics.
        p=patch.object(r.usage,'sweep',return_value={'complete':True,'stop':'no_candidates'});p.start();self.addCleanup(p.stop)
        p=patch.object(r.usage,'read_settings',return_value={'scope':'full','acquisition':'automatic'});p.start();self.addCleanup(p.stop)
    def test_fair_persistent_retry(self):
        self.assertEqual(r.maintenance_candidate(self.worker,1000),'upstream_404'); self.assertEqual(r.maintenance_candidate(self.worker,1001),'upstream_404')
        self.assertIsNone(r.maintenance_candidate(self.worker,1002)); self.assertEqual([x.args[0] for x in self.worker.get.call_args_list],[self.a,self.b])
        self.assertEqual(r.maintenance_candidate(self.worker,1000+r.RETRY_SECONDS),'upstream_404'); self.assertEqual(self.worker.get.call_args.args,(self.a,))
    def test_new_declaration_reeligible(self):
        r.maintenance_candidate(self.worker,1000); r.maintenance_candidate(self.worker,1001)
        self.catalog.rows[self.a]['md5']='a'*32; self.assertEqual(r.maintenance_candidate(self.worker,1002),'upstream_404'); self.assertEqual(self.worker.get.call_args.args,(self.a,))
    def test_indexed_or_conflicting_not_selected(self):
        self.catalog.indexed={self.a}; self.catalog.eligible.side_effect=lambda u:None
        self.assertIsNone(r.maintenance_candidate(self.worker,1000)); self.worker.get.assert_not_called()
    def test_budget_does_not_mark_as_attempted(self):
        self.worker.get.return_value='budget'; r.maintenance_candidate(self.worker,1000)
        state=json.loads((self.root/r.RETRY_STATE).read_bytes()); self.assertEqual(state['attempted'],{})
    def test_idle_service_never_recovers(self):
        self.assertIs(r.Service.service_actions,r.socketserver.BaseServer.service_actions)
        with patch.object(r,'maintenance_candidate') as step:
            for _ in range(10): r.Service.service_actions(Mock())
            step.assert_not_called()
    def test_only_running_online_cycle(self):
        from types import SimpleNamespace
        service=SimpleNamespace(worker=self.worker)
        path=self.root/'maintenance_status.json'
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'automatic','MIRROR_CONTROL_DIR':str(self.root)}):
            path.write_text('{"state":"idle"}')
            self.assertEqual(r.Service.maintenance_step(service),'maintenance_inactive')
            path.write_text('{"state":"running","current":{"started":"cycle-1"}}')
            self.assertEqual(r.Service.maintenance_step(service),'upstream_404')
            self.assertEqual(r.Service.maintenance_step(service),'upstream_404')
            self.catalog.rows[self.a]['md5']='a'*32
            self.assertEqual(r.Service.maintenance_step(service),'no_candidates')
            self.assertEqual(self.worker.get.call_count,2)
            path.write_text('{"state":"running","current":{"started":"cycle-2"}}')
            self.assertEqual(r.Service.maintenance_step(service),'upstream_404')
            with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'offline'}):
                self.assertEqual(r.Service.maintenance_step(service),'maintenance_inactive')
            self.assertEqual(self.worker.get.call_count,3)
    def test_worker_cycle_limit(self):
        from types import SimpleNamespace
        service=SimpleNamespace(worker=self.worker)
        (self.root/'maintenance_status.json').write_text('{"state":"running","current":{"started":"cycle"}}')
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'automatic','MIRROR_CONTROL_DIR':str(self.root)}),patch.object(r,'MAINTENANCE_LIMIT',1):
            self.assertEqual(r.Service.maintenance_step(service),'upstream_404')
            self.assertEqual(r.Service.maintenance_step(service),'maintenance_limit')
            self.worker.get.assert_called_once_with(self.a,maintenance=True)
    def test_old_ledger_reused(self):
        key=hashlib.sha256(r.refresh.encode([self.a,self.catalog.eligible(self.a)])).hexdigest()
        (self.root/r.RETRY_STATE).write_text(json.dumps({'schema':1,'cursor':self.a,'attempted':{key:999}}))
        self.assertEqual(r.maintenance_candidate(self.worker,1000),'upstream_404')
        self.worker.get.assert_called_once_with(self.b,maintenance=True)
        self.assertEqual(json.loads((self.root/r.RETRY_STATE).read_text())['attempted'][key],999)
    def test_pass_stops_at_budget_and_no_candidates(self):
        for terminal in ('budget','no_candidates','maintenance_limit'):
            req=Mock(side_effect=['recovered','upstream_404',terminal])
            with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'automatic'}),patch.object(r,'message') as log:
                self.assertEqual(r.maintenance_pass(self.root,req),0)
                self.assertEqual(req.call_count,3); self.assertIn('attempted=2 | recovered=1',log.call_args.args[1])
    def test_empty_recovery_summary_is_single_line(self):
        req=Mock(return_value='no_candidates')
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'automatic'}),patch.object(r,'message') as log:
            self.assertEqual(r.maintenance_pass(self.root,req),0)
            req.assert_called_once();log.assert_called_once_with('RECOVERY','No eligible resources')
    def test_proactive_progress_and_final_summary(self):
        req=Mock(return_value='recovered')
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'automatic'}),patch.object(r,'message') as log:
            self.assertEqual(r.maintenance_pass(self.root,req),0)
            texts=[call.args[1] for call in log.call_args_list]
            self.assertEqual(len(texts),4)
            self.assertIn('attempted=15 | recovered=15',texts[0])
            self.assertIn('attempted=45 | recovered=45',texts[2])
            self.assertIn('attempted=60 | recovered=60',texts[-1])
    def test_timed_progress_resets_attempt_checkpoint(self):
        clock=[0]
        def step(_):clock[0]+=3;return 'recovered'
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'automatic'}),patch.object(r,'message') as log,patch.object(r.time,'monotonic',side_effect=lambda:clock[0]),patch.object(r,'MAINTENANCE_WINDOW',1000):
            self.assertEqual(r.maintenance_pass(self.root,step),0)
        texts=[x.args[1] for x in log.call_args_list]
        self.assertEqual(len(texts),6)
        self.assertTrue(all(f'attempted={i} |' in line for i,line in zip(range(10,60,10),texts)))
        self.assertIn('attempted=60 | recovered=60',texts[-1])

    def test_proactive_success_compacted_but_client_and_failure_visible(self):
        worker=r.TypedRecovery(self.root,self.root)
        with patch.object(r.Recovery,'get',return_value='recovered'),patch.object(r,'report_record') as log:
            worker.get(self.a,maintenance=True);log.assert_not_called()
            worker.get(self.a);log.assert_called_once()
        with patch.object(r.Recovery,'get',return_value='recovery_failed'),patch.object(r,'report_record') as log:
            worker.get(self.a,maintenance=True);log.assert_called_once()
            self.assertEqual(log.call_args.args[1]['result'],'recovery_failed')
    def test_reused_object_count_still_counts_new_recovery_record(self):
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'automatic'}),patch.object(r,'message') as log:
            self.assertEqual(r.maintenance_pass(self.root,Mock(side_effect=['recovered','recovered_reused_object','no_candidates'])),0)
            self.assertIn('attempted=2 | recovered=2',log.call_args.args[1]);self.assertIn('"recovered_reused_object":1',log.call_args.args[1])

    def test_pass_offline_and_unavailable(self):
        req=Mock(side_effect=OSError('unavailable'))
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'offline'}):
            self.assertEqual(r.maintenance_pass(self.root,req),0);req.assert_not_called()
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'discovery'}),patch.object(r,'message'):
            self.assertEqual(r.maintenance_pass(self.root,req),75);req.assert_called_once()
    def test_pass_bounded(self):
        req=Mock(return_value='recovery_failed')
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'automatic'}),patch.object(r,'message'):
            self.assertEqual(r.maintenance_pass(self.root,req),0);self.assertEqual(req.call_count,r.MAINTENANCE_LIMIT)
    def test_socket_client_and_maintenance_share_worker(self):
        import socket
        path=self.root/'maintenance_status.json';path.write_text('{"state":"running","current":{"started":"fixture"}}')
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'automatic','MIRROR_CONTROL_DIR':str(self.root)}):
            with r.Service(str(self.root/'worker.sock'),r.Request) as service:
                service.worker=self.worker
                thread=threading.Thread(target=service.serve_forever);thread.start()
                try:
                    self.assertEqual(r.request_maintenance_step(self.root),'upstream_404')
                    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                        conn.connect(str(self.root/'worker.sock'));conn.sendall((self.b+'\n').encode());self.assertEqual(conn.recv(128),b'upstream_404\n')
                    self.assertEqual([c.args[0] for c in self.worker.get.call_args_list],[self.a,self.b])
                finally: service.shutdown();thread.join()
    def test_read_only_legacy_audit_does_not_create_lock(self):
        import integrity
        self.assertEqual(integrity.audit_recovery(self.root)['counts']['verified'],0)
        self.assertFalse((self.root/r.COMMIT_LOCK).exists())
        with r.commit_guard(self.root,writing=True): pass
        self.assertTrue((self.root/r.COMMIT_LOCK).is_file())
        self.assertEqual(integrity.audit_recovery(self.root)['counts']['verified'],0)

class RequestedInventory(unittest.TestCase):
    def setUp(self):
        import usage
        self.usage=usage
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.first='https://apps.razer.com/synapse/products/170/mw/manifest.json'
        self.second='https://apps.razer.com/sophie/manifest.json'
        self.rec={'source':self.first,'bytes':3,'sha256':d.sha(b'abc')}
        p=patch.dict(r.os.environ,{'MIRROR_CONTROL_DIR':str(self.root)});p.start();self.addCleanup(p.stop)
        usage.requested_scope.cache_clear();self.addCleanup(usage.requested_scope.cache_clear)
    def test_union_no_client_information(self):
        self.assertTrue(self.usage.record(self.rec,today='2026-12-16'))
        self.assertTrue(self.usage.record({**self.rec,'source':self.second},today='2026-12-16'))
        self.assertTrue(self.usage.record(self.rec,today='2026-12-17'))
        rows=self.usage.rows()
        self.assertEqual(len(rows),2)
        self.assertEqual({x['source'] for x in rows},{self.first,self.second})
        self.assertTrue(all(set(x)=={'source','bytes','sha256','last_seen_day'} for x in rows))
        for bad in ('https://id.razer.com/account','https://ec.razer.com/event','https://apps.razer.com/sophie/manifest.json?device_id=private','https://apps.razer.com/api/feedback/report/submit'):
            self.assertFalse(self.usage.record({**self.rec,'source':bad}))
        self.assertEqual(len(self.usage.rows()),2)
    def test_requested_scope_preferences(self):
        self.usage.record(self.rec)
        self.assertFalse(self.usage.wanted(self.second,'requested'))
        self.assertTrue(self.usage.wanted(self.first,'requested'))
        self.assertTrue(self.usage.wanted(self.second,'full'))
        self.assertTrue(self.usage.wanted(r.a.MANIFEST_URL,'requested'))
        self.assertEqual(self.usage.read_settings(),{'scope':'requested','acquisition':'automatic'})
        # Preserve the inert disk value for rollback; active preferences omit it.
        (self.usage.control()/self.usage.CONFIG).write_text(json.dumps({'scope':'requested','acquisition':'automatic','storage_gib':12}))
        self.usage.configure(scope='full',acquisition='paused')
        self.assertEqual(self.usage.read_settings(),{'scope':'full','acquisition':'paused'})
        self.assertEqual(json.loads((self.usage.control()/self.usage.CONFIG).read_text()),{'scope':'full','acquisition':'paused','storage_gib':12})
        with self.assertRaises(ValueError):self.usage.configure(storage_gib=0)
        with self.assertRaises(ValueError):self.usage.configure(storage_gib=64)
        import refresh, console
        self.assertEqual(r.MAX_STORE,4*1024**3);self.assertEqual(refresh.MAX_STORE,4*1024**3)
        self.assertNotIn('storage_gib',self.usage.status())
        with contextlib.redirect_stderr(io.StringIO()):self.assertEqual(console.main(['recovery','storage','6']),2)
        self.assertEqual(len(self.usage.rows()),1)
    def test_scoped_missing_management_and_object_storage(self):
        import console, retry_state
        self.usage.record(self.rec)
        self.usage.record_sweep(True,'no_candidates')
        other='https://apps.razer.com/synapse/products/678/ui/service-worker.js'
        pending='https://apps.razer.com/synapse/products/170/ui/service-worker.js'
        expected={'bytes':None,'sha256':None,'md5':None}
        cat=Mock();cat.root=self.root;cat.rows={u:expected for u in (self.first,self.second,other,pending)}
        cat.indexed=set();cat.conflicts=set();cat.scanned=0;cat.dependencies={};cat.eligible.side_effect=cat.rows.get
        for url,reason in ((self.first,'none'),(self.second,'mime_mismatch'),(other,'mime_mismatch')):
            retry_state.failure(self.root,url,retry_state.identity(url,expected),1700000000,'upstream_404' if reason=='none' else 'recovery_failed',reason)
        objects=self.root/'objects';objects.mkdir();(objects/'object').write_bytes(b'abc')
        (objects/'ignored-link').symlink_to(objects/'object')
        before=(self.root/retry_state.FILE).read_bytes()
        with patch.object(r,'TypedCatalog',return_value=cat),patch.object(r,'read_record',return_value=None),patch.object(r,'object_storage_bytes',return_value=3):
            snap=r.scoped_inventory(cat)
            self.assertEqual(set(snap['scoped']),{self.first,pending})
            self.assertEqual({x['source']:x['state'] for x in snap['failed']},{self.first:'requested',self.second:'deferred',other:'deferred'})
            with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(console.main(['recovery','missing']),0)
            info=out.getvalue();self.assertIn('Missing in current scope (requested): 2',info)
            self.assertIn('requested | 1/3 | upstream_404 | none | last attempt=2023-11-14',info)
            self.assertIn('unattempted | 0/3',info);self.assertIn(pending,info)
            self.assertNotIn(other,info);self.assertNotIn(self.second,info)
            with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(console.main(['recovery','deferred']),0)
            self.assertIn('mime_mismatch | outside scope',out.getvalue());self.assertNotIn(self.first,out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(console.main(['recovery']),0)
            self.assertIn('Object storage used        : 0.00 MiB (3 bytes; 0.00%)',out.getvalue())
            self.assertIn('Storage ceiling            : 4 GiB (fixed)',out.getvalue())
            # A verified dependency is inside the requested scope, but another model is not.
            cat.dependencies={self.first:{self.second,other}}
            snap=r.scoped_inventory(cat);self.assertIn(self.second,snap['scoped']);self.assertNotIn(other,snap['scoped'])
            self.assertEqual(next(x for x in snap['failed'] if x['source']==self.second)['state'],'requested')
            self.usage.configure(scope='full')
            snap=r.scoped_inventory(cat);self.assertEqual(set(snap['scoped']),set(cat.rows))
        self.assertEqual(r.object_storage_bytes(self.root),3)
        self.assertFalse((self.root/r.COMMIT_LOCK).exists())
        self.assertEqual((self.root/retry_state.FILE).read_bytes(),before)

    def test_fixed_windows_catalog_normalization(self):
        import compatibility
        win10=r.a.MANIFEST_URL.replace('osver=11','osver=10')
        self.assertIn(win10,r.a.API_BOOTSTRAP_URLS)
        self.assertEqual(compatibility.canonical_product_catalog(win10.replace('%20','+')),win10)
        self.assertIsNone(compatibility.canonical_product_catalog(win10+'&token=private'))
        self.assertIsNone(compatibility.canonical_product_catalog(win10.replace('osver=10','osver=7')))
    def test_proactive_no_hourly_client_limit(self):
        data=self.root/'Resources';data.mkdir()
        def fake(url,expected,tmp,deadline,room):
            tmp.write_bytes(b'abc');return 'recovered',{'source':url,'status':200,'bytes':3,'sha256':d.sha(b'abc')}
        worker=r.Recovery(self.root/'recovery',data,fake)
        import time
        worker.attempts=[time.monotonic()]*r.CLIENT_HOURLY_LIMIT
        with patch.object(r,'MIN_FREE',0):
            self.assertEqual(worker.get(r.a.SIGNED_FLAGS_URL,maintenance=True),'recovered')
    def test_initial_attempts_survive_daily_retry_expiry(self):
        worker=Mock();worker.root=self.root;worker.last=100;worker.cooldown={}
        cat=Mock();worker.catalog=cat;cat.root=self.root;cat.indexed=set()
        cat.rows={self.first:{'bytes':None,'sha256':None,'md5':None},self.second:{'bytes':None,'sha256':None,'md5':None}}
        cat.eligible.side_effect=cat.rows.get;worker.get.return_value='upstream_404'
        with patch.object(r.time,'monotonic',return_value=101):
            self.assertEqual(r.maintenance_candidate(worker,1000,initial=True),'upstream_404')
            self.assertEqual(r.maintenance_candidate(worker,1000+r.RETRY_SECONDS+1,initial=True),'upstream_404')
            self.assertIsNone(r.maintenance_candidate(worker,1000+2*r.RETRY_SECONDS+1,initial=True))
        self.assertEqual(worker.get.call_count,2)
    def test_proactive_window_exceeds_old_cap(self):
        req=Mock(side_effect=['recovered']*80+['no_candidates'])
        with patch.dict(r.os.environ,{'MIRROR_RECOVERY_MODE':'automatic'}),patch.object(r,'message') as log:
            self.assertEqual(r.maintenance_pass(self.root,req,pause=lambda _:None,persist=True),0)
        self.assertEqual(req.call_count,81)
        self.assertTrue(self.usage.sweep()['complete'])
        self.assertIn('attempted=80 | recovered=80',log.call_args.args[1])


class BackgroundRecovery(_BackgroundRecovery):
    """Existing release-suite entry point, including requested maintenance tests."""
    def test_requested_inventory_regressions(self):
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(RequestedInventory)
        # Run with the original fixture patches restored to avoid its artificial 60-item limit.
        self.doCleanups()
        result=unittest.TestResult();suite.run(result)
        self.assertTrue(result.wasSuccessful(),str(result.errors+result.failures))


# Persistent retry and requested-model scope regressions.
import os
import retry_state as rs
import usage
import service

class RetryPolicy(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.control=self.root/'control';self.control.mkdir()
        self.data=self.root/'Resources';self.data.mkdir()
        self.recovery=self.root/'recovery'
        env=patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(self.control),'MIRROR_RECOVERY_MODE':'automatic'})
        env.start();self.addCleanup(env.stop)
        usage.requested_scope.cache_clear();self.addCleanup(usage.requested_scope.cache_clear)
        self.url='https://apps.razer.com/synapse/products/170/mw/manifest.json'
        self.other='https://apps.razer.com/synapse/products/678/mw/manifest.json'
        self.expected={'bytes':None,'sha256':None,'md5':None}
        self.transport=Mock(return_value=('upstream_404',None))

    def worker(self):
        w=r.Recovery(self.recovery,self.data,self.transport)
        cat=Mock();cat.root=self.recovery;cat.indexed=set();cat.conflicts=set()
        cat.rows={self.url:self.expected,self.other:dict(self.expected)}
        cat.eligible.side_effect=cat.rows.get;cat.dependencies={}
        w.catalog=cat
        return w

    def test_third_failure_stops_across_restart_and_client_or_background(self):
        t=100000
        with patch.object(r,'MIN_FREE',0),patch.object(r.a,'maintenance_miss',return_value=None):
            for i in range(3):
                w=self.worker()
                with patch.object(r.time,'time',return_value=t+i*rs.INTERVAL):
                    self.assertEqual(w.get(self.url,maintenance=i%2==0),'upstream_404')
                self.assertEqual(rs.rows(self.recovery)[self.url][1],i+1)
            with patch.object(r.time,'time',return_value=t+100*rs.INTERVAL):
                w=self.worker()
                self.assertEqual(w.get(self.url),'retry_deferred')
                self.assertEqual(w.get(self.url,maintenance=True),'retry_deferred')
                self.assertEqual(self.transport.call_count,3)
                # Only a changed independent declaration starts a new failure series.
                self.expected['bytes']=10
                self.assertEqual(w.get(self.url,maintenance=True),'upstream_404')
                self.assertEqual(rs.rows(self.recovery)[self.url][1],1)

    def test_restart_24h_cooldown_and_success_clears_failure(self):
        t=100000
        with patch.object(r,'MIN_FREE',0),patch.object(r.a,'maintenance_miss',return_value=None):
            with patch.object(r.time,'time',return_value=t):
                self.assertEqual(self.worker().get(self.url),'upstream_404')
            with patch.object(r.time,'time',return_value=t+rs.INTERVAL-1):
                self.assertEqual(self.worker().get(self.url),'retry_deferred')
                self.assertEqual(self.transport.call_count,1)
            def recovered(url,expected,tmp,deadline,room):
                raw=b'example';tmp.write_bytes(raw)
                return 'recovered',{'source':url,'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw),'status':200}
            self.transport.side_effect=recovered
            with patch.object(r.time,'time',return_value=t+rs.INTERVAL):
                self.assertEqual(self.worker().get(self.url),'recovered')
                self.assertNotIn(self.url,rs.rows(self.recovery))
                self.assertEqual(self.worker().get(self.url),'available')
                self.assertEqual(self.transport.call_count,2)

    def test_unrequested_failure_not_retried_pending_request_reactivates(self):
        w=self.worker()
        with patch.object(r,'MIN_FREE',0),patch.object(r.a,'maintenance_miss',return_value=None):
            with patch.object(r.time,'time',return_value=100000):
                self.assertEqual(w.get(self.url,maintenance=True),'upstream_404')
            self.assertEqual(usage.pending(),[])
            with patch.object(r.time,'time',return_value=100000+rs.INTERVAL):
                self.assertIsNone(r.maintenance_candidate(self.worker(),scope='requested'))
                self.assertEqual(self.transport.call_count,1)
                self.assertTrue(usage.record_pending(self.url))
                self.assertEqual(r.maintenance_candidate(self.worker(),scope='requested'),'upstream_404')
                self.assertEqual(self.transport.call_count,2)
            self.assertFalse(usage.wanted(self.other,'requested'))

    def test_pending_inventory_privacy_and_verified_transition(self):
        self.assertTrue(usage.record_pending(self.url))
        self.assertFalse(usage.record_pending(self.url+'?token=secret'))
        self.assertFalse(usage.record_pending('https://ec.razer.com/event'))
        self.assertEqual([x['source'] for x in usage.pending()],[self.url])
        self.assertTrue(usage.record({'source':self.url,'bytes':3,'sha256':'a'*64}))
        self.assertEqual(usage.pending(),[])
        self.assertEqual([x['source'] for x in usage.rows()],[self.url])

    def test_shared_document_does_not_mark_all_devices_requested(self):
        shared='https://apps.razer.com/synapse/dashboard/manifest.json'
        usage.record_pending(shared)
        usage.record_pending(self.url)
        graph={'edges':[{'source':shared,'target':self.other,'origins':['verified_local']}]}
        with patch('refresh.read_json',return_value=graph):
            usage.requested_scope.cache_clear()
            self.assertNotIn(self.other,usage.requested_scope())
            self.assertEqual(usage.requested_models(),{'170'})
            self.assertFalse(usage.wanted('https://app-assets.razer.com/files/synapse/devices/678/1.0.0.2/PID02a6Drv_v25.0.1.0.exe','requested'))
            self.assertTrue(usage.wanted(self.url,'requested'))

    def test_legacy_migration_counts_one_known_attempt_not_limit(self):
        w=self.worker();key=rs.identity(self.url,self.expected)
        (w.root/r.RETRY_STATE).write_text(json.dumps({'schema':1,'cursor':self.url,'attempted':{key:100000},'initial_attempted':[key]}))
        with patch.object(r,'MIN_FREE',0),patch.object(r.a,'maintenance_miss',return_value=None),patch.object(r.time,'time',return_value=100001):
            self.assertEqual(r.maintenance_candidate(w,initial=True),'upstream_404')
        self.assertEqual(rs.rows(w.root)[self.url][1],1)
        self.assertEqual(self.transport.call_args.args[0],self.other)

    def test_acquisition_honors_retry_limits_and_new_declarations(self):
        worker=self.worker()
        key=rs.identity(self.url,self.expected)
        for t in range(rs.LIMIT):rs.failure(worker.root,self.url,key,t,'upstream_404','none')
        with patch.object(r,'ROOT',worker.root),patch.object(r,'TypedCatalog',return_value=worker.catalog):
            self.assertEqual(r.acquisition_holds({self.url,self.other}),{self.url})
            self.expected['bytes']=150
            self.assertFalse(r.acquisition_holds({self.url}))
            self.assertEqual(rs.rows(worker.root)[self.url][1],rs.LIMIT)

    def test_driver_report_stays_with_the_same_device(self):
        import console,contextlib,io
        catalog=self.worker().catalog
        base='https://app-assets.razer.com/files/synapse/devices/'
        denied=base+'678/1.0/driver.exe'
        available=base+'678/1.1/driver.exe'
        unrelated=base+'170/1.0/driver.exe'
        for url in (denied,available,unrelated):catalog.rows[url]=self.expected
        report={'scoped':[denied],'missing':[denied],'failed':[{'source':denied,'state':'suspended','outcome':'upstream_403'}]}
        output=io.StringIO()
        with patch.object(r,'TypedCatalog',return_value=catalog),patch.object(r,'scoped_inventory',return_value=report),contextlib.redirect_stdout(output):
            self.assertEqual(console.main(['recovery','drivers']),0)
        self.assertIn('upstream_403',output.getvalue())
        self.assertIn(available,output.getvalue())
        self.assertNotIn(unrelated,output.getvalue())
        self.transport.assert_not_called()

    def test_numeric_svg_policy_and_recheck_once(self):
        import activation as act
        url='https://apps.razer.com/synapse/products/153/ui/static/media/indicator.svg'
        raw=b'<svg xmlns="http://www.w3.org/2000/svg"><circle><animate attributeName="opacity" dur="2s" values="0;1;0" repeatCount="indefinite"/><animateTransform attributeName="transform" type="rotate" from="0 4 4" to="360 4 4" dur="1s"/></circle></svg>'
        act.validate_candidate(url,raw)
        for before,after in [(b'opacity',b'href'),(b'0;1;0',b'url(#x)'),(b'2s',b'1ms'),
                             (b'2s"',b'2s" begin="click"'),(b'2s"',b'2s" href="#x"'),(b'rotate',b'url')]:
            with self.assertRaises(ValueError):act.validate_candidate(url,raw.replace(before,after))
        self.recovery.mkdir()
        key=rs.identity(url,self.expected)
        rs.failure(self.recovery,url,key,100,'recovery_failed','svg_animation')
        rs.failure(self.recovery,self.url,'a',100,'upstream_403','none')
        rs.migrate_svg_policy(self.recovery)
        initial=rs.rows(self.recovery)
        self.assertEqual(initial[url][1:],(0,0,rs.RECHECK,rs.RECHECK))
        self.assertEqual(initial[self.url][1],1)
        rs.failure(self.recovery,url,key,200,'recovery_failed','svg_animation')
        rs.migrate_svg_policy(self.recovery)
        self.assertEqual(rs.rows(self.recovery)[url][1],1)

    def test_svg_local_gradient_and_numeric_dashes(self):
        import activation as act
        url='https://apps.razer.com/synapse/products/153/ui/static/media/spinner.svg'
        gradient=b'<svg><style>.a{background:conic-gradient(from 90deg, #fff, rgba(0,0,0,.2))}</style></svg>'
        dash=b'<svg><circle><animate attributeName="stroke-dasharray" values="0, 20; 10 10;20,0" dur="1s" repeatCount="indefinite"/></circle></svg>'
        for raw in (gradient,dash,dash.replace(b'values="0, 20; 10 10;20,0"',b'from="0% 100%" to="50% 50%"')):
            act.validate_candidate(url,raw)
        for value in (b'url(https://example.invalid/a)',b'var(--image)',b'image-set(x)',b'expression(1)'):
            with self.assertRaises(ValueError):act.validate_candidate(url,gradient.replace(b'#fff',value))
        for value in (b'-1 2',b'1 2 3',b'1,,2',b'url(#x)',b'1e90 2',b'0 0;'*128+b'0 0'):
            with self.assertRaises(ValueError):act.validate_candidate(url,dash.replace(b'10 10',value))
        for extra in (b'href="#a"',b'begin="click"',b'additive="sum"',b'onend="x()"'):
            with self.assertRaises(ValueError):act.validate_candidate(url,dash.replace(b'dur=',extra+b' dur='))

    def test_svg_passive_style_and_static_foreign_object(self):
        import activation as act
        svg='https://apps.razer.com/synapse/products/170/ui/static/media/icon.svg'
        for element in (b'<style>.icon{fill:#fff;stroke:red;stroke-width:.5px}</style><path class="icon"/>',
                        b'<path style="fill:red;clip-path:url(#a);stroke-width:2"/>',
                        b'<foreignObject width="20" height="20"><div xmlns="http://www.w3.org/1999/xhtml" style="backdrop-filter:blur(8px);clip-path:url(#a);width:100%;height:100%">Text</div></foreignObject>',
                        b'<use xmlns:xlink="http://www.w3.org/1999/xlink" xlink:href="#a"/>',
                        b'<style>/* palette */.x{font-family:&quot;Roboto Bold&quot;;fill:rgb(1,2,3)}</style>'):
            raw=b'<svg xmlns="http://www.w3.org/2000/svg">'+element+b'</svg>'
            act.validate_candidate(svg,raw)

    def test_svg_active_and_external_content_still_rejected(self):
        import activation as act
        svg='https://apps.razer.com/synapse/products/170/ui/static/media/icon.svg'
        cases=((b'<animate/>','svg_animation'),(b'<script/>','svg_executable_element'),
               (b'<path onclick="x()"/>','svg_event_handler'),
               (b'<image href="https://example.com/a.png"/>','svg_external_content'),
               (b'<style>p{fill:url(https://example.com/a)}</style>','svg_external_content'),
               (b'<style>@import "https://example.com/a";</style>','svg_css_syntax'),
               (b'<style>p{--a:red;fill:var(--a)}</style>','svg_css_property'),
               (b'<style>p{background-image:image-set("remote.png" 1x)}</style>','svg_css_syntax'),
               (b'<style>p{fill:expression(1)}</style>','svg_css_function'),
               (b'<foreignObject><iframe xmlns="http://www.w3.org/1999/xhtml"/></foreignObject>','svg_foreign_object_content'),
               (b'<foreignObject><div xmlns="http://www.w3.org/1999/xhtml" onload="x()"/></foreignObject>','svg_event_handler'))
        for element,reason in cases:
            with self.subTest(element=element),self.assertRaises(ValueError) as exc:
                act.validate_candidate(svg,b'<svg xmlns="http://www.w3.org/2000/svg">'+element+b'</svg>')
            self.assertEqual(r.error_kind(exc.exception),reason)

    def test_svg_original_transport_and_content_addressed_reuse(self):
        urls=['https://apps.razer.com/synapse/products/'+n+'/ui/static/media/icon.svg' for n in ('101','103','170')]
        raw=b'<svg xmlns="http://www.w3.org/2000/svg"><style>.cls-1{fill:#fff}</style><path class="cls-1" style="stroke:red"/></svg>'
        def connection(*args,**kwargs):
            c=Mock();res=Mock(status=200);header={'Content-Type':'image/svg+xml','Content-Length':str(len(raw))}
            res.getheader.side_effect=lambda k,default=None:header.get(k,default);res.read1.side_effect=[raw,b''];c.getresponse.return_value=res
            return c
        w=r.TypedRecovery(self.recovery,self.data);w.last=r.time.monotonic()
        w.catalog.rows={u:dict(self.expected) for u in urls};w.catalog.rows[urls[2]]['sha256']='0'*64
        with patch.object(r,'MIN_FREE',0),patch.object(r.a,'maintenance_miss',return_value=None),patch.object(r,'PinnedHTTPS',side_effect=connection) as upstream:
            self.assertEqual(w.get(urls[0],maintenance=True),'recovered')
            self.assertEqual(w.get(urls[1],maintenance=True),'recovered')
            self.assertTrue(w.object_reused)
            self.assertEqual(w.get(urls[2],maintenance=True),'recovery_failed')
            self.assertEqual(upstream.call_count,3)
        first=r.read_record(self.recovery,urls[0]);second=r.read_record(self.recovery,urls[1]);self.assertEqual(first[0],second[0]);self.assertEqual(first[0].read_bytes(),raw)
        self.assertEqual(len(list((self.recovery/'objects').iterdir())),1)
        self.assertEqual(first[1]['source'],urls[0]);self.assertEqual(second[1]['source'],urls[1]);self.assertIsNone(r.read_record(self.recovery,urls[2]))

    def test_svg_old_failure_reopened_once_and_old_genuine_failure_retained(self):
        import sqlite3
        svg='https://apps.razer.com/synapse/products/170/ui/static/media/icon.svg'
        other='https://apps.razer.com/synapse/products/678/ui/static/media/icon.svg'
        key=rs.identity(svg,self.expected); key2=rs.identity(other,self.expected)
        # Simulate the original schema and records before the new worker starts.
        self.recovery.mkdir()
        with sqlite3.connect(self.recovery/rs.FILE) as db:
            db.execute('CREATE TABLE failures (source TEXT PRIMARY KEY, declaration TEXT NOT NULL, failures INTEGER NOT NULL, last_attempt REAL NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL)')
            db.executemany('INSERT INTO failures VALUES (?,?,?,?,?,?)',[(svg,key,8,100000,'recovery_failed','svg_embedded_styling'),(other,key2,4,100000,'upstream_404','none')])
        w=self.worker();w.catalog.rows={svg:self.expected,other:self.expected};w.catalog.eligible.side_effect=w.catalog.rows.get
        self.assertEqual(rs.rows(self.recovery)[svg][1],0)
        self.assertEqual(rs.rows(self.recovery)[other][1],4)
        (w.root/r.RETRY_STATE).write_text(json.dumps({'schema':1,'cursor':svg,'attempted':{key:100000},'initial_attempted':[key,key2]}))
        with patch.object(r,'MIN_FREE',0),patch.object(r.a,'maintenance_miss',return_value=None),patch.object(r.time,'time',return_value=100001):
            self.assertEqual(r.maintenance_candidate(w,initial=True),'upstream_404')
            self.assertEqual(self.transport.call_args.args[0],svg)
            self.assertEqual(rs.rows(self.recovery)[svg][1],1)
            self.assertEqual(w.get(other,maintenance=True),'retry_deferred')
            self.assertEqual(self.transport.call_count,1)
        rs.migrate_svg_policy(self.recovery)
        self.assertEqual(rs.rows(self.recovery)[svg][1],1)
        with sqlite3.connect(self.recovery/rs.FILE) as db:
            self.assertEqual(db.execute('SELECT failures FROM previous_svg_failures WHERE source=?',(svg,)).fetchone(),(8,))

    def test_legacy_svg_recheck_not_reimported_after_failure(self):
        svg='https://apps.razer.com/synapse/products/170/ui/static/media/icon.svg'
        w=self.worker();w.catalog.rows={svg:self.expected};w.catalog.eligible.side_effect=w.catalog.rows.get
        key=rs.identity(svg,self.expected)
        (w.root/r.RETRY_STATE).write_text(json.dumps({'schema':1,'cursor':svg,'attempted':{key:100000},'initial_attempted':[key]}))
        with patch.object(r,'MIN_FREE',0),patch.object(r.a,'maintenance_miss',return_value=None),patch.object(r.time,'time',return_value=100001):
            self.assertEqual(r.maintenance_candidate(w,initial=True),'upstream_404')
            self.assertEqual(rs.rows(w.root)[svg][1],1)
            self.assertIsNone(r.maintenance_candidate(w,initial=True))
            self.assertEqual(self.transport.call_count,1)

    def test_lightweight_catalog_refresh_without_learning_devices(self):
        import device_catalog
        transport=Mock(return_value=(404,b''))
        with patch.dict(os.environ,{'MIRROR_REVIEW_SCOPE':'requested'}):
            device_catalog.update(self.control,transport=transport)
        self.assertEqual({call.args[0] for call in transport.call_args_list},{device_catalog.BASE+n for n in device_catalog.NAMES})
        self.assertEqual(usage.requested_models(),set())

    def test_initial_scope_skips_unused_and_learns_second_device(self):
        core='https://apps.razer.com/sophie/manifest.json'
        component='https://apps.razer.com/synapse/products/170/ui/static/media/icon.svg'
        unrelated='https://apps.razer.com/synapse/products/678/ui/static/media/icon.svg'
        w=self.worker();w.catalog.rows.update({u:dict(self.expected) for u in (core,component,unrelated)})
        w.catalog.dependencies={core:{self.url,self.other},component:{unrelated}}
        # No client demand: only shared program resources are eligible.
        self.assertEqual(r.scoped_candidates(w.catalog,list(w.catalog.rows),'requested',initial=True),[core])
        usage.record_pending(self.url)
        self.assertEqual(set(r.scoped_candidates(w.catalog,list(w.catalog.rows),'requested',initial=True)),{core,self.url,component})
        with patch.object(r,'MIN_FREE',0),patch.object(r.a,'maintenance_miss',return_value=None):
            self.assertEqual(r.maintenance_candidate(w,initial=True,scope='requested'),'upstream_404')
        self.assertNotIn(self.transport.call_args.args[0],{self.other,unrelated})
        usage.record_sweep(True,'no_candidates')
        self.assertTrue(usage.sweep()['complete'])
        usage.record({'source':self.other,'bytes':3,'sha256':'a'*64})
        self.assertEqual(usage.requested_models(),{'170','678'})
        self.assertEqual(usage.sweep()['stop'],'scope_changed')
        self.assertEqual(set(r.scoped_candidates(w.catalog,list(w.catalog.rows),'requested',initial=True)),set(w.catalog.rows))
        self.assertEqual(usage.requested_models(),{'170','678'})

    def test_full_public_catalog_remains_discoverable_but_not_acquired(self):
        import device_catalog
        catalog=r.Catalog(self.data,self.recovery,self.root/'absent.json').refresh()
        seed_urls=device_catalog.seeds(device_catalog.load(self.control))
        self.assertGreater(len({usage.model_id(u) for u in seed_urls}),300)
        self.assertTrue(seed_urls<=set(catalog.rows))
        self.assertEqual(r.scoped_candidates(catalog,seed_urls,'requested',initial=True),[])
        usage.record_pending(self.url)
        selected=r.scoped_candidates(catalog,seed_urls,'requested',initial=True)
        self.assertTrue(selected)
        self.assertEqual({usage.model_id(u) for u in selected},{'170'})
        self.assertEqual(set(r.scoped_candidates(catalog,seed_urls,'full',initial=True)),seed_urls)

    def test_initial_scope_keeps_verified_record_and_retry_history(self):
        usage.record_pending(self.url)
        w=self.worker()
        with patch.object(r,'MIN_FREE',0),patch.object(r.a,'maintenance_miss',return_value=None),patch.object(r.time,'time',return_value=100000):
            # A prior broad failure stays in the ledger when the scope narrows.
            self.assertEqual(w.get(self.other,maintenance=True),'upstream_404')
            def recovered(url,expected,tmp,deadline,room):
                raw=b'abc';tmp.write_bytes(raw)
                return 'recovered',{'source':url,'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw),'status':200}
            self.transport.side_effect=recovered
            self.assertEqual(r.maintenance_candidate(w,initial=True,scope='requested'),'recovered')
            self.assertEqual(r.maintenance_candidate(w,initial=True,scope='requested'),None)
            usage.record_pending(self.other)
            self.assertEqual(r.maintenance_candidate(w,initial=True,scope='requested'),None)
        self.assertEqual(self.transport.call_count,2)
        self.assertEqual(rs.rows(w.root)[self.other][1],1)
        self.assertIsNotNone(r.read_record(w.root,self.url))

    def test_scope_change_during_pass_cannot_mark_new_model_complete(self):
        usage.record_pending(self.url)
        def last_step(root):
            usage.record_pending(self.other)
            return 'no_candidates'
        r.maintenance_pass(self.recovery,last_step,persist=True,pause=lambda _:None)
        self.assertFalse(usage.sweep()['complete'])
        self.assertEqual(usage.sweep()['stop'],'scope_changed')
        usage.record_sweep(True,'no_candidates')
        self.assertTrue(usage.sweep()['complete'])
        usage.configure(scope='full')
        self.assertFalse(usage.sweep()['complete'])
        self.assertEqual(usage.sweep()['stop'],'scope_changed')

    def test_legacy_complete_sweep_migrates_without_clearing_inventory(self):
        usage.record_pending(self.url)
        (self.control/usage.SWEEP).write_text(json.dumps({'complete':True,'stop':'no_candidates'}))
        self.assertEqual(usage.sweep()['stop'],'scope_changed')
        self.assertEqual(usage.requested_models(),{'170'})

    def test_package_review_fixed_roots_and_active_overlay_exception(self):
        import orchestrator as o
        roots=o.d.ROOTS
        with patch.dict(os.environ,{'MIRROR_REVIEW_SCOPE':'requested'}):
            self.assertEqual(set(o.package_review_roots(self.control,self.root)),{u for u in roots if usage.model_id(u) is None})
            usage.record_pending(self.url)
            self.assertEqual({usage.model_id(u) for u in o.package_review_roots(self.control,self.root)},{None,'170'})
            (self.control/'active.json').write_text(json.dumps({'generation':'a'*64}))
            with patch.object(o.act,'load',return_value={self.other:object()}):
                self.assertEqual({usage.model_id(u) for u in o.package_review_roots(self.control,self.root)},{None,'170','678'})
        self.assertEqual(o.package_review_roots(self.control,self.root),roots)

    def test_independent_retry_timer_not_reset_by_manual_maintenance(self):
        import contextlib
        usage.record_sweep(True,'no_candidates')
        state=self.control/'maintenance.json'
        with patch.object(service,'MAINTENANCE',state),patch.object(service,'exclusive',return_value=contextlib.nullcontext()),patch.object(service,'settings',return_value=('automatic',0,86400,300)),patch.object(service,'wait_due',side_effect=['manual','recovery',None]) as wait,patch.object(service,'maintenance',return_value=0),patch.object(service,'retry_only',return_value=0) as retry:
            service.STOP.clear();self.assertEqual(service.schedule_maintenance(),0);retry.assert_called_once()
        self.assertEqual(wait.call_args_list[0].args[1],wait.call_args_list[1].args[1])
        self.assertGreater(wait.call_args_list[2].args[1],wait.call_args_list[1].args[1])


class THXMediaRecordCompatibility(unittest.TestCase):
    def test_exact_icon_record_is_readable_for_rollback_without_broadening_private_paths(self):
        import integrity
        url='https://apps.razer.com/sophie/static/media/user.8cad99d5.svg'
        original=r.a.THX_MEDIA_PINS[url]
        self.assertEqual(original,('8cad99d50fd33a78fbad4e93e0ebea68',572,'a3551eee0e7332bc0aac87d462e221b014d118f3d2132a61010881098f34e446'))
        body=b'<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>'
        sha=hashlib.sha256(body).hexdigest()
        md5=hashlib.md5(body,usedforsecurity=False).hexdigest()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(r.a.THX_MEDIA_PINS,{url:(md5,len(body),sha)}):
            root=Path(tmp);(root/'records').mkdir();(root/'objects').mkdir()
            file=root/'objects'/sha;file.write_bytes(body)
            rec={'source':url,'bytes':len(body),'sha256':sha,'status':200,'content_type':'image/svg+xml'}
            meta=r.record_path(root,url)
            meta.write_text(json.dumps(rec))
            self.assertIsNotNone(r.read_record(root,url))
            self.assertEqual(integrity.audit_recovery(root)['counts']['verified'],1)
            for changes in ({'bytes':len(body)+1},{'sha256':'0'*64},{'content_type':'text/html'},{'source':url+'?account_id=private'}):
                meta.write_text(json.dumps(dict(rec,**changes)))
                self.assertIsNone(r.read_record(root,url))
            meta.write_text(json.dumps(rec));file.write_bytes(b'altered')
            self.assertEqual(integrity.audit_recovery(root)['counts']['failed'],1)
            for bad in (url.replace('8cad99d5','00000000'),url+'?user_id=private',url.replace('/sophie/','/alisha/')):
                self.assertFalse(r.safe_url(bad))

    def test_exact_media_scope_and_independent_pins(self):
        import usage
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); data=root/'Resources';data.mkdir(); recovered=root/'recovery';recovered.mkdir()
            catalog=r.TypedCatalog(data,recovered).refresh()
            self.assertEqual(len(r.a.THX_MEDIA_PINS),4)
            self.assertEqual(sum(row[1] for row in r.a.THX_MEDIA_PINS.values()),315236)
            for url,(rev,size,sha) in r.a.THX_MEDIA_PINS.items():
                self.assertTrue(r.scope(url,{url}))
                self.assertEqual(catalog.eligible(url),{'bytes':size,'sha256':sha,'md5':rev})
                self.assertEqual(usage.public_source(url),url)
                self.assertEqual(h.recoverable(url+'?__WB_REVISION__='+rev),url)
                self.assertIsNone(h.recoverable(url+'?__WB_REVISION__='+'0'*32))
                self.assertIsNone(h.recoverable(url+'?__WB_REVISION__='+rev+'&other=1'))
                self.assertFalse(r.scope(url+'?__WB_REVISION__='+rev,{url}))
                self.assertNotIn(url,r.a.STATIC_REVISIONS)
            for bad in ('https://apps.razer.com/sophie/static/media/user.00000000.svg',
                        'https://apps.razer.com/sophie/static/media/unknown.eot',
                        'https://apps.razer.com/alisha/static/media/user.8cad99d5.svg',
                        'https://apps.razer.com/sophie/user/profile.svg'):
                self.assertFalse(r.scope(bad,{bad}))
                self.assertIsNone(h.recoverable(bad))
