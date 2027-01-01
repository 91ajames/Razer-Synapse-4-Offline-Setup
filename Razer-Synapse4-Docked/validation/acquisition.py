"""Acquisition functionality validation."""

import http.client, json, os, ssl, subprocess, sys, tempfile, threading, time, unittest
from pathlib import Path
from unittest.mock import patch
import certificates, external_tls, https_server, operation, scheduler, server

class Operations(unittest.TestCase):
    def test_shared_directory_sync(self):
        import refresh, vault, external_tls
        self.assertIs(refresh.syncdir,operation.sync_directory)
        self.assertIs(vault.syncdir,operation.sync_directory)
        self.assertIs(external_tls.sync_directory,operation.sync_directory)
        with tempfile.TemporaryDirectory() as d:
            operation.sync_directory(Path(d))
        with patch.object(operation.os,'open',return_value=99),patch.object(operation.os,'fsync',side_effect=OSError('sync failure')),patch.object(operation.os,'close') as close:
            with self.assertRaisesRegex(OSError,'sync failure'):operation.sync_directory(Path('/example'))
            close.assert_called_once_with(99)
    def test_lock(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'lock'
            with operation.exclusive(p):
                with self.assertRaises(operation.Busy):
                    with operation.exclusive(p): pass
            with operation.exclusive(p): pass
    def test_reserve(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{'MIRROR_MIN_FREE_BYTES':'100'}), patch('operation.shutil.disk_usage') as usage:
            usage.return_value.free=110
            operation.reserve(d,10)
            with self.assertRaises(operation.DiskReserve): operation.reserve(d,11)
    def test_status_and_retry(self):
        with tempfile.TemporaryDirectory() as d:
            for code in (0,74,75,1):
                self.assertEqual(scheduler.schedule('acquisition',d,86400,300,threading.Event(),[sys.executable,'-c',f'raise SystemExit({code})'],True),code)
            doc=json.loads((Path(d)/'acquisition_status.json').read_text()); self.assertEqual([x['exit_code'] for x in doc['history']],[0,74,75,1]); self.assertEqual(doc['next_delay_seconds'],300)
    def test_repeated_schedule(self):
        with tempfile.TemporaryDirectory() as d:
            stop=threading.Event(); timer=threading.Timer(10,stop.set); timer.start()
            real=scheduler.run_child; calls=[]
            def child(command, event):
                result=real(command,event); calls.append(result)
                if len(calls)==2: event.set()
                return result
            try:
                with patch.object(scheduler,'run_child',side_effect=child): scheduler.schedule('acquisition',d,1,1,stop,[sys.executable,'-c','pass'])
            finally: timer.cancel()
            self.assertGreaterEqual(len(json.loads((Path(d)/'acquisition_status.json').read_text())['history']),2)
    def test_shutdown(self):
        stop=threading.Event(); timer=threading.Timer(.4,stop.set); timer.start()
        try:
            start=time.monotonic(); code=scheduler.run_child([sys.executable,'-c','import time; time.sleep(60)'],stop); self.assertNotEqual(code,0); self.assertLess(time.monotonic()-start,5)
        finally: timer.cancel()
    def test_tls_reload_and_bad_pair(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); tls=root/'tls'; ca=root/'ca'
            external_tls.issue(ca,tls); original=(tls/'server.crt').read_bytes(); key=(tls/'server.key').read_bytes(); ca_bytes=(tls/'ca.crt').read_bytes(); obj=https_server.ReloadingTLS(tls); self.assertFalse(obj.reload()); old=obj.current()
            with patch.object(server,'ROOT',root/'resources'):
                server.ROOT.mkdir(); [(server.ROOT/x).write_text('{}') for x in server.INDEXES]
                srv=https_server.TLSHTTPServer(('127.0.0.1',0),server.Handler,obj); thread=threading.Thread(target=srv.serve_forever,daemon=True); thread.start()
                def request():
                    c=http.client.HTTPSConnection('127.0.0.1',srv.server_port,context=ssl.create_default_context(cafile=str(tls/'ca.crt')),timeout=5); c.connect(); peer=c.sock.getpeercert(binary_form=True); c.request('GET','/healthz'); r=c.getresponse(); self.assertEqual(r.status,200); r.read(); c.close(); return peer
                try:
                    first=request(); (tls/'server.key').write_bytes(b'invalid'); self.assertFalse(obj.reload()); self.assertIs(old,obj.current()); self.assertEqual(request(),first); (tls/'server.key').write_bytes(key)
                    valid=certificates.valid
                    def near_expiry(*args):
                        if '-checkend' in args and str(args[-1])==str(tls/'server.crt'): return False
                        return valid(*args)
                    with patch.object(certificates,'valid',side_effect=near_expiry): external_tls.issue(ca,tls)
                    self.assertNotEqual(original,(tls/'server.crt').read_bytes()); self.assertEqual(ca_bytes,(tls/'ca.crt').read_bytes()); self.assertTrue(obj.reload()); self.assertNotEqual(first,request())
                finally: srv.shutdown(); srv.server_close(); thread.join()


import hashlib, json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import acquisition as a

class ResourceAcquisition(unittest.TestCase):
    def test_historical_declarations_preserved(self):
        import historical_sources as historical
        # Test independently of the evolving live acquisition catalog.
        catalog = dict(WORKER_INVENTORIES={}, STATIC_DISCOVERED=set(),
                       STATIC_REVISIONS={}, SHARED_REVISIONS={}, STATIC_KNOWN=set(),
                       APP_HOST='apps.razer.com', APP_PAGES=set(), STATIC_ROOTS=(),
                       STATIC_SEEDS=set(), ORIGIN_REVISION_ALIASES={})
        historical.register(catalog)

        def normalize(value):
            if isinstance(value, set):
                return sorted(value)
            if isinstance(value, dict):
                return {k: normalize(v) for k, v in value.items()}
            if isinstance(value, tuple):
                return list(value)
            return value

        actual = {k: normalize(v) for k, v in catalog.items() if k.isupper()}
        fingerprint = hashlib.sha256(json.dumps(
            actual, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        self.assertEqual(len(actual['STATIC_DISCOVERED']), 4534)
        self.assertEqual(len(actual['WORKER_INVENTORIES']), 20)
        self.assertEqual(len(actual['STATIC_REVISIONS']), 915)
        self.assertEqual(fingerprint, '285623e92cb640ee5ed8eb7b9282d1c2ee3bd7d44b92d8a62c855d4b2afdac89')
        self.assertTrue(all(k.isupper() for k in catalog))

    def test_haptic_preload_before_index_rewrite(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); index=root/'package_integrity.json'
            url='https://apps.razer.com/hapticfolders/hapticFolders-v0.0.1.104.zip'
            body=b'PK\x03\x04fixture'; digest=hashlib.sha256(body).hexdigest()
            parent=json.dumps({'file':url.rsplit('/',1)[-1],'sha256':digest}).encode()
            records={}
            for u,b,mime in [(a.HAPTIC_INDEX,parent,'application/json'),(url,body,'application/zip')]:
                path=root/'apps.razer.com'/(hashlib.sha256(u.encode()).hexdigest()+'.resource'); path.parent.mkdir(exist_ok=True); path.write_bytes(b)
                records[u]={'source':u,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'content_type':mime}
            with patch.multiple(a,ROOT=root,RESOURCE_ROOT=root,PACKAGE_INDEX=index,PACKAGES={},HAPTIC_HASHES={},STATIC_DISCOVERED=set()):
                index.write_text(json.dumps(records))
                self.assertIsNone(a.package_url(url))
                a.preload_dynamic_package_records()
                self.assertEqual(a.HAPTIC_HASHES[url],digest)
                self.assertTrue(a.shared_current(url))
                a.atomic_write(index,json.dumps(a.PACKAGES).encode())
                self.assertIn(url,json.loads(index.read_text()))
                a.package_path(url).write_bytes(b'PK\x03\x04corrupt')
                self.assertFalse(a.shared_current(url))
                a.PACKAGES.clear(); a.HAPTIC_HASHES.clear()
                a.package_path(a.HAPTIC_INDEX).write_bytes(b'{}')
                a.preload_dynamic_package_records()
                self.assertNotIn(url,a.HAPTIC_HASHES)
                self.assertNotIn(url,a.PACKAGES)
    def test_primary_registration(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with patch.multiple(a,ROOT=root,FILES=root/'RazerFiles.txt',COMPONENT_FILES=root/'RazerComponents.txt',RECOVERY_FILES=root/'recovery.txt',INSTALL_QUEUE=set(),RECOVERY_QUEUE=set(),QUEUE=set(),INSTALL_FLAGS={},INSTALL_VERSIONS={}):
                a.load_resource_queues(); a.register_primary_installers(a.EXPECTED)
                entries=a.FILES.read_text().splitlines()
                self.assertEqual(len(entries),8)
                self.assertTrue(all('Primary Application Installer' in line for line in entries))
                self.assertEqual(len(a.INSTALL_QUEUE),8)
                self.assertEqual(a.COMPONENT_FILES.read_text(),'')
                original=a.FILES.read_bytes(); a.register_primary_installers(a.EXPECTED)
                self.assertEqual(a.FILES.read_bytes(),original)
    def test_static_outcomes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); urls={k:'https://apps.razer.com/'+k+'.js' for k in ('reused','downloaded','missing','ineligible','inspection')}
            with patch.multiple(a,ROOT=root,PACKAGE_INDEX=root/'absent',PACKAGES={},STATIC_DISCOVERED=set(urls.values()),STATIC_REVISIONS={},QUEUE=set(),WORKER_INVENTORIES={},STATIC_KNOWN={},SHARED_REVISIONS={},PUBLIC_NAVIGATION_ALIASES={},PROFILE_MENU_PRIORITY={},PATCH_NOTE_PRIORITY={},GUEST_PRIORITY={},BUNDLED_LAUNCHER_BASES=set(),BUNDLED_LAUNCHER_REVISIONS=set(),BUNDLED_LAUNCHER_SCOPES=set(),APP_LAUNCHER_RESOURCES=set(),PROFILE_MENU_SCOPED=set(),PROFILE_MENU_SHARED=set(),PATCH_NOTE_SCOPED=set(),PATCH_NOTE_SHARED=set(),GUEST_SCOPED=set(),GUEST_SHARED=set()), patch.object(a,'static_managed',side_effect=lambda u:u!=urls['ineligible']), patch.object(a,'package_valid',return_value=False), patch.object(a,'shared_current',side_effect=lambda u:u in (urls['reused'],urls['inspection'])), patch.object(a,'public_cdn',return_value=True), patch.object(a,'fetch_package',side_effect=lambda u:None if u==urls['downloaded'] else (_ for _ in ()).throw(a.OriginalUnavailable(404))), patch.object(a,'package_path',side_effect=lambda u:root/('inspection' if u==urls['inspection'] else 'body')), patch.object(a,'inspect_static'):
                (root/'body').write_bytes(b'fixture')
                a.preserve_static()
                report=json.loads((root/'static_candidate_report.json').read_text())
                self.assertEqual(report['counts'],{'downloaded':1,'reused':2,'local_history':0,'missing':1,'ineligible':1})
                self.assertEqual(report['inspection_errors'],[urls['inspection']])
                self.assertEqual(report['candidates'],5)
                misses=json.loads((root/a.UPSTREAM_MISS_FILE).read_text());self.assertEqual(set(misses),{urls['missing']});self.assertEqual(misses[urls['missing']]['status'],404)
    def test_requested_scope_counts_only_selected_devices(self):
        import usage
        shared='https://apps.razer.com/synapse/assets/imgs/favicon/HUE_HUE.svg'
        resource='https://apps.razer.com/synapse/products/{}/mw/manifest.json'
        one,two=resource.format('153'),resource.format('678')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for selected in (frozenset(),frozenset({one})):
                with self.subTest(selected=selected),patch.multiple(a,ROOT=root,PACKAGE_INDEX=root/'absent',
                        PACKAGES={},STATIC_DISCOVERED={one,two,shared},STATIC_REVISIONS={},QUEUE=set(),WORKER_INVENTORIES={},
                        SHARED_REVISIONS={},STATIC_KNOWN={},APP_LAUNCHER_RESOURCES=set(),BUNDLED_LAUNCHER_BASES=set(),
                        BUNDLED_LAUNCHER_REVISIONS=set()),patch.object(a,'package_valid',return_value=False), \
                        patch.object(a,'static_managed',return_value=True),patch.object(a,'shared_current',return_value=False), \
                        patch.object(a,'acquisition_holds',return_value={shared}),patch.object(a,'public_cdn',return_value=True), \
                        patch.object(a,'fetch_package',side_effect=a.OriginalUnavailable(404)) as fetch, \
                        patch.dict(os.environ,{'MIRROR_REVIEW_SCOPE':'requested','MIRROR_INITIAL_ACQUISITION':'1' if not selected else '0'}), \
                        patch.object(usage,'requested_scope',return_value=selected):
                    a.preserve_static()
                    report=json.loads((root/'static_candidate_report.json').read_text())
                    self.assertEqual(set(report['outcomes']),{shared}|selected)
                    self.assertEqual(sum(report['counts'].values()),report['candidates'])
                    self.assertEqual(report['outside_scope'],2-len(selected))
                    self.assertEqual(report['recovery_holds'],1)
                    self.assertEqual([x.args[0] for x in fetch.call_args_list],list(selected))


class ObservedDeviceAcquisition(unittest.TestCase):
    def test_exact_candidates_and_no_implicit_alias(self):
        self.assertEqual(len(a.OBSERVED_DEVICE_RESOURCES),5)
        for url in a.OBSERVED_DEVICE_RESOURCES:
            self.assertIn(url,a.STATIC_DISCOVERED);self.assertTrue(a.static_managed(url));self.assertIsNotNone(a.package_url(url))
            self.assertIsNone(a.package_url(url+'?unknown=synthetic'))
        self.assertEqual(a.lighting_manifest_ids(a.OBSERVED_LIGHTING_170),('170','0','Product middleware'))
        self.assertNotIn(a.OBSERVED_LIGHTING_170,a.PUBLIC_NAVIGATION_ALIASES)
    def test_device_payload_validation(self):
        lighting=json.dumps({'vendorId':5426,'productId':170,'ledConfig':{'fixture':1}}).encode()
        a.validate_static_bytes(a.OBSERVED_LIGHTING_170,lighting)
        for invalid in (b'{}',lighting.replace(b'170',b'678'),b'<html>fixture</html>'):
            with self.assertRaises(ValueError):a.validate_static_bytes(a.OBSERVED_LIGHTING_170,invalid)
        png=b'\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR'+b'\x00\x00\x00\x01'*2+b'\x08\x02\x00\x00\x00'+b'\x00'*4
        avif=b'\x00\x00\x00\x14ftypavif\x00\x00\x00\x00avif'
        for url in a.OBSERVED_DASHBOARD_769:
            a.validate_static_bytes(url,png if url.endswith('.png') else avif)
            with self.assertRaises(ValueError):a.validate_static_bytes(url,b'<html>fixture</html>')
    def test_chroma_acquisition_navigation_exact_selector(self):
        url='https://apps.razer.com/release-patch-note/?org_app_name=chroma-app'
        import host_policy as h
        self.assertEqual(h.navigation(url),url.partition('?')[0])
        self.assertIsNone(h.navigation(url+'&unknown=fixture'))
        self.assertTrue(all(kind=='sha256' and pin==h.RELEASE_PIN
                            for _,kind,pin in h.release_candidates(url)))
        self.assertTrue(list(h.release_candidates(url)))
        self.assertEqual(list(h.release_candidates(url+'&unknown=fixture')),[])
        # Wrong-body rejection is exercised through HTTP in ReleaseNavigation.

class ObservedUIAcquisition(unittest.TestCase):
    def test_twelve_exact_candidates_and_private_boundaries(self):
        import graph_discovery as graph, recovery as recovery
        self.assertEqual(len(a.OBSERVED_UI_RESOURCES),12)
        self.assertEqual(len(a.OBSERVED_ALEXA_DEPENDENCIES),4)
        for url in a.OBSERVED_UI_RESOURCES:
            self.assertIn(url,a.STATIC_DISCOVERED); self.assertTrue(a.static_managed(url)); self.assertIsNotNone(a.package_url(url)); self.assertTrue(recovery.scope(url,{url}));self.assertNotIn(url,a.PUBLIC_NAVIGATION_ALIASES)
            self.assertIsNone(a.package_url(url+'?token=fixture'))
        for tail in ('login/','login.json','api/session.json','static/js/account-token.js','assets/device_id/fixture.png','unreviewed.json'):
            url=a.OBSERVED_SPLASH_ENTRY+tail
            self.assertIsNone(a.package_url(url));self.assertFalse(graph.allowed(url,{url}));self.assertFalse(recovery.scope(url,{url}))
    def test_literal_dependency_discovery(self):
        base=a.OBSERVED_SPLASH_ENTRY
        html=b'<html><head><link rel="manifest" href="manifest.json"><script src="static/js/main.fixture.js"></script></head><body><iframe src="/api/login"></iframe><script src="https://example.org/remote.js"></script></body></html>'
        with patch.multiple(a,STATIC_DISCOVERED=set(a.OBSERVED_UI_RESOURCES),STATIC_REVISIONS={},WORKER_INVENTORIES={}):
            a.validate_static_bytes(base,html); a.inspect_static(base,html)
            self.assertEqual(a.STATIC_DISCOVERED-set(a.OBSERVED_UI_RESOURCES),{base+'manifest.json',base+'static/js/main.fixture.js'})
            manifest=b'{"name":"Fixture","icons":[{"src":"assets/icon.png"},{"src":"/api/login.json"}],"start_url":"/account/"}'
            a.validate_static_bytes(base+'manifest.json',manifest);a.inspect_static(base+'manifest.json',manifest)
            self.assertIn(base+'assets/icon.png',a.STATIC_DISCOVERED); self.assertNotIn('https://apps.razer.com/account/',a.STATIC_DISCOVERED)
            worker=b'importScripts("./precache-manifest.abcdef1234.js"); importScripts("https://example.org/other.js");'
            a.inspect_static(base+'service-worker.js',worker)
            self.assertIn(base+'precache-manifest.abcdef1234.js',a.STATIC_DISCOVERED)
            revision='a'*32
            precache=('self.__precacheManifest = (self.__precacheManifest || []).concat('+json.dumps([{'url':'./static/css/main.css','revision':revision}])+');').encode()
            a.inspect_static(base+'precache-manifest.abcdef1234.js',precache)
            self.assertEqual(a.STATIC_REVISIONS[base+'static/css/main.css'],{revision});self.assertIn(base+'static/css/main.css',a.WORKER_INVENTORIES[base+'service-worker.js'])
            self.assertNotIn('https://example.org/remote.js',a.STATIC_DISCOVERED)
    def test_scoped_js_media_literals(self):
        base=a.OBSERVED_ALEXA_CARD
        script=b'var a="static/media/new.abcdef.gif",b="/synapse/alexa-card/static/media/icon.svg",c="./static/media/font.woff2",d="/other/static/media/escape.gif",e="static/media/account-token.gif",f="static/media/secret.gif?token=x",g="../static/media/guess.gif";'
        with patch.object(a,'STATIC_DISCOVERED',set(a.OBSERVED_UI_RESOURCES)):
            a.inspect_static(base+'static/js/main.js',script)
            self.assertEqual(a.STATIC_DISCOVERED-set(a.OBSERVED_UI_RESOURCES),{base+'static/media/'+n for n in ('new.abcdef.gif','icon.svg','font.woff2')})
    def test_media_size_bound_and_gif_validation(self):
        with patch.object(a,'STATIC_DISCOVERED',set(a.OBSERVED_UI_RESOURCES)),patch.object(a,'UI_JS_LIMIT',8):
            a.inspect_static(a.OBSERVED_ALEXA_CARD+'static/js/main.js',b'"static/media/new.gif"')
            self.assertEqual(a.STATIC_DISCOVERED,set(a.OBSERVED_UI_RESOURCES))
        for url in a.OBSERVED_ALEXA_DEPENDENCIES:
            if url.endswith('.gif'):
                a.validate_static_bytes(url,b'GIF89a'+b'fixture')
                with self.assertRaises(ValueError):a.validate_static_bytes(url,b'<html>not gif</html>')
    def test_asset_index_literal_evidence_only(self):
        body=b'"/synapse/assets/index.json?buildX=private-fixture";"/synapse/assets/index.json?token=secret-fixture";"/synapse/assets/index.json?"+dynamic;"/other/index.json?guess=1"'
        self.assertEqual(a.asset_index_source_evidence(body),{'buildX'})
        with patch.object(a,'UI_JS_LIMIT',2):self.assertEqual(a.asset_index_source_evidence(body),set())
    def test_asset_index_report_reads_verified_sources_only(self):
        from unittest.mock import Mock
        good='https://apps.razer.com/alisha/static/js/main.fixture.js'; bad='https://apps.razer.com/alisha/static/js/bad.js';other='https://apps.razer.com/other/main.js'
        with tempfile.TemporaryDirectory() as td:
            file=Path(td)/'fixture.js';file.write_bytes(b'"/synapse/assets/index.json?buildX=secret-fixture"')
            with patch.multiple(a,PACKAGES={good:{},bad:{},other:{}},package_valid=Mock(side_effect=lambda u:u==good),package_path=Mock(return_value=file),logger=Mock()):
                a.report_asset_index_sources(); a.package_path.assert_called_with(good)
                args=a.logger.info.call_args.args;self.assertEqual(args[1:],(1,1,'buildX'));self.assertNotIn('secret-fixture',str(args))
                loader='https://apps.razer.com/synapse/assets/js/manifest.js'
                main='https://apps.razer.com/alisha/static/js/main.fixture.js'
                worker='https://apps.razer.com/alisha/workers/compiled-background-worker.js'
                a.PACKAGES={u:{} for u in [loader,main,worker,*('https://apps.razer.com/alisha/static/js/t-'+str(i)+'.js' for i in range(30))]}
                a.package_valid.reset_mock(); a.package_valid.side_effect=lambda u:True
                a.report_asset_index_sources()
                self.assertEqual({c.args[0] for c in a.package_valid.call_args_list[:3]},{loader,main,worker})
                self.assertEqual(a.package_valid.call_count,16)
    def test_type_and_private_html_rejection(self):
        for url,body in ((a.OBSERVED_SPLASH_ENTRY,b'<html><input type="password"></html>'),(a.OBSERVED_SPLASH_ENTRY,b'<html><meta name="csrf-token" content="fixture"></html>'),(a.OBSERVED_ALEXA_CARD,b'not html'),('https://apps.razer.com/systray/right/manifest.json',b'{}'),('https://apps.razer.com/systray/left/service-worker.js',b'<html>not JS</html>'),('https://apps.razer.com/systray/right/favicon.ico',b'fake')):
            with self.assertRaises(ValueError):a.validate_static_bytes(url,body)
        a.validate_static_bytes(a.OBSERVED_ALEXA_CARD,b'<!doctype html><html><head></head></html>')
        a.validate_static_bytes('https://apps.razer.com/systray/left/favicon.ico',b'\x00\x00\x01\x00\x01\x00'+b'fixture')
    def test_original_fetch_no_credentials_no_replacement(self):
        from unittest.mock import Mock
        url=a.OBSERVED_SPLASH_ENTRY;body=b'<!doctype html><html><head></head><body>Original fixture</body></html>'
        headers={'Content-Type':'text/html','Content-Length':str(len(body))}
        response=Mock(status=200);response.getheader.side_effect=lambda k,default=None:headers.get(k,default);response.read.side_effect=[body,b'']
        conn=Mock();conn.sock.getpeername.return_value=('8.8.8.8',443);conn.getresponse.return_value=response
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch.multiple(a,ROOT=root,RESOURCE_ROOT=root,PACKAGE_INDEX=root/'package_integrity.json',PACKAGES={}),patch.object(a.socket,'getaddrinfo',return_value=[(None,None,None,None,('8.8.8.8',443))]),patch.object(a.http.client,'HTTPSConnection',return_value=conn),patch('operation.reserve'):
                a.fetch_package(url);self.assertEqual(a.package_path(url).read_bytes(),body);self.assertEqual(a.PACKAGES[url]['sha256'],hashlib.sha256(body).hexdigest())
                args,kw=conn.request.call_args;self.assertEqual(args,('GET','/razer-id-splash-screen/'));self.assertNotIn('Cookie',kw['headers']);self.assertNotIn('Authorization',kw['headers'])
                headers['Set-Cookie']='fixture=private';response.read.side_effect=[body,b'']
                with self.assertRaises(OSError):a.fetch_package(url)
                self.assertEqual(a.package_path(url).read_bytes(),body)
                headers.pop('Set-Cookie');response.status=302
                with self.assertRaises(OSError):a.fetch_package(url)
                self.assertEqual(a.package_path(url).read_bytes(),body)

class ReleaseNotesAcquisition(unittest.TestCase):
    def test_independent_manifest_candidates(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); syn=root/'syn.json'; chroma=root/'chr.json'
            syn.write_text(json.dumps({'version':'0.0.90','buildVersion':'2612010001'}))
            chroma.write_text(json.dumps({'version':'0.0.65','buildVersion':'2612020002'}))
            with patch.object(a,'RELEASE_NOTES_URLS',set()),patch.object(a,'package_valid',return_value=True),patch.object(a,'package_path',side_effect=lambda u:chroma if '/chroma-app/' in u else syn):
                a.register_current_release_notes_version()
                self.assertEqual(a.RELEASE_NOTES_URLS,{'https://apps.razer.com/api/release-notes?version=4.0.90.2612010001&app=synapse&os=windows','https://apps.razer.com/api/release-notes?version=4.0.65.2612020002&app=chroma&os=windows'})
                chroma.write_text(json.dumps({'version':'1.0.180','buildVersion':'2612020002'}));a.RELEASE_NOTES_URLS.clear();a.register_current_release_notes_version();self.assertEqual(len(a.RELEASE_NOTES_URLS),1)
    def test_chroma_fetch_exact_original_bytes(self):
        from unittest.mock import Mock
        body=b'{"title":"Synthetic Chroma fixture","firstPost":"Synthetic original response"}'
        response=Mock(status=200); response.getheader.side_effect=lambda k,default=None:{'Content-Type':'application/json','Content-Length':str(len(body))}.get(k,default);response.read.return_value=body
        conn=Mock();conn.sock.getpeername.return_value=('8.8.8.8',443);conn.getresponse.return_value=response
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with patch.multiple(a,ROOT=root,RESOURCE_ROOT=root,API_INDEX=root/'api_integrity.json',API_RECORDS={}),patch.object(a.socket,'getaddrinfo',return_value=[(None,None,None,None,('8.8.8.8',443))]),patch.object(a.http.client,'HTTPSConnection',return_value=conn):
                a.fetch_api(a.CHROMA_RELEASE_NOTES_URL)
                self.assertEqual(a.api_path(a.CHROMA_RELEASE_NOTES_URL).read_bytes(),body)
                self.assertEqual(a.exact_api(a.CHROMA_RELEASE_NOTES_URL)[0],body)
                self.assertEqual(a.API_RECORDS[a.CHROMA_RELEASE_NOTES_URL]['sha256'],hashlib.sha256(body).hexdigest())
                args,kw=conn.request.call_args;self.assertEqual(args,('GET','/api/release-notes?version=4.0.63.2610281118&app=chroma&os=windows'));self.assertNotIn('Cookie',kw['headers']);self.assertNotIn('Authorization',kw['headers'])
                # Unavailable response cannot replace the verified local original.
                response.status=404
                with self.assertRaises(OSError):a.fetch_api(a.CHROMA_RELEASE_NOTES_URL)
                self.assertEqual(a.api_path(a.CHROMA_RELEASE_NOTES_URL).read_bytes(),body)
    def test_unregistered_release_never_fetched(self):
        unknown=a.CHROMA_RELEASE_NOTES_URL.replace('4.0.63.2610281118','4.0.99.999')
        with patch.object(a.socket,'getaddrinfo') as dns:
            with self.assertRaises(ValueError):a.fetch_api(unknown)
            dns.assert_not_called()
        for q in ('app=chroma&os=windows&token=synthetic','app=chroma&app=synapse&os=windows','app=other&os=windows'):
            self.assertIsNone(a.api_url('https://apps.razer.com/api/release-notes?'+q))
    def test_release_notes_validation(self):
        for b in (b'[]',b'{"title":"","firstPost":"valid"}',b'{"title":"x","firstPost":"y","extra":"z"}',b'<html>not json</html>'):
            with self.assertRaises(ValueError):a.validate_api(a.CHROMA_RELEASE_NOTES_URL,b)


class StaticResourceReuse(unittest.TestCase):
    def test_preload_preserves_original_revision_record_before_rewrite(self):
        base='https://apps.razer.com/systray/left/'
        worker=base+'service-worker.js'; precache=base+'precache-manifest.12345678.js'; asset=base+'static/js/fixture.js'
        rev='1'*20; qualified=asset+'?__WB_REVISION__='+rev; other=asset+'?__WB_REVISION__='+'2'*20
        body=b'var fixture = 1;'; declarations=('self.__precacheManifest = (self.__precacheManifest || []).concat('+json.dumps([{'url':'./static/js/fixture.js','revision':rev}])+');').encode()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); idx=root/'package_integrity.json'; records={}
            for u,b in ((worker,b'importScripts("./precache-manifest.12345678.js");'),(precache,declarations),(asset,body),(qualified,body),(other,body)):
                path=root/'apps.razer.com'/(hashlib.sha256(u.encode()).hexdigest()+'.resource');path.parent.mkdir(exist_ok=True);path.write_bytes(b)
                records[u]={'source':u,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'content_type':'application/javascript'}
            idx.write_text(json.dumps(records))
            with patch.multiple(a,ROOT=root,RESOURCE_ROOT=root,PACKAGE_INDEX=idx,PACKAGES={},STATIC_DISCOVERED=set(a.STATIC_DISCOVERED),STATIC_REVISIONS={},WORKER_INVENTORIES={},SHARED_REVISIONS={}):
                self.assertIsNone(a.package_url(qualified));a.preload_dynamic_package_records()
                self.assertEqual(a.static_revision_lookup(qualified),qualified);self.assertNotIn(other,a.PACKAGES)
                a.atomic_write(idx,json.dumps(a.PACKAGES).encode());self.assertIn(qualified,json.loads(idx.read_text()))
                a.package_path(qualified).write_bytes(b'corrupted');self.assertIsNone(a.static_revision_lookup(qualified))
                idx.write_text(json.dumps(records));a.PACKAGES.clear();a.STATIC_REVISIONS.clear();a.package_path(precache).write_bytes(b'corrupt')
                a.preload_dynamic_package_records();self.assertNotIn(qualified,a.PACKAGES)
    def test_thx_short_revision_pin_when_independently_declared(self):
        base='https://apps.razer.com/sophie/static/js/main.0dad7d2f.chunk.js'
        rev='f4ed9359e7dfc1a0ebd8';qualified=base+'?__WB_REVISION__='+rev
        digest='73f4776b2deb984b9c40537ee053a6c2587078d80d532be9aefaf4ea4cdef60c'
        self.assertEqual(a.ORIGIN_REVISION_ALIASES[qualified],digest)
        # Do not expand the fixed startup historical inventory: the live
        # declaration is admitted only when independently registered.
        self.assertNotIn(rev,a.STATIC_REVISIONS.get(base,set()))
        with patch.multiple(a,STATIC_DISCOVERED={*a.STATIC_DISCOVERED,base},STATIC_REVISIONS={base:{rev}},PACKAGES={base:{'sha256':digest}}),patch.object(a,'package_valid',side_effect=lambda url:url==base):
            self.assertEqual(a.static_revision_lookup(qualified),base)
            self.assertIsNone(a.static_revision_lookup(base+'?__WB_REVISION__='+'0'*20))
            a.PACKAGES[base]['sha256']='0'*64
            self.assertIsNone(a.static_revision_lookup(qualified))

    def test_confirmed_miss_expiry_and_exact_scope(self):
        u=next(iter(a.OBSERVED_DEVICE_RESOURCES)); other='https://apps.razer.com/api/login'
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); f=root/a.UPSTREAM_MISS_FILE
            f.write_text(json.dumps({u:{'status':404,'observed':1000},other:{'status':404,'observed':1000}}))
            with patch.object(a.time,'time',return_value=1299):
                self.assertEqual(a.maintenance_miss(u,root),404);self.assertIsNone(a.maintenance_miss(u+'?filter=fixture',root));self.assertIsNone(a.maintenance_miss(other,root))
            for now in (999,1300):
                with patch.object(a.time,'time',return_value=now):self.assertIsNone(a.maintenance_miss(u,root))
            f.write_text(json.dumps({u:{'status':403,'observed':1000}}))
            with patch.object(a.time,'time',return_value=1001):self.assertIsNone(a.maintenance_miss(u,root))
            f.write_text('invalid');self.assertIsNone(a.maintenance_miss(u,root))
    def test_package_unavailability_cooldown_preserves_exact_reasons(self):
        from unittest.mock import Mock
        urls={'https://apps.razer.com/favicon.ico':a.OriginalUnavailable(404),
              a.SIGNED_FLAGS_URL:OSError('Unexpected or nonpublic application response'),
              'https://apps.razer.com/release-notes/sophie-lite/v_1_8_0_0':OSError('Unexpected original response HTTP 403')}
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);fetch=Mock(side_effect=lambda u: (_ for _ in ()).throw(urls[u]))
            with patch.multiple(a,ROOT=root,PACKAGE_INDEX=root/'absent',QUEUE=set(urls),KNOWN_ADDITIONAL=set(),EXPECTED={},PACKAGES={},STATIC_DISCOVERED=set()), patch.object(a,'static_managed',return_value=False),patch.object(a,'package_valid',return_value=False),patch.object(a,'public_cdn',return_value=True),patch.object(a,'fetch_package',fetch),patch.object(a.time,'time',return_value=100000):
                a.preserve_packages();self.assertEqual(fetch.call_count,3)
                records=json.loads((root/a.PACKAGE_UNAVAILABLE_FILE).read_text());self.assertEqual({v['reason'] for v in records.values()},{'upstream_404','upstream_403','unvalidated_public_response'})
                a.preserve_packages();self.assertEqual(fetch.call_count,3)
                with patch.object(a.time,'time',return_value=100000+a.RETRY_EVIDENCE_SECONDS):a.preserve_packages()
                self.assertEqual(fetch.call_count,6)
                with patch.object(a,'package_valid',return_value=True):
                    with patch.object(a,'PACKAGES',{u:{'metadata_version':1} for u in urls}):a.preserve_packages()
                self.assertEqual(json.loads((root/a.PACKAGE_UNAVAILABLE_FILE).read_text()),{})

    def test_historical_revision_retry_expiry_and_reason_persistence(self):
        from unittest.mock import Mock
        base='https://apps.razer.com/sophie/index.html';rev='a'*32;qualified=base+'?__WB_REVISION__='+rev
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);fetch=Mock(side_effect=ValueError('Declared asset revision mismatch'))
            fields=dict(ROOT=root,PACKAGE_INDEX=root/'absent',PACKAGES={},STATIC_DISCOVERED={base},STATIC_REVISIONS={base:{rev}},QUEUE=set(),WORKER_INVENTORIES={},STATIC_KNOWN={},SHARED_REVISIONS={},PUBLIC_NAVIGATION_ALIASES={},PROFILE_MENU_PRIORITY={},PATCH_NOTE_PRIORITY={},GUEST_PRIORITY={},BUNDLED_LAUNCHER_BASES=set(),BUNDLED_LAUNCHER_REVISIONS=set(),BUNDLED_LAUNCHER_SCOPES=set(),APP_LAUNCHER_RESOURCES=set(),PROFILE_MENU_SCOPED=set(),PROFILE_MENU_SHARED=set(),PATCH_NOTE_SCOPED=set(),PATCH_NOTE_SHARED=set(),GUEST_SCOPED=set(),GUEST_SHARED=set())
            with patch.multiple(a,**fields),patch.object(a,'static_managed',return_value=True),patch.object(a,'package_valid',return_value=False),patch.object(a,'shared_current',side_effect=lambda u:u==base),patch.object(a,'public_cdn',return_value=True),patch.object(a,'fetch_package',fetch),patch.object(a,'package_path',return_value=root/'body'),patch.object(a,'inspect_static'),patch.object(a,'static_revision_lookup',return_value=None),patch.object(a,'recover_archived_revision',return_value=False),patch.object(a.time,'time',return_value=100000):
                (root/'body').write_bytes(b'<html>fixture</html>');a.preserve_static();fetch.assert_called_once_with(qualified)
                record=json.loads((root/'static_candidate_report.json').read_text())['deferred_revisions'];self.assertEqual(record[0]['reason'],'historical_digest_mismatch');self.assertEqual(record[0]['observed'],100000)
                a.preserve_static();self.assertEqual(fetch.call_count,1);self.assertEqual(json.loads((root/'static_candidate_report.json').read_text())['deferred_revisions'],record)
                with patch.object(a.time,'time',return_value=100000+a.RETRY_EVIDENCE_SECONDS):a.preserve_static()
                self.assertEqual(fetch.call_count,2)
                with patch.object(a,'recover_archived_revision',return_value=True):a.preserve_static()
                self.assertEqual(json.loads((root/'static_candidate_report.json').read_text())['deferred_revisions'],[])

    def test_filter_name_and_shape_not_value(self):
        detail=a.public_json_query_details('filter=private-selector-1&unknown-private=private-value')
        self.assertIn('filter:other:18:encoded=False:selector=identifier',detail);self.assertNotIn('private',detail)
        self.assertIsNone(a.package_url(a.SHARED_INDEX+'?filter=private-selector-1'))


class AssetIndex(unittest.TestCase):
    URL=a.SHARED_INDEX+'?filter=/synapse/assets/js'
    PATH='/synapse/assets/index.json?filter=/synapse/assets/js'
    BODY=b'[{"url":"/synapse/assets/js/fixture.js","revision":"11111111111111111111111111111111"}]'

    def test_exact_literal_selector_only(self):
        for quote in (b'"',b"'",b'`'):
            for ref in (self.URL,self.PATH):
                self.assertEqual(a.declared_asset_filters(quote+ref.encode()+quote),{self.URL})
        variants=[self.PATH+'&token=private-fixture',self.PATH+'#x',self.PATH+'/../',self.PATH.replace('/js','/%6as'),self.PATH.replace('/js','/account'),self.PATH.replace('/js','/js/private'), 'https://evil.example'+self.PATH,'//evil.example'+self.PATH,self.PATH+'${secret}']
        for ref in variants:
            self.assertEqual(a.declared_asset_filters(b'"'+ref.encode()+b'"'),set(),ref)
        with patch.object(a,'UI_JS_LIMIT',2): self.assertEqual(a.declared_asset_filters(b'"'+self.PATH.encode()+b'"'),set())

    def test_fixed_selector_not_arbitrary_or_live_recovery(self):
        import host_policy as host
        self.assertTrue(a.package_url(self.URL)); self.assertTrue(a.static_managed(self.URL))
        self.assertIsNone(host.recoverable(self.URL))
        for u in (self.URL+'&filter=/synapse/assets/css',self.URL+'#x',self.URL.replace('/js','/../js'),self.URL.replace('/js','/token'),self.URL.replace('https:','http:'),self.URL.replace('apps.razer.com','evil.example')):
            self.assertIsNone(a.package_url(u),u)
        with patch.object(a.socket,'getaddrinfo') as dns:
            with self.assertRaises(OSError): a.fetch_package(self.URL)
            dns.assert_not_called()

    def test_original_response_shape_and_isolation(self):
        before=dict(a.SHARED_REVISIONS)
        a.validate_static_bytes(self.URL,self.BODY)
        a.validate_static_bytes(self.URL,b'[]')  # an authentic empty selection is valid
        self.assertEqual(a.SHARED_REVISIONS,before)
        for body in (b'<html>login</html>',b'{}',b'[{"url":"/synapse/assets/js/a.js","revision":"x"}]',self.BODY.replace(b'fixture.js',b'../fixture.js'),self.BODY.replace(b'fixture.js',b'fixture.js?token=x'),self.BODY.replace(b'fixture.js',b'account.js'),self.BODY.replace(b'fixture.js',b'fixture.js","user":"x'),self.BODY.replace(b'"url":',b'"url":"x","url":'),self.BODY[:-1]+b','+self.BODY[1:]):
            with self.assertRaises(ValueError,msg=str(body)): a.validate_static_bytes(self.URL,body)
        with patch.object(a,'FILTER_INDEX_LIMIT',2):
            with self.assertRaises(ValueError): a.validate_static_bytes(self.URL,self.BODY)

    def test_preservation_exact_original_then_reuse(self):
        from unittest.mock import Mock
        response=Mock(status=200); headers={'Content-Type':'application/json','Content-Length':str(len(self.BODY))}
        response.getheader.side_effect=lambda k,default=None:headers.get(k,default);response.read.side_effect=[self.BODY,b'']
        conn=Mock();conn.sock.getpeername.return_value=('8.8.8.8',443);conn.getresponse.return_value=response
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); idx=root/'package_integrity.json'
            with patch.multiple(a,ROOT=root,RESOURCE_ROOT=root,PACKAGE_INDEX=idx,PACKAGES={}),patch.object(a.socket,'getaddrinfo',return_value=[(None,None,None,None,('8.8.8.8',443))]),patch.object(a.http.client,'HTTPSConnection',return_value=conn),patch('operation.reserve'):
                self.assertEqual(a.preserve_declared_asset_filters({self.URL,self.URL+'&token=x'},True),{self.URL:'downloaded'})
                self.assertEqual(a.package_path(self.URL).read_bytes(),self.BODY)
                self.assertEqual(a.PACKAGES[self.URL]['sha256'],hashlib.sha256(self.BODY).hexdigest())
                self.assertNotIn(a.SHARED_INDEX,a.PACKAGES)
                method,target=conn.request.call_args.args; self.assertEqual((method,target),('GET',self.PATH))
                self.assertFalse({'Cookie','Authorization'} & conn.request.call_args.kwargs['headers'].keys())
                self.assertEqual(a.preserve_declared_asset_filters({self.URL},True),{self.URL:'reused'})
                self.assertEqual(conn.request.call_count,1)
                a.PACKAGES.clear();a.preload_dynamic_package_records();self.assertTrue(a.shared_current(self.URL))

    def test_no_fabrication_when_origin_unavailable(self):
        with patch.object(a,'shared_current',return_value=False),patch.object(a,'fetch_package',side_effect=a.OriginalUnavailable(404)) as fetch:
            self.assertEqual(a.preserve_declared_asset_filters({self.URL},False),{self.URL:'deferred'});fetch.assert_not_called()
            self.assertEqual(a.preserve_declared_asset_filters({self.URL},True),{self.URL:'upstream_404'})
            fetch.assert_called_once_with(self.URL,declared_filter=True)
            self.assertEqual(a.preserve_declared_asset_filters(set(),True),{})

    def test_source_inspection_only_verified_docs(self):
        from unittest.mock import Mock
        good='https://apps.razer.com/alisha/static/js/main.fixture.js'; bad='https://apps.razer.com/alisha/static/js/bad.js'
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); f=root/'good'; f.write_bytes(b'"'+self.PATH.encode()+b'";"/api/";"/synapse/assets/index.json?filter=private-fixture"')
            with patch.multiple(a,PACKAGES={good:{},bad:{}},package_valid=Mock(side_effect=lambda u:u==good),package_path=Mock(return_value=f),logger=Mock()):
                self.assertEqual(a.report_asset_index_sources(),{self.URL});self.assertEqual([c.args[0] for c in a.package_path.call_args_list],[good,good])
                self.assertNotIn('private-fixture',str(a.logger.info.call_args_list))
                self.assertIn('exact literal documents=%d',str(a.logger.info.call_args_list))


import hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import acquisition as a
import resource_history as r

class ResourceHistory(unittest.TestCase):
    def test_expected_registration_and_selection(self):
        url=next(u for u in r.ORIGINAL_EXPECTED if 'RazerAppEngineSetup-' in u)
        self.assertEqual(len(r.ORIGINAL_EXPECTED),55)
        self.assertTrue(a.installation_url(url))
        self.assertFalse(a.primary_application(url))
        with patch.object(a,'capture_package') as capture:
            r.register_expected()
            self.assertIn(url,[c.args[0] for c in capture.call_args_list])
        with tempfile.TemporaryDirectory() as d, patch.multiple(a,PACKAGE_INDEX=Path(d)/'absent',QUEUE=set(),KNOWN_ADDITIONAL=set(),EXPECTED={url:227232264}), patch.object(a,'package_valid',return_value=False), patch.object(a,'public_cdn',return_value=True),patch.object(a,'fetch_package') as fetch:
            a.preserve_packages()
            fetch.assert_called_once_with(url)
    def test_report(self):
        url=next(iter(r.ORIGINAL_EXPECTED))
        with tempfile.TemporaryDirectory() as d, patch.multiple(a,ROOT=Path(d),EXPECTED={url:123,'https://invalid.example/a.exe':5}),patch.object(a,'package_valid',side_effect=lambda u:u==url):
            r.report_coverage()
            report=json.loads((Path(d)/'expected_package_coverage.json').read_text())
            self.assertEqual(report['counts'],{'verified':1,'ineligible':1})
            self.assertEqual(report['original_counts'],{'verified':1})
    def test_pinned_archive_only(self):
        url='https://apps.razer.com/alisha/workers/compiled-background-worker.js.map'
        body=b'{"version":3,"sources":[],"mappings":""}'
        digest=hashlib.sha256(body).hexdigest()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); resources=root/'Resources'; resources.mkdir(); inbox=root/'Historical_Inbox'; inbox.mkdir(); archive=resources/'application_snapshots'
            source=inbox/(digest+'.resource'); source.write_bytes(body)
            with patch.multiple(a,ROOT=root,RESOURCE_ROOT=resources,STATIC_ARCHIVE=archive,OBSERVED_STATIC_HASHES={url:digest},STATIC_KNOWN={url:(digest,len(body),{'Content-Type':'application/json'})}),patch.object(r,'reserve'):
                active=a.package_path(url); active.parent.mkdir(); active.write_bytes(b'existing')
                r.import_local_history()
                dest=archive/hashlib.sha256(url.encode()).hexdigest()/digest
                self.assertEqual((dest/'original.resource').read_bytes(),body)
                self.assertEqual(active.read_bytes(),b'existing')
                meta=(dest/'metadata.json').read_bytes()
                r.import_local_history(); self.assertEqual((dest/'metadata.json').read_bytes(),meta)
                source.write_bytes(b'x'*len(body)); r.import_local_history()
                self.assertEqual((dest/'original.resource').read_bytes(),body)
                source.unlink(); source.symlink_to(active); r.import_local_history()
                self.assertEqual(active.read_bytes(),b'existing')
                source.unlink(); source.write_bytes(body); (dest/'original.resource').write_bytes(b'conflict'); r.import_local_history()
                self.assertEqual((dest/'original.resource').read_bytes(),b'conflict')
