"""Diagnostics functionality validation."""

import contextlib, hashlib, http.client, io, json, socket, ssl, tempfile, threading, unittest, os
from pathlib import Path
from unittest.mock import patch
import external_tls as p, diagnostics as d, server
from tools import verify_tls as v

class RuntimeDiagnostics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.root=Path(cls.tmp.name); cls.tls=cls.root/'tls'
        p.issue(cls.root/'ca',cls.tls)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def setUp(self):
        self.tmpdata=tempfile.TemporaryDirectory(); self.addCleanup(self.tmpdata.cleanup)
        root=Path(self.tmpdata.name); self.host='apps.razer.com'; self.path='/synapse/dashboard/service-worker.js'; self.body=b'original public script'
        url='https://'+self.host+self.path; f=root/self.host/(hashlib.sha256(url.encode()).hexdigest()+'.resource'); f.parent.mkdir(); f.write_bytes(self.body)
        self.file=f
        for idx in server.INDEXES:(root/idx).write_text('{}')
        (root/'package_integrity.json').write_text(json.dumps({url:{'source':url,'bytes':len(self.body),'sha256':hashlib.sha256(self.body).hexdigest()}}))
        self.patches=[patch.object(server,'ROOT',root),patch.object(server,'OVERLAY_ENABLED',False)]
        for q in self.patches:q.start();self.addCleanup(q.stop)
        mode=patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'1','MIRROR_FEEDBACK_DIR':str(root/'feedback')});mode.start();self.addCleanup(mode.stop)
        self.events=[]; self.capture=patch.object(d,'emit',side_effect=lambda event,**fields:self.events.append(dict(event=event,**fields)));self.capture.start();self.addCleanup(self.capture.stop)
        self.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);self.ctx.load_verify_locations(cafile=str(self.tls/'ca.crt'))
        self.srv=d.DiagnosticTLS(('127.0.0.1',0),p.ExternalTLS(self.tls));self.t=threading.Thread(target=self.srv.serve_forever,daemon=True);self.t.start();self.addCleanup(self.stop)
    def stop(self):self.srv.shutdown();self.srv.server_close();self.t.join()
    def req(self,target=None,headers=None,method='GET',body=None,host=None):
        c=v.DirectHTTPS(host or self.host,'127.0.0.1',self.ctx,port=self.srv.server_port)
        try:
            c.request(method,target or self.path,body=body,headers={'Host':host or self.host,**(headers or {})});r=c.getresponse();result=r.status,r.read()
        finally:c.close()
        # Wait for handler completion without timing-dependent assertions.
        import time
        for _ in range(100):
            if self.events and self.events[-1]['event']=='http':break
            time.sleep(.01)
        return result
    def event(self):return self.events[-1]
    def test_kinesis_diagnostic_path_privacy_and_local_denial(self):
        import hosting, log_display, summarize
        host='kinesis-debug-api.razerapi.com'
        self.srv.RequestHandlerClass=hosting.Handler
        # Exercise both native and detailed production reporting with synthetic secrets.
        with patch.object(d,'describe',hosting.describe):
            for enabled in ('0','1'):
                with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':enabled}):
                    for method,target,root in (
                        ('GET','/',True),('POST','/',True),
                        ('GET','/?token=private-query-fixture',False),
                        ('POST','/api/private-path-fixture?token=private-query-fixture',False),
                        ('GET','/ordinary-looking-route',False),
                        ('OPTIONS','/',True)):
                        with self.subTest(enabled=enabled,method=method,target=target):
                            self.events.clear()
                            headers={'Authorization':'Bearer private-header-fixture','Cookie':'private-cookie-fixture'}
                            self.assertEqual(self.req(target,headers,method,b'private-body-fixture' if method=='POST' else None,host),(403,b''))
                            row=self.event();self.assertEqual(row['category'],'diagnostic_host_blocked')
                            self.assertEqual(row['host'],host);self.assertIsNone(row['public_path'])
                            self.assertEqual(row.get('diagnostic_endpoint_observed'), '/' if root else None)
                            row=dict(row,schema=1,utc='2026-12-16T00:00:00+00:00')
                            msg=log_display.console_diagnostic(row)
                            self.assertIn(log_display.TELEMETRY_LABELS[host],msg)
                            self.assertEqual('observed endpoint=https://'+host+'/' in msg,root)
                            for secret in ('private-query-fixture','private-path-fixture','private-header-fixture','private-cookie-fixture','private-body-fixture','ordinary-looking-route'):
                                self.assertNotIn(secret,json.dumps(row)+msg)
                            if not root:self.assertIn('[telemetry route protected]',msg)
                            f=server.ROOT/'report.log';f.write_text(msg+'\n')
                            r=summarize.complete(f)
                            self.assertEqual(r['operational']['http_categories'],{'diagnostic_host_blocked':1})
                            self.assertEqual(r['operational']['http_hosts'],{host:1})
                            self.assertEqual(r['operational']['unresolved_public_base_count'],0)
                            if enabled=='1':
                                f.write_text(json.dumps(row)+'\n');self.assertEqual(summarize.complete(f)['malformed_records'],0)
        # Expect: 100-continue must be denied before the body is sent.
        self.events.clear()
        with self.ctx.wrap_socket(socket.create_connection(self.srv.server_address,timeout=5),server_hostname=host) as conn:
            conn.sendall(b'POST /api/private-path-fixture HTTP/1.1\r\nHost: kinesis-debug-api.razerapi.com\r\nContent-Length: 128\r\nExpect: 100-continue\r\n\r\n')
            response=b''
            while True:
                b=conn.recv(4096)
                if not b:break
                response+=b
        self.assertIn(b'403 Forbidden',response);self.assertNotIn(b'100 Continue',response)
        self.assertEqual(response.split(b'\r\n\r\n',1)[1],b'')
        self.assertNotIn('private-path-fixture',json.dumps(self.events))
    def test_all_telemetry_hosts_denied_without_payload_dispatch(self):
        import hosting,log_display,summarize,bypass,time
        self.srv.RequestHandlerClass=hosting.Handler
        aws=log_display.AWS_KINESIS_HOSTS;ec=log_display.EC_SERVICE_LOG_HOST
        self.assertFalse(p.OBSERVATION_HOSTS & bypass.TUNNEL_HOSTS)
        self.assertFalse(p.OBSERVATION_HOSTS & set(p.NAMES))
        self.assertEqual(p.OBSERVATION_HOSTS,set(log_display.TELEMETRY_PURPOSES))
        with patch.object(d,'describe',hosting.describe),patch.object(hosting.Handler,'do_POST',side_effect=AssertionError('body dispatched')),patch.object(hosting.feedback,'submit',side_effect=AssertionError('vault submission')),patch.object(hosting.feedback,'diagnostic') as feedback_log:
            for enabled in ('0','1'):
                with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':enabled}):
                    for host in sorted(p.OBSERVATION_HOSTS):
                        for target,header,expected,operation in (
                            ('/','Kinesis_20131202.PutRecord','/', 'PutRecord' if host in aws else None),
                            ('/','Kinesis_20131202.PutRecords','/', 'PutRecords' if host in aws else None),
                            ('/','private-header-fixture','/',None),
                            ('/?token=private-query-fixture','Kinesis_20131202.PutRecord',None,None),
                            ('//','Kinesis_20131202.PutRecord',None,None),
                            ('/private-path-fixture','Kinesis_20131202.PutRecords',None,None),
                            (log_display.EC_SERVICE_LOG_PATH,'Kinesis_20131202.PutRecord',log_display.EC_SERVICE_LOG_PATH if host==ec else None,None)):
                            with self.subTest(host=host,target=target,enabled=enabled):
                                self.events.clear();headers={'X-Amz-Target':header,'Authorization':'Bearer private-secret-fixture','Cookie':'private-cookie-fixture'}
                                self.assertEqual(self.req(target,headers,'POST',b'private-body-fixture',host),(403,b''))
                                row=self.event();self.assertEqual(row['category'],'diagnostic_host_blocked');self.assertIsNone(row['public_path']);self.assertEqual(row.get('diagnostic_endpoint_observed'),expected);self.assertEqual(row.get('diagnostic_operation'),operation)
                                msg=log_display.console_diagnostic(dict(row,schema=1,utc='2026-12-16T00:00:00+00:00'))
                                self.assertIn(log_display.TELEMETRY_LABELS[host],msg);self.assertIn(log_display.TELEMETRY_LOG_REFERENCES[host],msg)
                                self.assertEqual('observed endpoint=https://' in msg,expected is not None)
                                self.assertEqual('operation=' in msg,operation is not None)
                                self.assertNotIn('private-',json.dumps(row)+msg)
                                f=server.ROOT/'report.log';f.write_text(msg+'\n');report=summarize.complete(f)['operational']
                                self.assertEqual(report['http_categories'],{'diagnostic_host_blocked':1});self.assertEqual(report['http_hosts'],{host:1})
                        # Send headers only: no 100 response, no body dispatch, empty 403.
                        self.events.clear()
                        with self.ctx.wrap_socket(socket.create_connection(self.srv.server_address,timeout=5),server_hostname=host) as conn:
                            conn.sendall(f'POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 128\r\nExpect: 100-continue\r\n\r\n'.encode())
                            response=b''
                            while (chunk:=conn.recv(4096)):response+=chunk
                        self.assertIn(b'403 Forbidden',response);self.assertNotIn(b'100 Continue',response);self.assertEqual(response.split(b'\r\n\r\n',1)[1],b'')
            # A mismatched diagnostic SNI must not reach feedback, even with Expect.
            self.events.clear()
            with self.ctx.wrap_socket(socket.create_connection(self.srv.server_address,timeout=5),server_hostname=ec) as conn:
                conn.sendall(b'POST /api/feedback/report/submit HTTP/1.1\r\nHost: apps.razer.com\r\nContent-Length: 128\r\nExpect: 100-continue\r\n\r\n')
                response=b''
                while (chunk:=conn.recv(4096)):response+=chunk
            self.assertIn(b'403 Forbidden',response);self.assertNotIn(b'100 Continue',response);self.assertEqual(response.split(b'\r\n\r\n',1)[1],b'')
            feedback_log.assert_not_called()
    def test_exact_filtered_index_is_not_a_base_alias(self):
        target='/synapse/assets/index.json?filter=/synapse/assets/js'; base=target.split('?')[0]
        u='https://'+self.host+target; b='https://'+self.host+base
        root=server.ROOT; records=json.loads((root/'package_integrity.json').read_text())
        def add(url,body):
            f=root/self.host/(hashlib.sha256(url.encode()).hexdigest()+'.resource');f.write_bytes(body)
            records[url]={'source':url,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest(),'content_type':'application/json'}
            (root/'package_integrity.json').write_text(json.dumps(records))
        add(b,b'[{"base":"fixture"}]')
        self.assertEqual(self.req(target),(404,b''))
        original=b'[]';add(u,original)
        self.assertEqual(self.req(target),(200,original))
        self.assertEqual(self.req(base),(200,b'[{"base":"fixture"}]'))
        self.assertEqual(self.req(target+'&unknown=fixture'),(404,b''))
        self.assertEqual(self.req(target,headers={'Authorization':'Bearer private-fixture'}),(403,b''))
        self.assertNotIn('private-fixture',json.dumps(self.events))

    def test_wifi_layout_ordinary_reporting_and_summary(self):
        from summarize import summarize
        from log_display import console_diagnostic
        target='/synapse/alexa/static/css/main.e8d01ff6.css';url='https://'+self.host+target
        body=b'.modal-content{width:400px}'; root=server.ROOT
        file=root/self.host/(hashlib.sha256(url.encode()).hexdigest()+'.resource');file.write_bytes(body)
        rows=json.loads((root/'package_integrity.json').read_text());rows[url]={'source':url,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest(),'content_type':'text/css'}
        (root/'package_integrity.json').write_text(json.dumps(rows))
        status,data=self.req(target);self.assertEqual((status,data),(200,body+server.compatibility.WIFI_LAYOUT_CSS))
        e=self.event();self.assertEqual((e['category'],e['body_bytes_written'],e['body_write_complete']),('served',len(data),True))
        stamp='2026-12-13T10:00:00+00:00';row=dict(e,schema=1,utc=stamp)
        path=root/'log';path.write_text(json.dumps(row)+'\n'+console_diagnostic(row)+'\n');r=summarize(path)
        self.assertEqual(r['malformed_records'],0);self.assertEqual(r['counts'],{'GET 200':1});self.assertEqual(r['operational']['http_categories'],{'served':1})
        self.events.clear();self.assertEqual(self.req(),(200,self.body));self.assertEqual(self.event()['category'],'served')

    def test_get(self):
        self.assertEqual(self.req(),(200,self.body));e=self.event();self.assertEqual((e['category'],e['public_path'],e['body_bytes_written'],e['body_write_complete']),('served',self.path,len(self.body),True))
    def test_incomplete_transfer_reason_without_second_response(self):
        import time
        with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'0'}),patch.object(d.BodyCounter,'write',side_effect=BrokenPipeError('private-fixture')):
            with self.assertRaises(http.client.IncompleteRead): self.req()
            for _ in range(100):
                if self.events and self.events[-1]['event']=='http':break
                time.sleep(.01)
            e=self.event();self.assertEqual((e['status'],e['body_write_complete'],e['transfer_failure'],e['expected_body_bytes']),(200,False,'peer_disconnected',len(self.body)))
            from log_display import console_diagnostic
            text=console_diagnostic(e);self.assertIn('peer disconnected',text);self.assertIn('expected '+str(len(self.body))+' bytes',text);self.assertNotIn('private-fixture',text)
    def test_head(self):
        self.assertEqual(self.req(method='HEAD'),(200,b''));e=self.event();self.assertEqual((e['declared_content_length'],e['body_bytes_written'],e['body_write_complete']),(len(self.body),0,True))
    def test_range(self):
        self.assertEqual(self.req(headers={'Range':'bytes=0-2'}),(206,self.body[:3]));self.assertEqual(self.event()['body_bytes_written'],3)
    def test_cookie_denied(self):
        self.assertEqual(self.req(headers={'Cookie':'secret-cookie-value'}),(403,b''));e=self.event();self.assertEqual(e['category'],'account_credentials');self.assertEqual(e['public_path'],self.path);self.assertTrue(e['credential_headers']['cookie']);self.assertNotIn('secret-cookie-value',json.dumps(e))
    def test_auth_denied(self):
        self.assertEqual(self.req(headers={'Authorization':'Bearer secret-auth-value'}),(403,b''));self.assertTrue(self.event()['credential_headers']['authorization']);self.assertNotIn('secret-auth-value',json.dumps(self.events))
    def test_private_query(self):
        self.assertEqual(self.req(self.path+'?device_id=secret-device-value'),(403,b''));self.assertEqual(self.event()['category'],'device_identifier');self.assertNotIn('secret-device-value',json.dumps(self.events))
    def test_private_unknown_path(self):
        self.assertEqual(self.req('/unknown-secret-path'),(404,b''));self.assertIsNone(self.event()['public_path']);self.assertNotIn('unknown-secret-path',json.dumps(self.events))
    def test_known_missing(self):
        path='/ff/appengine-prod-flags.jws';self.assertEqual(self.req(path),(404,b''));self.assertEqual((self.event()['category'],self.event()['public_path']),('unresolved_resource',path))
    def test_post(self):
        self.assertEqual(self.req('/api/feedback/report/submit',method='POST',body=b'secret-body-value'),(403,b''));self.assertEqual(self.event()['category'],'post_disabled');self.assertNotIn('secret-body-value',json.dumps(self.events))
    def test_host_mismatch(self):
        self.assertEqual(self.req(headers={'Host':'manifest-assets.razersynapse.com'}),(403,b''));self.assertEqual(self.event()['category'],'host_sni_mismatch')
    def test_invalid_host(self):
        self.assertEqual(self.req(headers={'Host':'secret-host.invalid'}),(403,b''));self.assertEqual(self.event()['category'],'host_rejected');self.assertNotIn('secret-host.invalid',json.dumps(self.events))
    def test_revision(self):
        url='https://apps.razer.com/synapse/dashboard/favicon.svg';rev=server.compatibility.RULES['revisions'][url][0]
        self.assertEqual(self.req('/synapse/dashboard/favicon.svg?__WB_REVISION__='+rev,headers={'Cookie':'secret'}),(403,b''));self.assertEqual(self.event()['alias_declaration'],'bundled_declared');self.assertNotIn(rev,json.dumps(self.events))
    def test_corrupt(self):
        self.file.write_bytes(b'bad');self.assertEqual(self.req(),(503,b''));self.assertEqual(self.event()['category'],'integrity_or_availability')
    def test_unknown_ca(self):
        c=v.DirectHTTPS(self.host,'127.0.0.1',ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),port=self.srv.server_port)
        try:
            with self.assertRaises(ssl.SSLError):c.connect()
        finally:c.close()
        import time
        for _ in range(100):
            if self.events:break
            time.sleep(.01)
        self.assertEqual(self.event()['category'],'tls_peer_unknown_ca')
    def test_plain_http(self):
        srv=d.DiagnosticHTTP(('127.0.0.1',0))
        # Join the handler on close so its final diagnostic is available.
        srv.daemon_threads=False
        t=threading.Thread(target=srv.serve_forever,daemon=True)
        t.start()
        c=http.client.HTTPConnection('127.0.0.1',srv.server_port,timeout=3)
        try:
            c.request('GET',self.path,headers={'Host':self.host})
            with c.getresponse() as response:
                self.assertEqual((response.status,response.read()),(200,self.body))
        finally:
            c.close()
            srv.shutdown()
            t.join()
            srv.server_close()
        self.assertEqual(self.event()['transport'],'http')
    def test_disabled_real_requests_skip_extended_classification(self):
        with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'0'}),patch.object(d,'describe',side_effect=AssertionError('unneeded diagnostic work')) as full:
            self.assertEqual(self.req(),(200,self.body));e=self.event()
            self.assertEqual(e['body_bytes_written'],len(self.body));self.assertTrue(e['body_write_complete']);self.assertNotIn('credential_headers',e);self.assertNotIn('alias_declaration',e);self.assertNotIn('declared_content_length',e)
            self.events.clear();self.assertEqual(self.req(self.path+'?device_id=private-synthetic'),(403,b''));self.assertEqual(self.event()['category'],'device_identifier');self.assertNotIn('private-synthetic',json.dumps(self.events))
            self.events.clear();self.assertEqual(self.req('/unrecognized-private-synthetic'),(404,b''));self.assertIsNone(self.event()['public_path']);self.assertNotIn('private-synthetic',json.dumps(self.events))
            self.file.write_bytes(b'corrupt');self.events.clear();self.assertEqual(self.req(),(503,b''));self.assertEqual(self.event()['category'],'integrity_or_availability')
            full.assert_not_called()
        self.assertFalse((Path(os.environ['MIRROR_FEEDBACK_DIR'])/'Diagnostics').exists())
    def test_enabled_real_request_records_details_only_in_file(self):
        with patch.object(d,'emit',wraps=self.capture.temp_original),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.req(self.path+'?secret-synthetic=123',headers={'Cookie':'private-synthetic'})[0],403)
            import time
            path=Path(os.environ['MIRROR_FEEDBACK_DIR'])/'Diagnostics/runtime.jsonl'
            for _ in range(100):
                if path.exists() and path.stat().st_size:break
                time.sleep(.01)
        raw=path.read_text();r=json.loads(raw);self.assertEqual(r['status'],403);self.assertTrue(r['credential_headers']['cookie']);self.assertNotIn('private-synthetic',raw+out.getvalue());self.assertNotIn('secret-synthetic',raw+out.getvalue());self.assertNotIn('credential_headers',out.getvalue());self.assertIn('GET 403',out.getvalue())
    def register_new(self,path,body=None):
        url='https://'+self.host+path
        body=self.body if body is None else body
        root=server.ROOT
        f=root/self.host/(hashlib.sha256(url.encode()).hexdigest()+'.resource'); f.write_bytes(body)
        index=root/'package_integrity.json'; rows=json.loads(index.read_text());rows[url]={'source':url,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()};index.write_text(json.dumps(rows))
        return f
    def test_new_indexed_public_path_default(self):
        path='/chroma-app/dashboard/assets/new-public-fixture.123abc.js'
        self.assertNotIn((self.host,path),d.PUBLIC);self.register_new(path)
        with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'0'}),patch.object(d,'describe',side_effect=AssertionError('extended classification')):
            for headers,method,status,body in (({},'GET',200,self.body),({'Range':'bytes=0-2'},'GET',206,self.body[:3]),({},'HEAD',200,b'')):
                self.events.clear();self.assertEqual(self.req(path,headers=headers,method=method),(status,body));e=self.event()
                self.assertEqual(e['public_path'],path);self.assertTrue(e['public_path_verified']);self.assertNotIn('credential_headers',e)
                self.assertIn(path,d.console_diagnostic(e));self.assertNotIn('[private or unverified path]',d.console_diagnostic(e))
            self.events.clear();self.assertEqual(self.req('/unknown-private-fixture'),(404,b''));self.assertIsNone(self.event()['public_path']);self.assertNotIn('unknown-private-fixture',d.console_diagnostic(self.event()))
    def test_indexed_path_enabled_and_summary(self):
        from summarize import summarize
        path='/chroma-app/dashboard/assets/new-public-fixture.js';self.register_new(path)
        self.assertEqual(self.req(path),(200,self.body));e=self.event();self.assertEqual(e['public_path'],path);self.assertTrue(e['public_path_verified'])
        report=server.ROOT/'test-diagnostics.jsonl';report.write_text(json.dumps(dict(e,schema=1))+'\n');self.assertEqual(summarize(report)['malformed_records'],0)
        self.assertTrue(d.summary_public_path(e));self.assertFalse(d.summary_public_path(dict(e,public_path='/account/private-fixture.json')))
        self.assertFalse(d.summary_public_path(dict(e,status=404)))
    def test_indexed_private_shaped_source_not_logged(self):
        path='/synapse/profile/private-fixture.json';self.register_new(path)
        self.assertEqual(self.req(path),(200,self.body));self.assertIsNone(self.event()['public_path']);self.assertNotIn('private-fixture',d.console_diagnostic(self.event()))
    def test_corrupt_new_resource_not_logged_as_verified(self):
        path='/chroma-app/dashboard/assets/new-public-fixture.js';f=self.register_new(path);f.write_bytes(b'corrupt')
        self.assertEqual(self.req(path),(503,b''));self.assertEqual(self.event()['public_path'],path);self.assertTrue(self.event()['public_path_observed']);self.assertNotIn('public_path_verified',self.event())
    def test_new_public_misses_default(self):
        path='/synapse/dashboard/assets/late-dependency.123abc.js'
        self.assertNotIn((self.host,path),d.PUBLIC)
        with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'0'}),patch.object(d,'describe',side_effect=AssertionError('extended classification')):
            for method in ('GET','HEAD'):
                self.events.clear();self.assertEqual(self.req(path+'?__WB_REVISION__=abcdef',method=method),(404,b''));e=self.event()
                self.assertEqual(e['public_path'],path);self.assertTrue(e['public_path_observed']);self.assertNotIn('public_path_verified',e)
                self.assertIn(path,d.console_diagnostic(e));self.assertIn('workbox revision',d.console_diagnostic(e));self.assertNotIn('abcdef',json.dumps(e));self.assertNotIn('credential_headers',e)
    def test_launcher_scope_and_declared_misses(self):
        root='/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/'
        for path in (root+'static/js/missing-dependency.js','/favicon.ico',root.rstrip('/')):
            self.events.clear();self.assertEqual(self.req(path),(404,b''));self.assertEqual(self.event()['public_path'],path)
        self.assertNotIn((self.host,root+'static/js/missing-dependency.js'),d.PUBLIC)
        self.events.clear();self.assertEqual(self.req('/app-launcher/opaque-unknown-scope/manifest.json'),(404,b''));self.assertEqual(self.event()['public_path'],'/app-launcher/opaque-unknown-scope/manifest.json')
    def test_sensitive_misses_not_public(self):
        for target in ('/synapse/dashboard/assets/private-fixture.js','/synapse/dashboard/assets/cache.secret.json','/synapse/dashboard/assets/123456789012.json','/synapse/dashboard/assets/01234567-89ab-cdef-0123-456789abcdef.json','/synapse/dashboard/assets/%2573ecret-fixture.json','/feedback/personal-report.json','/synapse/profiles/personal-profile.json','/unknown-secret-path'):
            self.events.clear();self.assertIn(self.req(target)[0],(403,404));self.assertIsNone(self.event()['public_path']);self.assertNotIn(target,json.dumps(self.event()));self.assertNotIn('personal-report',d.console_diagnostic(self.event()))
    def test_specific_protection_labels(self):
        for target,kind,label in (('/api/login/opaque-fixture','account_access','account access protected'),('/api/telemetry/opaque-fixture','telemetry_route','telemetry route protected'),('/api/device_id/opaque-fixture','device_identifier','device information protected')):
            self.events.clear();self.assertEqual(self.req(target,method='POST',body=b'private-body'),(403,b''));e=self.event()
            self.assertIsNone(e['public_path']);self.assertEqual(e['path_protection'],kind);self.assertIn(label,d.console_diagnostic(e));self.assertNotIn('opaque-fixture',json.dumps(e));self.assertNotIn('private-body',json.dumps(e))
        self.events.clear();self.assertEqual(self.req('/api/feedback/report/submit',method='POST',body=b'private-body'),(403,b''));self.assertEqual(self.event()['public_path'],'/api/feedback/report/submit');self.assertEqual(self.event()['category'],'post_disabled')
    def test_release_navigation_query_default(self):
        path='/release-patch-note/'
        query='version=4.0.63.2610281118&app_name=chroma-release-patch-notes&org_app_name=Razer%20Chroma'
        with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'0'}):
            self.assertEqual(self.req(path+'?'+query),(404,b''));e=self.event();self.assertEqual(e['public_path'],path)
            self.assertEqual(e['public_navigation_query'],'app_name=chroma-release-patch-notes&org_app_name=Razer+Chroma&version=4.0.63.2610281118');self.assertIn('org_app_name=Razer+Chroma',d.console_diagnostic(e));self.assertNotIn('credential_headers',e)
            self.events.clear();self.assertEqual(self.req(path+'?org_app_name=chroma&unknown-secret-name=private-fixture'),(404,b''));e=self.event();self.assertEqual(e['public_navigation_query'],'org_app_name=chroma');self.assertEqual(e['navigation_query_shape'],'navigation_query_protected');self.assertNotIn('private-fixture',json.dumps(e));self.assertNotIn('unknown-secret-name',json.dumps(e))
            for query in ('org_app_name=chroma&org_app_name=synapse','org_app_name=private-fixture','org_app_name=chroma%','org_app_name=chroma%00'):
                self.events.clear();self.assertEqual(self.req(path+'?'+query),(404,b''));self.assertNotIn('public_navigation_query',self.event());self.assertEqual(self.event()['navigation_query_shape'],'navigation_query_protected')
    def test_launcher_navigation_selectors_and_no_static_query_leak(self):
        root='/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/'
        self.assertEqual(self.req(root+'?apps=virtual-ring-light'),(404,b''));self.assertEqual(self.event()['public_navigation_query'],'apps=virtual-ring-light')
        self.events.clear();self.assertEqual(self.req(root+'?apps=private-fixture'),(404,b''));self.assertNotIn('public_navigation_query',self.event());self.assertNotIn('private-fixture',json.dumps(self.event()))
        self.events.clear();self.assertEqual(self.req(root+'missing.js?apps=virtual-ring-light'),(404,b''));self.assertNotIn('public_navigation_query',self.event())
    def test_unknown_launcher_scope_full_path(self):
        path='/app-launcher/opaque-unknown-scope/manifest.json'
        self.assertEqual(self.req(path),(404,b''));e=self.event()
        self.assertEqual(e['public_path'],path);self.assertTrue(e['public_path_observed']);self.assertIn(path,d.console_diagnostic(e));self.assertNotIn('public_route_scope',e)
        self.events.clear();self.assertIn(self.req('/app-launcher/account/opaque-unknown-scope/manifest.json')[0],(403,404));self.assertIsNone(self.event()['public_path']);self.assertNotIn('opaque-unknown-scope',json.dumps(self.event()))
    def test_full_unrecognized_directories_and_files_default(self):
        with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'0'}),patch.object(d,'describe',side_effect=AssertionError('extended classification')):
            for path in ('/new-application/','/new-application/settings','/new-application/dependencies/library.custom','/app-launcher/NewPublicAppScope1234567890abcXYZ/','/new-application/assets/folder%20name/file.dat','/new-application/assets/@scope/package@1.2.3/index.js'):
                for method in ('GET','HEAD'):
                    self.events.clear();self.assertEqual(self.req(path,method=method),(404,b''));e=self.event();self.assertEqual(e['public_path'],path);self.assertTrue(e['public_path_observed']);self.assertNotIn('public_path_verified',e);self.assertTrue(d.summary_public_path(e));self.assertIn(path,d.console_diagnostic(e));self.assertNotIn('credential_headers',e)
    def test_full_post_error_path_without_body_or_query(self):
        path='/api/new-application/status';self.assertEqual(self.req(path+'?arbitrary=private-value',method='POST',body=b'secret-body'),(403,b''));e=self.event();self.assertEqual(e['public_path'],path);self.assertEqual(e['category'],'post_disabled');self.assertTrue(d.summary_public_path(e));self.assertNotIn('private-value',json.dumps(e));self.assertNotIn('secret-body',json.dumps(e))
    def test_full_path_on_other_resource_hosts(self):
        for host in ('app-assets.razer.com','manifest-assets.razersynapse.com','cdn.razersynapse.com','manifest.razerapi.com'):
            path='/new-directory/nested/file.unknown';self.events.clear();self.assertEqual(self.req(path,host=host),(404,b''));e=self.event();self.assertEqual(e['public_path'],path);self.assertTrue(d.summary_public_path(e))
    def test_path_screening_reasons_and_unsafe_encoding(self):
        for path,reason in (('/new-folder/login/account-value','account_access'),('/new-folder/device_id/physical-value','device_identifier'),('/new-folder/alice%40example.com/file','account_identifier'),('/new-folder/%2573ecret/file','invalid_target'),('/new-folder/%0Aforged-log','invalid_target'),('/new-folder/%2fextra','invalid_target'),('/new-folder/../file','invalid_target'),('/new-folder/123456789012.json','possible_identifier'),('/new-folder/private-file.json','private_resource'),('/new-folder/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig','possible_identifier')):
            self.assertEqual(d.observed_path_protection(self.host,path),reason,path);self.assertFalse(d.observed_public_path(self.host,path))
    def test_unknown_verified_resource_no_catalog_requirement(self):
        path='/new-application/no-extension';self.register_new(path);self.assertEqual(self.req(path),(200,self.body));e=self.event();self.assertEqual(e['public_path'],path);self.assertTrue(e['public_path_verified']);self.assertTrue(d.summary_public_path(e))
    def test_missing_summary_marker(self):
        path='/synapse/dashboard/assets/late-dependency.js';self.assertEqual(self.req(path),(404,b''));e=self.event()
        self.assertTrue(d.summary_public_path(e));self.assertFalse(d.summary_public_path(dict(e,public_path_observed=False)))
        self.assertFalse(d.summary_public_path(dict(e,public_path='/synapse/dashboard/assets/private-fixture.js')))
        self.assertFalse(d.summary_public_path(dict(e,status=200)))
    def test_public_release_query_only(self):
        for target,query in (('/api/release-notes?version=4.0.86.2610281118&app=chroma&os=windows','app=chroma&os=windows&version=4.0.86.2610281118'),('/api/release-notes?app=synapse&os=windows','app=synapse&os=windows')):
            self.events.clear();self.assertEqual(self.req(target),(404,b''));e=self.event();self.assertEqual(e['public_release_query'],query);self.assertIn('?'+query,d.console_diagnostic(e))
        for query in ('app=chroma&os=windows&token=private-fixture','app=private-fixture&os=windows','app=chroma&app=synapse&os=windows','app=chroma&os=windows&version=private-fixture','app=chroma&os=windows&unknown=private-fixture'):
            self.events.clear();self.assertIn(self.req('/api/release-notes?'+query)[0],(403,404));e=self.event();self.assertNotIn('public_release_query',e);self.assertNotIn('private-fixture',json.dumps(e))
    def test_index_miss_query_shape_only(self):
        path='/synapse/assets/index.json'
        with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'0'}):
            for query,shape in (('', 'no_query'),('?d=1234567890123','cache_buster'),('?__WB_REVISION__=abcdef','workbox_revision'),('?unknown=private-fixture','other_query')):
                self.events.clear();self.assertEqual(self.req(path+query),(404,b''));e=self.event();self.assertEqual(e['index_request_shape'],shape);self.assertNotIn('private-fixture',json.dumps(e));self.assertNotIn('abcdef',json.dumps(e))
    def test_asset_index_other_query_redacted_details(self):
        with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'0'}):
            path='/synapse/assets/index.json';self.events.clear()
            self.assertEqual(self.req(path+'?v=1.23&unknown-secret=private-fixture'),(404,b''));e=self.event()
            self.assertEqual(e['index_request_shape'],'other_query');self.assertIn('v:decimal:4',e['index_query_details']);self.assertIn('<other-name:14>',e['index_query_details']);self.assertNotIn('private-fixture',json.dumps(e));self.assertNotIn('unknown-secret',json.dumps(e));self.assertIn('v:decimal:4',d.console_diagnostic(e))
    def test_fresh_origin_miss_diagnostic_does_not_override_delivery(self):
        import time
        u=d.a.OBSERVED_LIGHTING_170;path=u.removeprefix('https://apps.razer.com')
        f=server.ROOT.parent/d.a.UPSTREAM_MISS_FILE
        # Use isolated fixture root rather than global data path.
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/d.a.UPSTREAM_MISS_FILE).write_text(json.dumps({u:{'status':404,'observed':time.time()}}))
            original=d.a.maintenance_miss
            with patch.object(d.a,'maintenance_miss',side_effect=lambda url,_:original(url,root)):
                self.events.clear();self.assertEqual(self.req(path),(404,b''));self.assertEqual(self.event()['category'],'upstream_404_confirmed')
                self.events.clear();self.assertEqual(self.req(path+'?filter=fixture'),(404,b''));self.assertEqual(self.event()['category'],'unresolved_resource')
                self.register_new(path);self.events.clear();self.assertEqual(self.req(path),(200,self.body));self.assertEqual(self.event()['category'],'served')
                self.events.clear();self.assertEqual(self.req(path,headers={'Authorization':'Bearer fixture'})[0],403)
    def test_new_public_ui_no_credential_exception(self):
        self.register_new('/razer-id-splash-screen/');self.assertEqual(self.req('/razer-id-splash-screen/'),(200,self.body));self.assertEqual(self.req('/razer-id-splash-screen/',headers={'Authorization':'Bearer fixture'})[0],403)
    def test_pending_is_not_integrity_error(self):
        row={'event':'http','status':503,'category':'recovery_pending','transport':'https','method':'GET','host':self.host,'body_bytes_written':0}
        self.assertIn(' | WARNING | HTTPS | ',d.console_diagnostic(row));self.assertIn('recovery pending',d.console_diagnostic(row))
    def test_json_line(self):
        with patch.object(d,'emit',wraps=self.capture.temp_original),contextlib.redirect_stdout(io.StringIO()) as out:
            d.emit('connection',category='tls_peer_unknown_ca');self.assertIn(' | WARNING | TLS | Peer rejected certificate authority',out.getvalue());self.assertEqual(json.loads((Path(os.environ['MIRROR_FEEDBACK_DIR'])/'Diagnostics/runtime.jsonl').read_text())['category'],'tls_peer_unknown_ca')
    def test_unresolved_observation_live_https(self):
        import unresolved
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{'MIRROR_CONTROL_DIR':tmp,'MIRROR_DIAGNOSTICS_ENABLED':'0'}):
            self.assertEqual(self.req('/sophie/'),(404,b''))
            rows=unresolved.rows()
            self.assertEqual(len(rows),1)
            self.assertEqual((rows[0]['target'],rows[0]['reason']),('https://apps.razer.com/sophie/','local_404'))


class SummaryTests(unittest.TestCase):
    def test_summary_counts_and_privacy(self):
        from summarize import summarize
        row={'schema':1,'event':'http','method':'GET','status':403,'host':'apps.razer.com','public_path':'/synapse/dashboard/service-worker.js','alias_declaration':'none','body_bytes_written':0,'body_write_complete':True,'credential_headers':{'cookie':True,'authorization':False,'proxy_authorization':False},'category':'account_credentials'}
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'log';path.write_text(json.dumps(row)+'\n'+json.dumps(dict(row,public_path='/secret-private-path'))+'\n')
            report=summarize(path);self.assertEqual(report['counts'],{'GET 403':1});self.assertEqual(report['malformed_records'],1);self.assertEqual(report['blocked_credential_header_presence'],{'cookie':1});self.assertNotIn('secret-private-path',json.dumps(report))
    def test_confirmed_origin_misses_accepted_by_summary_consumers(self):
        import summarize as canonical
        row={'schema':1,'event':'http','method':'GET','status':404,'host':'apps.razer.com','public_path':'/synapse/dashboard/service-worker.js','alias_declaration':'none','body_bytes_written':0,'body_write_complete':True,'credential_headers':{'cookie':False,'authorization':False,'proxy_authorization':False},'query_shape':'none'}
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'log';path.write_text(''.join(json.dumps(dict(row,category=c))+'\n' for c in ('upstream_404_confirmed','upstream_410_confirmed')))
            r=canonical.summarize(path);self.assertEqual(r['malformed_records'],0);self.assertEqual(r['counts'],{'GET 404':2})
    def test_operational_public_miss_and_recovery_attribution(self):
        from summarize import summarize
        from log_display import compact_report
        from acquisition import OBSERVED_DASHBOARD_769
        target=sorted(OBSERVED_DASHBOARD_769)[0][8:]
        stamp='2026-12-13 09:52:42 UTC | '
        http=lambda status,t,detail:stamp+'WARNING | HTTPS | HEAD '+status+' | '+t+' | '+detail+' | 0 bytes | 1ms'
        recovery={'event':'recovery','result':'upstream_404','detail':'none','utc':'2026-12-13T09:52:42+00:00'}
        lines=[http('404',target,'unresolved resource'),http('404',target+'?secret=synthetic','unresolved resource'),http('503',target,'recovery pending'),http('404','apps.razer.com/private-synthetic.js','unresolved resource'),compact_report(dict(recovery,public_target=target)),compact_report(dict(recovery,public_target='apps.razer.com/private-synthetic.js')),compact_report(recovery)]
        self.assertNotIn('private-synthetic',lines[-2]);self.assertIn('resource='+target,lines[-3])
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'log';path.write_text('\n'.join(lines)+'\n');result=summarize(path);op=result['operational']
        self.assertEqual(result['malformed_records'],0);self.assertEqual(op['totals']['unresolved_response_records'],4);self.assertEqual(op['totals']['unattributed_unresolved_responses'],1)
        self.assertEqual(op['unresolved_public_base_count'],1);self.assertEqual(sum(r['count'] for r in op['unresolved_public_bases']),3)
        self.assertEqual(op['recovery_public_targets'],[dict(target=target,result='UPSTREAM 404',count=1)]);self.assertEqual(op['totals']['unattributed_recovery_records'],2)
        self.assertNotIn('secret=synthetic',json.dumps(result));self.assertNotIn('private-synthetic',json.dumps(result))
    def test_discovered_recovery_summary_and_privacy(self):
        from log_display import compact_report
        from summarize import summarize
        target='apps.razer.com/sophie/static/media/icon_new.01234567.svg'
        row={'event':'recovery','result':'recovered','detail':'none','utc':'2026-12-13T09:52:42+00:00'}
        self.assertIsNone(d.declared_log_target(target))
        self.assertEqual(d.recovery_log_target(target),target)
        protected=(target+'?token=synthetic',target+'#private','apps.razer.com/sophie/static/media/private-synthetic.js','apps.razer.com/sophie/static/media/123456789012.js','apps.razer.com/sophie/static/media/../../secret.js','apps.razer.com/sophie/static/media/token.js','unknown.example/static/media/public.js')
        lines=[compact_report(dict(row,public_target=target))]
        for item in protected:
            self.assertIsNone(d.recovery_log_target(item))
            line=compact_report(dict(row,public_target=item));self.assertNotIn('resource=',line);lines.append(line)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'log';path.write_text('\n'.join(lines)+'\n');op=summarize(path)['operational']
        self.assertEqual(op['recovery_public_targets'],[dict(target=target,result='RECOVERED',count=1)])
        self.assertEqual(op['totals']['unattributed_recovery_records'],len(protected))

    def test_default_static_media_recovery_only(self):
        from log_display import compact_report
        from summarize import summarize
        base='apps.razer.com/sophie/static/media/'
        names=('icon_direction_inward_999.e284eeeb.svg','icon_direction_outward_999.5f895fe0.svg',
               'icon_direction_right_999.4cac1bd0.svg','icon_profiles_custom.a7222e52.svg',
               'icon_profiles_default.dbece18b.svg','icon_profiles_game.2e07472f.svg',
               'icon_profiles_movie.58cacf52.svg','icon_profiles_music.ea7f802b.svg',
               'new_setup_image-3x_small.592a0e94.png','profile_sel_custom.6012f4fa.svg',
               'profile_sel_default.096a5216.svg','profile_sel_game.f95bd33d.svg',
               'profile_sel_movie.d74409f0.svg','profile_sel_music.4922910b.svg',
               'Helicopter6105_91_RearRight_44k.f03cb5c9.wav',
               'icon_profiles_new_default.01234567.svg','new_setup_image-4x_small.01234567.png')
        row={'event':'recovery','result':'recovered','detail':'none','utc':'2026-12-13T09:52:42+00:00'}
        lines=[]
        for name in names:
            target=base+name
            with self.subTest(name=name):
                self.assertEqual(d.recovery_log_target(target),target)
                self.assertIsNone(d.declared_log_target(target))
                self.assertFalse(d.observed_public_path('apps.razer.com','/sophie/static/media/'+name))
                line=compact_report(dict(row,public_target=target));self.assertIn('resource='+target,line);lines.append(line)
        blocked=(base+'icon_profiles_token.01234567.svg',base+'icon_profiles_account.01234567.svg',
                 base+'icon_profiles_user.01234567.svg',base+'icon_profiles_serial.01234567.svg',
                 base+'icon_profiles_123456789012.01234567.svg',base+'icon_profiles_eyJhbGciOiJIUzI1NiJ9.01234567.svg',
                 base+'icon_profiles_a1b2c3d4e5f6g7h8i9j0k1.01234567.svg',base+'profile_123456789.01234567.svg',
                 base+'icon_profiles_default.01234567.svg?token=synthetic',base+'icon_profiles_default.01234567.svg#secret',
                 'apps.razer.com/sophie/profiles/static/media/icon_profiles_default.01234567.svg',
                 'apps.razer.com/unknown/static/media/icon_profiles_default.01234567.svg',
                 'apps.razer.com/sophie/static/media/../icon_profiles_default.01234567.svg',
                 'apps.razer.com/sophie/static/media/icon_profiles_device-id.01234567.svg')
        for target in blocked:
            with self.subTest(blocked=target):
                self.assertIsNone(d.recovery_log_target(target))
                line=compact_report(dict(row,public_target=target));self.assertNotIn('resource=',line);lines.append(line)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'log';path.write_text('\n'.join(lines)+'\n');op=summarize(path)['operational']
        self.assertEqual({x['target'] for x in op['recovery_public_targets']},{base+name for name in names})
        self.assertEqual(op['totals']['unattributed_recovery_records'],len(blocked))

    def test_declared_log_target_boundary(self):
        from acquisition import OBSERVED_DASHBOARD_769
        target=sorted(OBSERVED_DASHBOARD_769)[0][8:]
        self.assertEqual(d.declared_log_target(target),target)
        self.assertEqual(d.declared_log_target('apps.razer.com/api/'),'apps.razer.com/api/')
        for value in (None,42,[],target+'?secret=1',target+'#private','https://'+target,'apps.razer.com/unknown.js','apps.razer.com/account/private','apps.razer.com/../'+target,'unknown.example/'+target):
            self.assertIsNone(d.declared_log_target(value))
    def test_catalog_known_and_unknown(self):
        self.assertIn(('apps.razer.com','/synapse/dashboard/service-worker.js'),d.PUBLIC)
        self.assertNotIn(('apps.razer.com','/secret-private-path'),d.PUBLIC)
        for host,path in d.PUBLIC:self.assertIsNone(server.feedback.privacy(path,d._EmptyHeaders(),host))


class UnresolvedObservations(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        import unresolved as obs
        self.obs=obs
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        q=patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(self.root)});q.start();self.addCleanup(q.stop)
        self.handler=SimpleNamespace(path='/sophie/',requestline='GET /sophie/ HTTP/1.1',
            connection=SimpleNamespace(mirror_name='apps.razer.com'),headers=http.client.HTTPMessage())
        self.info={'transport':'https','host':'apps.razer.com','method':'GET','category':'unresolved_resource','public_path':'/sophie/'}
    def test_aggregate_and_distinguish_worker(self):
        for _ in range(3):self.assertTrue(self.obs.observe_http(self.handler,404,self.info))
        self.assertTrue(self.obs.observe_worker('https://apps.razer.com/sophie/','no_independent_declaration'))
        rows={x['reason']:x for x in self.obs.rows()}
        self.assertEqual(rows['local_404']['count'],3)
        self.assertEqual(rows['no_independent_declaration']['count'],1)
        self.assertEqual(rows['local_404']['target'],'https://apps.razer.com/sophie/')
        # Only the observation DB exists; retry state and serving inventory untouched.
        self.assertEqual([p.name for p in self.root.iterdir()],[self.obs.DB])
    def test_excludes_credentials_and_other_status(self):
        for status in (200,403,503):self.assertFalse(self.obs.observe_http(self.handler,status,self.info))
        for header in ('Authorization','Cookie','Proxy-Authorization'):
            self.handler.headers[header]='fixture-secret'
            self.assertFalse(self.obs.observe_http(self.handler,404,self.info))
            del self.handler.headers[header]
        self.handler.connection.mirror_name='other.razer.com'
        self.assertFalse(self.obs.observe_http(self.handler,404,self.info))
        self.handler.connection.mirror_name='apps.razer.com'
        self.handler.requestline='GET //sophie/ HTTP/1.1'
        self.assertFalse(self.obs.observe_http(self.handler,404,self.info))
        self.assertEqual(list(self.root.iterdir()),[])
    def test_protect_unknown_paths_and_queries(self):
        p='/synapse/assets/index.json';self.info['public_path']=p
        self.handler.path=p+'?filter=fixture-secret';self.handler.requestline='GET '+self.handler.path+' HTTP/1.1'
        self.assertTrue(self.obs.observe_http(self.handler,404,self.info))
        self.handler.path=p+'?filter=/synapse/assets/js';self.handler.requestline='GET '+self.handler.path+' HTTP/1.1'
        self.assertTrue(self.obs.observe_http(self.handler,404,self.info))
        p='/sophie/static/media/fixture-hidden.svg'
        self.info['public_path']=p;self.handler.path=p;self.handler.requestline='GET '+p+' HTTP/1.1'
        self.assertTrue(self.obs.observe_http(self.handler,404,self.info))
        rows=self.obs.rows()
        self.assertEqual({x['query_kind'] for x in rows},{'filter_unrecognized','exact:filter=/synapse/assets/js','none'})
        self.assertNotIn('fixture-secret',str(rows));self.assertNotIn('fixture-hidden',str(rows))
        self.assertNotIn(b'fixture-secret',(self.root/self.obs.DB).read_bytes())
        self.assertNotIn(b'fixture-hidden',(self.root/self.obs.DB).read_bytes())
        self.assertFalse(self.obs.observe_worker('https://apps.razer.com/sophie/token/thing','no_independent_declaration'))
    def test_bounded_and_readonly_command(self):
        import console
        with patch.object(self.obs,'LIMIT',2):
            for path in ('/sophie/','/api/','/sophie/index.html'):
                self.assertTrue(self.obs.note('https://apps.razer.com'+path,'none','local_404'))
            self.assertEqual(len(self.obs.rows()),2)
        before=(self.root/self.obs.DB).read_bytes()
        with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(console.main(['recovery','unresolved']),0)
        self.assertIn('not retry attempts',out.getvalue());self.assertEqual((self.root/self.obs.DB).read_bytes(),before)


class CompatibilityAuditTests(unittest.TestCase):
    def test_filter_evidence_only(self):
        import compatibility_audit as audit
        body=b'"https://apps.razer.com/synapse/assets/index.json?filter=/synapse/assets/js" '+br'"/synapse\/assets\/index.json?filter=synapse\/assets\/css/"'+b' "/synapse/assets/index.json?filter=fixture-secret" "/synapse/assets/index.json?filter=/synapse/assets/js&token=x"'
        known,unknown=audit.source_filters(body)
        self.assertEqual(known,{audit.a.SHARED_INDEX+'?filter=/synapse/assets/js',audit.a.SHARED_INDEX+'?filter=synapse/assets/css/'})
        self.assertEqual(unknown,2)
    def test_local_and_upstream_audit_are_bounded(self):
        import compatibility_audit as audit
        from unittest.mock import Mock
        class Inventory:
            def body(self,url):
                if url==audit.SOURCES[0]:
                    return 'verified',b'"/synapse/assets/index.json?filter=/synapse/assets/js" "/synapse/assets/index.json?filter=synapse/assets/css/" "/synapse/assets/index.json?filter=/synapse/assets/imgs"'
                if url==audit.COMPARE[0]:return 'verified',b'<html>7.1 Surround Sound</html>'
                return 'not_indexed',None
            def stable(self):return True
        def response(url,declared):
            if url==audit.THX[0]:return {'status':200},b'<html>7.1 Surround Sound</html>'
            return {'status':404},None
        transport=Mock(side_effect=response)
        with patch.object(audit.recovery,'read_record',return_value=None):
            local=audit.run(False,inventory=Inventory(),transport=transport,observations=[])
            transport.assert_not_called()
            self.assertEqual(len(local['exact_filters_from_verified_sources']),3)
            result=audit.run(True,inventory=Inventory(),transport=transport,observations=[])
        self.assertEqual(transport.call_count,8)
        self.assertEqual(result['declared_filters_not_probed'],2)
        self.assertEqual(result['resources'][0]['upstream_content']['same_as_other_local_frontend'],[audit.COMPARE[0]])
        self.assertFalse(result['storage_modified'])
    def test_probe_rejects_unapproved_requests(self):
        import compatibility_audit as audit
        with patch.object(audit.recovery,'PinnedHTTPS') as connect:
            for url in ('https://example.com/','https://apps.razer.com/api/license/',audit.a.SHARED_INDEX+'?filter=/synapse/assets/js'):
                with self.assertRaises(ValueError):audit.probe(url,set())
            connect.assert_not_called()
    def test_thx_alias_evidence_distinct_from_direct_index(self):
        import compatibility_audit as audit
        import host_policy
        body=b'<html>THX Spatial Audio fixture</html>'
        sha=hashlib.sha256(body).hexdigest()
        class Inventory:
            def body(self,url):
                return ('verified',body) if url==audit.THX[1] else ('not_indexed',None)
            def stable(self):return True
        def transport(url,declared):
            return ({'status':200},body) if url==audit.THX[0] else ({'status':404},None)
        with patch.object(audit.recovery,'read_record',return_value=None),patch.object(host_policy,'THX_PIN',sha),patch.object(host_policy,'THX_BYTES',len(body)):
            result=audit.run(True,inventory=Inventory(),transport=transport,observations=[])
        root=result['resources'][0]
        self.assertEqual(root['local'],'not_indexed')
        self.assertEqual(root['local_navigation_alias']['source'],audit.THX[1])
        self.assertFalse(root['same_as_local'])
        self.assertTrue(root['same_as_local_navigation_alias'])
        self.assertFalse(result['storage_modified'])

    def test_alisha_alias_evidence_distinct_from_filtered_acquisition(self):
        import compatibility_audit as audit
        a=audit.a;body=b'[{"url":"/synapse/assets/js/fixture.js","revision":"0123456789abcdef0123456789abcdef"}]'
        sha=hashlib.sha256(body).hexdigest()
        class Inventory:
            def body(self,url):
                if url==audit.SOURCES[0]:return 'verified',b'"/synapse/assets/index.json?filter=synapseAssets.json"'
                if url==a.SHARED_INDEX:return 'verified',body
                return 'not_indexed',None
            def stable(self):return True
        def transport(url,declared):
            return ({'status':200},body) if url==a.ALISHA_INDEX_ALIAS else ({'status':404},None)
        with patch.object(audit.recovery,'read_record',return_value=None),patch.object(a,'ALISHA_INDEX_SHA256',sha),patch.object(a,'ALISHA_INDEX_BYTES',len(body)):
            result=audit.run(True,inventory=Inventory(),transport=transport,observations=[])
        self.assertTrue(result['sources'][0]['exact_shared_index_alias_declared'])
        self.assertEqual(result['sources'][0]['unrecognized_literal_count'],0)
        self.assertEqual(result['exact_filters_from_verified_sources'],[])
        row=next(x for x in result['resources'] if x['source']==a.ALISHA_INDEX_ALIAS)
        self.assertEqual(row['local'],'not_indexed')
        self.assertEqual(row['local_shared_index_alias']['source'],a.SHARED_INDEX)
        self.assertTrue(row['same_as_local_shared_index_alias'])
        self.assertTrue(row['upstream_content']['same_as_pinned_shared_index'])
        self.assertNotIn(a.ALISHA_INDEX_ALIAS,a.FILTER_INDEX_URLS)
        self.assertFalse(result['storage_modified'])
    def test_historical_source_map_classification(self):
        import compatibility_audit as audit
        result=audit.describe(audit.a.ALISHA_MAP,b'{}',{})
        self.assertFalse(result['historical_sha256_match'])
        self.assertEqual(result['purpose'],'historical_source_map')

    def test_observed_fixed_filter_is_audit_only(self):
        import compatibility_audit as audit
        from unittest.mock import Mock
        class Inventory:
            def body(self,url):return 'not_indexed',None
            def stable(self):return True
        transport=Mock(return_value=({'status':404},None))
        observations=[{'target':audit.a.SHARED_INDEX,'query_kind':'exact:filter=/synapse/assets/js'},
                      {'target':audit.a.SHARED_INDEX,'query_kind':'exact:filter=fixture-secret'}]
        with patch.object(audit.recovery,'read_record',return_value=None):
            result=audit.run(True,inventory=Inventory(),transport=transport,observations=observations)
        self.assertEqual(result['exact_filters_from_verified_sources'],[])
        self.assertEqual(result['observed_fixed_filters_audit_only'],[audit.a.SHARED_INDEX+'?filter=/synapse/assets/js'])
        self.assertEqual(transport.call_count,8)
        self.assertNotIn('fixture-secret',str(result))
        self.assertFalse(result['storage_modified'])

    def test_source_map_failure_inventory_preserves_retry(self):
        from types import SimpleNamespace
        import recovery as r, retry_state
        url=r.a.ALISHA_MAP;expected={'bytes':370008,'sha256':r.a.STATIC_KNOWN[url][0],'md5':None}
        cat=SimpleNamespace(root=Path('/not_used'),eligible=lambda _:expected)
        record=(retry_state.identity(url,expected),1,100.0,'upstream_404','none')
        with patch.object(retry_state,'rows',return_value={url:record}):
            row=r.failed_inventory(cat,[url],requested={url})[0]
        self.assertEqual((row['purpose'],row['state'],row['failures'],row['last_attempt']),('historical_source_map','requested',1,100.0))

    def test_upstream_audit_refused_in_offline_mode(self):
        import console
        with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'offline'}), patch('compatibility_audit.run') as run:
            with contextlib.redirect_stderr(io.StringIO()) as out:self.assertEqual(console.main(['recovery','audit','upstream']),2)
            self.assertIn('offline mode',out.getvalue())
            run.assert_not_called()
