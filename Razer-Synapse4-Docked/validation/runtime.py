"""Runtime functionality validation."""
from validation import APPLICATION_DIR


import contextlib,base64,hashlib,http.client,io,json,os,signal,ssl,tempfile,threading,time,unittest,zipfile
from pathlib import Path
from unittest.mock import patch,Mock
import service as supervisor,hosting as host,external_tls,host_policy as policy,diagnostics,server,feedback,acquisition as a
from integrity import inventory_summary as audit
import vault, vault_zip

import log_display as _display

FIELD_ORDER = ('event','method','status','host','public_path','category','body_bytes_written',
               'body_write_complete','elapsed_ms','stage','peer_timeout','unresolved_group')

def _field_encode(value):
    if isinstance(value,str) and _display.SAFE_WORD.fullmatch(value) and value not in ('true','false','null','NaN','Infinity'):
        return value
    return json.dumps(value,ensure_ascii=True,separators=(',',':'),allow_nan=False).replace('|',r'\u007c')


def diagnostic_line(row):
    """Create historic diagnostic framing for parser regression fixtures.

    Full timestamp precision and every original key/value are recoverable. Unknown
    keys are escaped with an explicit namespace if they collide with a display alias.
    Fall back to the original JSON framing if the timestamp is not canonical.
    """
    stamp = row.get('utc')
    if not isinstance(stamp,str) or not _display.UTC_RECORD.fullmatch(stamp) or _display.parse_time(stamp) is None:
        return _display.DIAGNOSTIC_PREFIX+json.dumps(row,separators=(',',':'),ensure_ascii=True)
    if any(not _display.FIELD_KEY.fullmatch(k) for k in row):
        return _display.DIAGNOSTIC_PREFIX+json.dumps(row,separators=(',',':'),ensure_ascii=True)
    component, level = _display.diagnostic_class(row)
    order = [k for k in FIELD_ORDER if k in row] + [k for k in row if k != 'utc' and k not in FIELD_ORDER]
    def name(k):
        return _display.FIELD_NAMES.get(k, 'field.'+k if k in _display.REVERSE_NAMES else k)
    fields = ' | '.join(name(k)+'='+_field_encode(row[k]) for k in order)
    return stamp[:-6].replace('T',' ')+' UTC | '+level+' | '+component+_display.DIAGNOSTIC_MARKER+fields



class SupervisorTests(unittest.TestCase):
    def setUp(self):supervisor.STOP.clear();self.addCleanup(supervisor.STOP.clear)
    def test_config(self):
        with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'offline','MIRROR_MAINTENANCE_DELAY':'5'}):self.assertEqual(supervisor.settings()[:2],('offline',5))
    def test_bad_mode(self):
        with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'invalid'}):
            with self.assertRaises(ValueError):supervisor.settings()
    def test_missing_partial_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);self.assertFalse(supervisor.indexes_present(p));r=p/'Resources';r.mkdir();(r/'package_integrity.json').write_text('{}')
            with self.assertRaises(RuntimeError):supervisor.indexes_present(p)
            for idx in supervisor.INDEXES:(r/idx).write_text('{}')
            self.assertTrue(supervisor.indexes_present(p))
    def test_offline_maintenance(self):
        with patch.object(supervisor,'settings',return_value=('offline',0,1,1)),patch.object(supervisor,'execute') as run:self.assertEqual(supervisor.maintenance_core(),0);self.assertEqual(supervisor.schedule_maintenance(),0);run.assert_not_called()
    def test_order(self):
        with patch.object(supervisor,'settings',return_value=('automatic',0,1,1)),patch.object(supervisor,'execute',return_value=0) as run:
            self.assertEqual(supervisor.maintenance_core(),0);self.assertEqual([c.args for c in run.call_args_list],[('download.py',),('graph_discovery.py','--console-report'),('recovery.py','maintenance'),('orchestrator.py','cycle','--console-report'),('service.py','audit','--console-report')])
    def test_failure_stops_cycle(self):
        with patch.object(supervisor,'settings',return_value=('automatic',0,1,1)),patch.object(supervisor,'execute',side_effect=[0,74]) as run:self.assertEqual(supervisor.maintenance_core(),74);self.assertEqual(run.call_count,2)
    def test_real_child_shutdown(self):
        s=supervisor.Supervisor();p=s.spawn('test','-c','import time;time.sleep(60)');self.addCleanup(s.stop);s.check();s.stop();self.assertIsNotNone(p.poll())
    def test_child_failure(self):
        s=supervisor.Supervisor();p=s.spawn('test','-c','raise SystemExit(3)');self.addCleanup(s.stop);p.wait(timeout=5)
        with self.assertRaises(RuntimeError):s.check()
    def test_health_ready_and_stale(self):
        with tempfile.TemporaryDirectory() as d,patch.object(supervisor,'STATE',Path(d)/'status'),patch.object(supervisor,'READY',Path(d)/'ready'):
            self.assertEqual(supervisor.health(),1);pid=os.getpid();supervisor.STATE.write_text(json.dumps({'ready':True,'pid':pid,'workers':{'hosting':pid}}));supervisor.READY.write_text(json.dumps({'pid':pid}));self.assertEqual(supervisor.health(),0);supervisor.READY.write_text(json.dumps({'pid':pid+1}));self.assertEqual(supervisor.health(),1)
    def test_index_integrity(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);url='https://apps.razer.com/alisha/';body=b'<html>fixture</html>';p=root/'apps.razer.com'/(hashlib.sha256(url.encode()).hexdigest()+'.resource');p.parent.mkdir();p.write_bytes(body)
            for idx in supervisor.INDEXES:(root/idx).write_text(json.dumps({url:{'source':url,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}} if idx=='package_integrity.json' else {}))
            self.assertEqual(audit(root,a)['invalid'],0);p.write_bytes(b'wrong');self.assertEqual(audit(root,a)['invalid'],1)

class FeedbackTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.root=Path(cls.tmp.name);external_tls.issue(cls.root/'ca',cls.root/'tls')
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):
        self.store=tempfile.TemporaryDirectory();self.addCleanup(self.store.cleanup)
        for obj,key,val in [(feedback,'privacy',policy.typed_local_privacy),(feedback,'MIN_FREE',0),(diagnostics,'emit',lambda *a,**k:None)]:
            p=patch.object(obj,key,val);p.start();self.addCleanup(p.stop)
        p=patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':self.store.name,'MIRROR_FEEDBACK_ENABLED':'1','MIRROR_DIAGNOSTICS_ENABLED':'1'});p.start();self.addCleanup(p.stop)
        self.srv=host.TLS(('127.0.0.1',0),external_tls.ExternalTLS(self.root/'tls'));self.thread=threading.Thread(target=self.srv.serve_forever,daemon=True);self.thread.start();self.addCleanup(self.close)
        self.ctx=ssl.create_default_context(cafile=str(self.root/'tls'/'ca.crt'));b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:z.writestr('../not-extracted.txt','test')
        vault.setup('Synthetic-Portal-Password');self.archive=b.getvalue();self.raw=json.dumps({'title':'synthetic','description':'test','extra_data':'Test.User@example.invalid','zip_log':base64.b64encode(self.archive).decode()}).encode()
    def close(self):self.srv.shutdown();self.srv.server_close();self.thread.join()
    def req(self,path=feedback.ENDPOINT,headers=None,body=None):
        import socket
        class Direct(http.client.HTTPSConnection):
            def connect(inner):inner.sock=self.ctx.wrap_socket(socket.create_connection(('127.0.0.1',self.srv.server_port),timeout=5),server_hostname='apps.razer.com')
        c=Direct('apps.razer.com',context=self.ctx,timeout=5)
        try:
            c.request('POST',path,body=self.raw if body is None else body,headers={'Host':'apps.razer.com','Origin':'https://apps.razer.com','Content-Type':'application/json',**(headers or {})});r=c.getresponse();return r.status,r.read()
        finally:c.close()
    def test_two_download_origins_and_checked_handoff(self):
        import socket, http.server, farm_backup
        from tools import device_guides as g
        from tools.verify_tls import DirectHTTPS
        from validation.vault import guide_fixture
        primary, short = g.GUIDE_HOST, 'dl.razer.com'
        path, other = '/manuals/Example%20Guide.pdf', '/updates/test.zip'
        pdf = guide_fixture()
        hits = []
        class Origin(http.server.BaseHTTPRequestHandler):
            def log_message(self,*a): pass
            def do_GET(o):
                name = o.headers['Host']
                hits.append((name,o.path))
                if o.headers.get('Cookie') or o.headers.get('Authorization'):
                    o.send_error(403)
                    return
                if (name,o.path)==(short,path) or o.path.startswith('/reject/'):
                    bad = {
                        '/reject/loop': 'https://'+short+o.path,
                        '/reject/ip': 'https://127.0.0.1'+o.path,
                        '/reject/query': 'https://'+primary+o.path+'?secret=1',
                        '/reject/path': 'https://'+primary+other,
                        '/reject/plain': 'http://'+primary+o.path,
                    }
                    o.send_response(302)
                    o.send_header('Location',bad.get(o.path,'https://'+primary+o.path))
                    o.end_headers()
                    return
                body = pdf if o.path==path else name.encode()
                o.send_response(200)
                o.send_header('Content-Type','application/pdf' if o.path==path else 'application/zip')
                o.send_header('Content-Length',str(len(body)))
                o.end_headers()
                o.wfile.write(body)
        def read(name,resource,method='GET',**headers):
            req=DirectHTTPS(name,'127.0.0.1',self.ctx,self.srv.server_port)
            try:
                req.request(method,resource,headers={'Host':name,'Cookie':'fixture',**headers})
                with req.getresponse() as r:return r.status,r.read()
            finally:
                req.close()
        def dial(name):
            self.assertIn(name,(short,primary))
            return socket.create_connection(origin.server_address,timeout=5)
        origin=http.server.HTTPServer(('127.0.0.1',0),Origin)
        self.addCleanup(origin.server_close)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.root/'tls/offline.crt',self.root/'tls/offline.key')
        origin.socket=tls.wrap_socket(origin.socket,server_side=True)
        with patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass',MIRROR_MIN_FREE_BYTES='0'), \
             patch.object(g,'STORE',Path(self.store.name)/'guide.db'),patch.object(g,'RETRY',{}), \
             patch.object(g.bypass,'connect_public',side_effect=dial) as connect, \
             patch.object(ssl,'create_default_context',return_value=self.ctx), \
             patch.object(g.data_farm,'ACTIVE',True),patch.object(g.data_farm,'_record'), \
             patch.object(g.data_farm,'count') as count,patch.object(g.data_farm,'observe') as observe:
            thread=threading.Thread(target=origin.serve_forever,daemon=True)
            thread.start()
            try:
                self.assertEqual(read(short,path,'HEAD'),(404,b''))
                self.assertEqual(read(short,path,Purpose='prefetch'),(404,b''))
                self.assertEqual(read(short,path,Host=primary)[0],403)
                self.assertFalse(hits)
                self.assertEqual(read(short,path),(200,pdf))
                self.assertEqual(hits,[(short,path),(primary,path)])
                self.assertEqual(read(primary,path,'HEAD')[0],404)
                self.assertEqual(read(primary,path),(200,pdf))
                self.assertEqual(g.inventory(verify=True)[1],dict(objects=1,bytes=len(pdf),urls=2))
                for name in (short,primary):
                    self.assertEqual(read(name,other),(200,name.encode()))
                for bad in ('loop','ip','query','path','plain'):
                    self.assertEqual(read(short,'/reject/'+bad)[0],503)
                self.assertEqual(read(primary,'/reject/loop')[0],503)
                self.assertEqual(len(hits),11)
            finally:
                origin.shutdown()
                thread.join()
                origin.server_close()
            connect.reset_mock()
            with patch.dict(os.environ,MIRROR_RECOVERY_MODE='offline'):
                for name in (short,primary):
                    self.assertEqual(read(name,other),(200,name.encode()))
                    self.assertEqual(read(name,path,Range='bytes=2-10'),(206,pdf[2:11]))
                    self.assertEqual(read(name,path,'HEAD'),(200,b''))
                    self.assertEqual(read(name,'/not-here.zip')[0],404)
            connect.assert_not_called()
            self.assertEqual(sum(c.args[1] for c in count.call_args_list if c.args[0]=='guides'),
                             2*len(pdf)+len(short)+len(primary))
            for kind,method,status in [('acquired','GET',200),('local','GET',206)]:
                key=[kind,short,'https',method,path,status]
                self.assertIn(tuple(key),[c.args[0] for c in observe.call_args_list])
                self.assertEqual(json.loads(farm_backup.observation_key(key)),key)
            self.assertEqual(len(list(g.files.inventory(verify=True))),2)
            ref=g.files.reference(short,other)
            g.files.remove(ref,hashlib.sha256(short.encode()).hexdigest())
            self.assertIsNone(g.files.open_file(ref))
            self.assertEqual(len(list(g.files.inventory(verify=True))),1)

    def test_original_guide_host_uses_existing_ca_and_local_pdf(self):
        from tools import device_guides as g
        from validation.vault import guide_fixture
        from tools.verify_tls import DirectHTTPS
        import bypass
        name, path = g.GUIDE_HOST, g.PATHS['0042']
        self.assertNotIn(name,bypass.TUNNEL_HOSTS | external_tls.DENIED_HOSTS)
        self.assertIn(name,external_tls.TLS_NAMES)
        def read(method,target,**headers):
            c=DirectHTTPS(name,'127.0.0.1',self.ctx,self.srv.server_port)
            try:
                c.request(method,target,headers={'Host':name,**headers})
                with c.getresponse() as r:return r.status,r.read()
            finally:c.close()
        pdf=guide_fixture()
        with patch.object(g,'STORE',self.root/'guides.sqlite3'), patch.object(g,'fetch',return_value=pdf) as fetch, patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass'):
            for target in (path+'?x=1','/../installer.exe','/'+path,'/'):
                self.assertEqual(read('GET',target)[0],403)
            self.assertEqual(read('POST',path)[0],403)
            self.assertEqual(read('HEAD',path)[0],404)
            fetch.assert_not_called()
            import data_farm as farm
            delivered=threading.Event()
            def notify(key,pending):
                if key==('acquired',name,'https','GET',path,200) and not pending:delivered.set()
            with patch.object(farm,'ACTIVE',True),patch.object(farm,'_record'),patch.object(farm,'observe',side_effect=notify):
                self.assertEqual(read('GET',path),(200,pdf))
                self.assertTrue(delivered.wait(3))
            with patch.dict(os.environ,MIRROR_RECOVERY_MODE='offline'):
                self.assertEqual(read('GET',path,Range='bytes=2-8'),(206,pdf[2:9]))
                self.assertEqual(read('HEAD',path),(200,b''))
                self.assertEqual(read('GET',g.PATHS['0020'])[0],404)
            fetch.assert_called_once_with(path)

    def test_uncatalogued_download_repeats_and_offline_activity(self):
        import data_farm as farm, farm_backup, hashlib
        from tools import device_guides as g
        from tools.verify_tls import DirectHTTPS
        from validation.vault import guide_fixture
        name = g.GUIDE_HOST
        pdf,other='/master-guides/More/New%20Guide.pdf','/updates/Example%20Firmware.exe'
        raw=guide_fixture()
        binary=b'an anonymous example download'
        def receive(path,body,limit,*,folder):
            self.assertEqual(path,other)
            body.write(binary)
            return hashlib.sha256(binary).hexdigest(),len(binary)
        def read(method,path,**headers):
            c=DirectHTTPS(name,'127.0.0.1',self.ctx,self.srv.server_port)
            try:
                c.request(method,path,headers={'Host':name,**headers})
                with c.getresponse() as r:return r.status,r.read()
            finally:c.close()
        saved=threading.Event()
        cached=threading.Event()
        def observe(key,pending):
            if key==('acquired',name,'https','GET',other,200):saved.set()
            if key==('local',name,'https','GET',other,206):cached.set()
        with patch.object(g,'STORE',self.root/'guides.db'), patch.object(g,'RETRY',{}), \
             patch.object(g,'fetch',return_value=raw) as fetch,patch.object(g.files,'receive',side_effect=receive) as stream, \
             patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass',MIRROR_MIN_FREE_BYTES='0'), \
             patch.object(farm,'ACTIVE',True),patch.object(farm,'_record'),patch.object(farm,'observe',side_effect=observe):
            for invalid in (other+'?private=123','/a/%2e%2e/name','/a/%2f/name','/a/%252Fname','/account/name','/a/%00file'):
                self.assertEqual(read('GET',invalid)[0],403)
            self.assertEqual(read('GET',other,Authorization='denied')[0],403)
            self.assertEqual(read('HEAD',other),(404,b''))
            self.assertEqual(read('GET',other,Purpose='prefetch')[0],404)
            stream.assert_not_called()
            self.assertEqual(read('GET',pdf),(200,raw))
            self.assertEqual(read('GET',other),(200,binary))
            self.assertTrue(saved.wait(3))
            with patch.dict(os.environ,MIRROR_RECOVERY_MODE='offline'):
                self.assertEqual(read('GET',other,Range='bytes=2-8'),(206,binary[2:9]))
                self.assertTrue(cached.wait(3))
                self.assertEqual(read('GET',pdf),(200,raw))
                self.assertEqual(read('HEAD',other),(200,b''))
                self.assertEqual(read('GET','/other.exe'),(404,b''))
            fetch.assert_called_once_with(pdf)
            self.assertEqual(stream.call_count,1)
            self.assertIn(g.PREFIX+pdf,g.inventory(True)[0])
            [(path,sha,size)]=g.files.inventory(True)
            self.assertEqual((path,size),(other,len(binary)))
            for kind,code in (('acquired',200),('local',206)):
                key=[kind,name,'https','GET',other,code]
                self.assertEqual(json.loads(farm_backup.observation_key(key)),key)
                self.assertEqual(farm._dashboard_groups([{'group':key}])[0]['group'],key)
            g.files.remove(other,sha)
            self.assertEqual(read('GET',other),(200,binary))
            self.assertEqual(stream.call_count,2)
            (g.files.folder_for(other)/'body').write_bytes(b'x'*size)
            self.assertEqual(read('GET',other)[0],503)
            with self.assertRaises(ValueError):list(g.files.inventory(True))
            self.assertEqual(stream.call_count,2)

    def test_download_host_rejects_nonpublic_resolution(self):
        import bypass,socket
        with patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass'),patch.object(socket,'create_connection') as connect:
            for addr in ('127.0.0.1','10.0.0.16','::1','fc00::1','224.0.0.2','::ffff:127.0.0.1'):
                with patch.object(socket,'getaddrinfo',return_value=[(0,0,0,'',(ip,443)) for ip in ('1.1.1.1',addr)]):
                    with self.assertRaises(OSError):bypass.connect_public(_display.GUIDE_HOST)
            connect.assert_not_called()

    def test_download_history_has_no_visible_paths(self):
        import data_farm as f
        paths=sorted(_display.PUBLIC_GUIDES)
        for kind,code in [('online',200),('request',403),('http',None)]:
            entries=[dict(group=[kind,_display.GUIDE_HOST,'https','GET',path,code],
                        seen=1,total=2,recent=1,pending=0,additional=3,seconds=5,last_seen=i+1)
                     for i,path in enumerate(paths)]
            tunnel=dict(group=['bypass',_display.GUIDE_HOST,'connected'],seen=1)
            result=f._dashboard_groups(entries+[tunnel])
            self.assertEqual(result,[dict(group=[kind,_display.GUIDE_HOST,'https','GET',None,code],
                       seen=5,total=10,recent=5,pending=0,additional=15,seconds=25,last_seen=5),tunnel])
            self.assertEqual(entries[0]['group'][4],paths[0])
            self.assertNotIn('/master-guides/',json.dumps(result))

    def test_local_feedback(self):
        status,raw=self.req();self.assertEqual(status,200);result=json.loads(raw);self.assertTrue(result['local_saved']);self.assertFalse(result['sent_to_razer']);r=vault.inspect_reports()[0];p=Path(self.store.name)/'Vault'/result['local_report_id']/r['archive'];_,_,files=vault.payload(self.raw,'application/json',r['id'],r['received_utc']);vault_zip.verify(p,files,'test.user@example.invalid');self.assertFalse((Path(self.store.name)/'Feedback').exists())
    def test_feedback_outcomes_and_console_privacy(self):
        from queue import Queue
        from validation.vault import submission,attachment,device,MOUSE,EMAIL
        from log_display import console_diagnostic
        from summarize import complete
        events=Queue()
        def capture(event,**fields):
            if event=='http':events.put(dict(fields,event=event,schema=1,utc='2026-01-01T00:00:00+00:00'))
        cases=(
            (submission(attachment([device('MOUSE',170,MOUSE)]),email=''),200,True),
            (submission(),200,False),
            (submission(email=''),422,False),
            (submission(attachment([]),email=''),422,True),
            (b'{"title":"synthetic-private","description":"fixture","zip_log":"bad"}',400,None),
            (b'{"title":"synthetic-private"}',400,None),
        )
        with patch.object(diagnostics,'emit',side_effect=capture),patch.object(diagnostics,'describe',host.describe):
            for flag in ('0','1'):
                detailed=[]
                with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':flag}):
                    for body,status,attached in cases:
                        with self.subTest(diagnostics=flag,status=status,attachment=attached):
                            before=len(vault.inspect_reports())
                            code,response=self.req(body=body)
                            self.assertEqual(code,status)
                            row=events.get(timeout=5)
                            self.assertEqual((row['public_path'],row['category']),(feedback.ENDPOINT,feedback.OUTCOMES[status]))
                            self.assertEqual(row.get('feedback_attachment'),attached)
                            line=console_diagnostic(row)
                            self.assertIn(feedback.ENDPOINT,line)
                            self.assertIn(feedback.OUTCOMES[status].replace('_',' '),line)
                            if attached is None:self.assertNotIn('diagnostic ZIP',line)
                            else:self.assertIn('diagnostic ZIP included' if attached else 'no diagnostic ZIP',line)
                            self.assertTrue(diagnostics.summary_public_path(row))
                            for private in (MOUSE,EMAIL,EMAIL.lower(),'synthetic-private','zip_log','extra_data'):
                                self.assertNotIn(private,line);self.assertNotIn(private,json.dumps(row))
                            rows=vault.inspect_reports()
                            self.assertEqual(len(rows),before+(status==200))
                            if status==200:
                                result=json.loads(response);self.assertTrue(result['local_saved']);self.assertFalse(result['sent_to_razer'])
                                saved=next(r for r in rows if r['id']==result['local_report_id'])
                                self.assertEqual(saved['attachment_present'],attached);self.assertTrue(saved['verified'])
                                self.assertNotIn(saved['id'],line)
                            else:self.assertEqual(response,b'')
                            if flag=='1':detailed.append(row)
                    self.assertFalse((Path(self.store.name)/'Feedback').exists())
                    if flag=='1':
                        evidence=Path(self.store.name)/'synthetic-outcomes.jsonl'
                        evidence.write_text(''.join(json.dumps(row)+'\n' for row in detailed))
                        summary=complete(evidence)
                        self.assertEqual(summary['malformed_records'],0)
                        self.assertEqual(summary['counts'],{'POST 200':2,'POST 422':2,'POST 400':2})
    def test_disabled_feedback_log_label(self):
        from log_display import console_diagnostic
        row=dict(event='http',transport='https',method='POST',status=403,
                 host='apps.razer.com',public_path=feedback.ENDPOINT,category='account_credentials',
                 body_bytes_written=117,body_write_complete=True,elapsed_ms=1)
        self.assertIn('account credentials | feedback blocked locally | 117 bytes | 1ms',console_diagnostic(row))
        for changes in ({'public_path':'/api/silver/'},{'status':200},{'method':'GET'}):
            self.assertNotIn('feedback blocked locally',console_diagnostic(dict(row,**changes)))
    def test_disabled(self):
        with patch.dict(os.environ,{'MIRROR_FEEDBACK_ENABLED':'0','MIRROR_RECOVERY_MODE':'bypass'}):
            for headers in ({},{'Cookie':'synthetic'},{'Authorization':'synthetic'}):
                status,raw=self.req(headers=headers);self.assertEqual(status,403);self.assertFalse(json.loads(raw)['sent_to_razer']);self.assertIn('offline',json.loads(raw)['message'])
            self.assertEqual(vault.inspect_reports(),[])
    def test_live_persistent_toggle(self):
        vault.update_preferences(intake=False);self.assertEqual(self.req()[0],403)
        vault.update_preferences(intake=True);self.assertEqual(self.req()[0],200)
        vault.update_preferences(intake=False);self.assertEqual(self.req()[0],403)
        self.assertEqual(len(vault.inspect_reports()),1)
    def test_unknown_post(self):self.assertEqual(self.req('/api/unknown')[0],403)
    def test_private_headers(self):
        for headers in ({'Cookie':'synthetic'},{'Authorization':'synthetic'},{'Origin':'https://example.invalid'}):
            status,raw=self.req(headers=headers);self.assertEqual(status,403);self.assertFalse(json.loads(raw)['sent_to_razer']);self.assertIn('offline',json.loads(raw)['message'])
        self.assertEqual(vault.inspect_reports(),[])
    def test_expect_rejected_before_body(self):
        import socket
        with patch.dict(os.environ,{'MIRROR_FEEDBACK_ENABLED':'0'}):
            with self.ctx.wrap_socket(socket.create_connection(self.srv.server_address,5),server_hostname='apps.razer.com') as conn:
                conn.sendall(b'POST /api/feedback/report/submit HTTP/1.1\r\nHost: apps.razer.com\r\nOrigin: https://apps.razer.com\r\nContent-Type: application/json\r\nContent-Length: 100\r\nExpect: 100-continue\r\n\r\n')
                response=b''
                while True:
                    data=conn.recv(4096)
                    if not data:break
                    response+=data
                self.assertIn(b'403 Forbidden',response);self.assertNotIn(b'100 Continue',response);self.assertIn(b'Feedback is offline',response)
        self.assertEqual(vault.inspect_reports(),[])
    def test_invalid_body(self):self.assertEqual(self.req(body=b'bad')[0],400)


import json,os,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch,Mock
import service as u,hosting as h,recovery as c,summarize as summary

class Logging(unittest.TestCase):
    def test_acquisition_log_rolling_cutoff(self):
        import datetime, download
        now=datetime.datetime(2027,1,12,6,15,35,657000,tzinfo=datetime.timezone.utc).timestamp()
        old=b'2026-12-14 05:26:57,438 | Docker v0.20 | ACQUISITION | old\nold continuation\n'
        edge=b'2026-12-29 06:15:35,657 | retained cutoff\nretained continuation\n'
        new=b'2027-01-12 06:15:35,657 | latest\n'
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'Log.txt';p.write_bytes(old+edge+new)
            self.assertTrue(download.prune_log(p,now-.001));self.assertEqual(p.read_bytes(),edge+new)
            original=p.stat().st_ino
            self.assertFalse(download.prune_log(p,now-.001));self.assertEqual(p.stat().st_ino,original)
            self.assertTrue(download.prune_log(p,now));self.assertEqual(p.read_bytes(),new)
            self.assertTrue(download.prune_log(p,now+15*86400));self.assertEqual(p.read_bytes(),b'')
    def test_acquisition_log_next_expiry(self):
        import datetime, download
        expiry=datetime.datetime(2027,1,12,6,15,35,657000,tzinfo=datetime.timezone.utc).timestamp()
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);p=root/'Log.txt'
            p.write_bytes(b'undated\n2026-12-29 06:15:37,123 | newer\n2026-12-29 06:15:35,657 | oldest\n')
            self.assertEqual(download.next_log_expiry(p),expiry)
            with patch.multiple(download.a,ROOT=root,LOG=p),patch.object(download.time,'time',return_value=expiry-5):
                self.assertEqual(download.log_retention_check(),expiry)
            with patch.multiple(download.a,ROOT=root,LOG=p),patch.object(download.time,'time',return_value=expiry):
                self.assertAlmostEqual(download.log_retention_check(),expiry+1.466,places=3)
                self.assertEqual(p.read_bytes(),b'undated\n2026-12-29 06:15:37,123 | newer\n')
    def test_acquisition_log_legacy_rotation_consolidation(self):
        import datetime, download
        now=datetime.datetime(2027,1,12,tzinfo=datetime.timezone.utc).timestamp()
        old=b'2026-12-28 23:59:59,998 | expired\n'
        first=b'2026-12-29 00:00:00,000 | first\n'
        middle=b'2027-01-01 00:00:00,000 | middle\n'
        latest=b'2027-01-12 00:00:00,000 | latest\n'
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);p=root/'Log.txt';p.write_bytes(latest)
            (root/'Log.txt.5').write_bytes(old+first);(root/'Log.txt.1').write_bytes(middle)
            unrelated=root/'Log.txt.other';unrelated.write_bytes(b'leave alone')
            self.assertTrue(download.prune_log(p,now-.001));self.assertEqual(p.read_bytes(),first+middle+latest)
            self.assertEqual(set(root.iterdir()),{p,unrelated});self.assertEqual(unrelated.read_bytes(),b'leave alone')
            self.assertFalse(download.prune_log(p,now-.001))
    def test_acquisition_log_atomic_failure_preserves_inputs(self):
        import download
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);p=root/'Log.txt';old=root/'Log.txt.1';p.write_bytes(b'current\n');old.write_bytes(b'older\n')
            with patch.object(download.os,'replace',side_effect=OSError('synthetic failure')):
                with self.assertRaises(OSError):download.prune_log(p)
            self.assertEqual(p.read_bytes(),b'current\n');self.assertEqual(old.read_bytes(),b'older\n')
            self.assertEqual(set(root.iterdir()),{p,old})
    def test_acquisition_log_missing_and_unsafe_files(self):
        import download
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);p=root/'Log.txt';other=root/'unrelated';other.write_bytes(b'data')
            self.assertFalse(download.prune_log(p));self.assertFalse(p.exists())
            p.symlink_to(other)
            with self.assertRaises(ValueError):download.prune_log(p)
            self.assertEqual(other.read_bytes(),b'data');self.assertTrue(p.is_symlink())
            p.unlink();os.link(other,p)
            with self.assertRaises(ValueError):download.prune_log(p)
            self.assertEqual(other.read_bytes(),b'data')
    def test_acquisition_log_idle_writer_lock(self):
        import download
        from operation import exclusive
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);p=root/'Log.txt';p.write_bytes(b'2020-01-01 00:00:00,000 | expired\n')
            with patch.multiple(download.a,ROOT=root,LOG=p):
                with exclusive(root/'.acquisition.lock'):
                    with patch.object(download.time,"time",return_value=1800000000):
                        self.assertEqual(download.log_retention_check(),1800000001)
                    self.assertTrue(p.read_bytes())
                with patch.object(download.time,"time",return_value=1800000000):
                    self.assertEqual(download.log_retention_check(),1800003600)
                self.assertEqual(p.read_bytes(),b'')
    def test_acquisition_log_retains_undated_leading_lines(self):
        import download
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'Log.txt';p.write_bytes(b'undated record\n2020-01-01 00:00:00,000 | expired\ntraceback\n')
            self.assertTrue(download.prune_log(p));self.assertEqual(p.read_bytes(),b'undated record\n')
    def test_shared_pipe_concurrent_processes_and_threads(self):
        env={**os.environ,'PYTHONPATH':str(APPLICATION_DIR/'runtime_logging'),'MIRROR_ATOMIC_LOGGING':'1'}
        worker="import json,threading; def_placeholder=0\ndef run():\n for i in range(150): print('DIAGNOSTICS '+json.dumps({'i':i,'text':'x'*900}),flush=True)\nts=[threading.Thread(target=run) for _ in range(4)]\nfor t in ts:t.start()\nfor t in ts:t.join()"
        read_fd,write_fd=os.pipe()
        children=[subprocess.Popen([sys.executable,'-S','-c',"import sys;sys.path.insert(0,"+repr(str(APPLICATION_DIR/'runtime_logging'))+");import sitecustomize;\n"+worker],env=env,stdout=write_fd,stderr=write_fd) for _ in range(3)]
        os.close(write_fd)
        with os.fdopen(read_fd,'rb') as f:lines=f.read().splitlines()
        for p in children:self.assertEqual(p.wait(timeout=30),0)
        self.assertEqual(len(lines),1800)
        for line in lines:self.assertEqual(len(json.loads(line.removeprefix(b'DIAGNOSTICS '))['text']),900)
    def test_oversize_explicit_error(self):
        env={**os.environ,'PYTHONPATH':str(APPLICATION_DIR/'runtime_logging'),'MIRROR_ATOMIC_LOGGING':'1'}
        p=subprocess.run([sys.executable,'-S','-c',"import sys;sys.path.insert(0,"+repr(str(APPLICATION_DIR/'runtime_logging'))+");import sitecustomize;print('DIAGNOSTICS '+'x'*5000)"],env=env,capture_output=True,check=True)
        self.assertEqual(json.loads(p.stdout.removeprefix(b'LOGGING '))['category'],'oversized_record')

class PublicLogging(unittest.TestCase):
    def test_structured_diagnostic_prefix(self):
        import log_display as display
        row={'schema':1,'event':'startup','category':'diagnostics_enabled','public_catalog_count':3}
        raw=json.dumps(row)
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'records';p.write_text('DIAGNOSTICS '+raw+'\n'+raw+'\n')
            self.assertEqual(summary.complete(p)['totals']['startup_events'],2)
        self.assertEqual(display.diagnostic_payload('DIAGNOSTICS '+raw),raw)
        self.assertIsNone(display.diagnostic_payload('RECOVERY '+raw))
    def test_logging_error_category(self):
        import log_display as display
        self.assertTrue(display.logging_error('LOGGING {"event":"logging_error","category":"oversized_record"}'))
        self.assertFalse(display.logging_error('LOGGING {"event":"maintenance"}'))
    def test_current_labels_by_event(self):
        import log_display as display
        stamp='2026-12-11T05:00:11+00:00'
        cases=(('DIAGNOSTICS ',{'event':'startup','schema':1,'utc':stamp,'public_catalog_count':1},'DIAGNOSTICS'),
               ('RECOVERY ',{'event':'recovery','utc':stamp,'result':'ineligible','detail':'not_eligible'},'RECOVERY'),
               ('MAINTENANCE ',{'event':'maintenance','utc':stamp,'result':'pass_finished','trigger':'manual','exit_code':0},'MAINTENANCE'))
        for prefix,row,component in cases:
            self.assertIn(' | '+component+' | ',display.compact_line(prefix+json.dumps(row)))
    def test_current_diagnostic_framing(self):
        import log_display as display
        row={'schema':1,'event':'startup','category':'diagnostics_enabled','utc':'2026-12-11T05:00:11+00:00'}
        self.assertEqual(display.diagnostic_row(diagnostic_line(row)),row)
        self.assertIn(' | DIAGNOSTICS | ',diagnostic_line(row))
        self.assertTrue(diagnostic_line({**row,'utc':None}).startswith('DIAGNOSTICS '))
    def test_compact_preserves_unknown_and_malformed(self):
        import log_display as display
        for line in ('DIAGNOSTICS broken','DIAGNOSTICS {"event":"future"}','LOGGING {"event":"logging_error"}','{broken'):
            self.assertEqual(display.compact_line(line),line)
        row={'event':'http','method':'GET','transport':'https','status':200,'host':'apps.razer.com','public_path':'/service-worker.js','category':'served','body_bytes_written':99,'body_write_complete':True}
        self.assertIn('HTTPS | GET 200 | apps.razer.com/service-worker.js',display.compact_line('DIAGNOSTICS '+json.dumps(row)))
    def test_atomic_all_structured_prefixes(self):
        env={**os.environ,'PYTHONPATH':str(APPLICATION_DIR/'runtime_logging'),'MIRROR_ATOMIC_LOGGING':'1'}
        worker="import sys;sys.path.insert(0,"+repr(str(APPLICATION_DIR/'runtime_logging'))+");import sitecustomize;\nfor p in ('DIAGNOSTICS ','RECOVERY ','MAINTENANCE ','LOGGING ','INTEGRITY ','DISCOVERY ','STAGING '): print(p+'x'*5000)"
        p=subprocess.run([sys.executable,'-S','-c',worker],env=env,capture_output=True,check=True)
        self.assertEqual(len(p.stdout.splitlines()),7)
        for line in p.stdout.splitlines():self.assertEqual(json.loads(line.removeprefix(b'LOGGING '))['category'],'oversized_record')
    def test_suite_labels_cover_current_matrix(self):
        import log_display as display, management
        labels=[display.suite_label(suite) for suite in management.SUITES]
        self.assertEqual(len(set(labels)),9)
        self.assertNotIn('Additional validation',labels)
    def test_recovery_result_emitted_once(self):
        import recovery as worker_module, io, contextlib
        for worker_type,expected in ((worker_module.Recovery,1),(worker_module.TypedRecovery,0)):
            worker=Mock(spec=worker_type);worker.get.return_value='ineligible'
            if worker_type is worker_module.TypedRecovery:worker.emits_recovery_result=True
            req=Mock();req.rfile=io.BytesIO(b'https://apps.razer.com/synthetic.js\n');req.wfile=io.BytesIO();req.server.worker=worker
            with contextlib.redirect_stdout(io.StringIO()) as output:worker_module.Request.handle(req)
            self.assertEqual(len(output.getvalue().splitlines()),expected)
            self.assertEqual(req.wfile.getvalue(),b'ineligible\n')

class Scheduling(unittest.TestCase):
    def setUp(self):
        u.STOP.clear();self.addCleanup(u.STOP.clear)
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        for key,value in [('REQUEST',self.root/'request'),('MAINTENANCE',self.root/'state')]:
            p=patch.object(u,key,value);p.start();self.addCleanup(p.stop)
    def test_request_idempotent(self):
        with patch.object(u,'health',return_value=0),patch.object(u,'settings',return_value=('automatic',10,100,5)):
            self.assertEqual(u.request_maintenance(),0);self.assertEqual(u.request_maintenance(),0)
            self.assertEqual(u.wait_due(time.time()+100),'manual');self.assertFalse(u.REQUEST.exists())
    def test_offline_request_denied(self):
        with patch.object(u,'settings',return_value=('offline',0,1,1)):
            with self.assertRaises(RuntimeError):u.request_maintenance()
    def test_unready_request_denied(self):
        with patch.object(u,'settings',return_value=('automatic',0,1,1)),patch.object(u,'health',return_value=1):
            with self.assertRaises(RuntimeError):u.request_maintenance()
    def test_due(self):self.assertEqual(u.wait_due(time.time()-1),'scheduled')
    def test_shutdown(self):u.STOP.set();self.assertIsNone(u.wait_due(time.time()+100))
    def test_cycle_order(self):
        with patch.object(u,'settings',return_value=('automatic',0,1,1)),patch.object(u,'execute',return_value=0) as run:
            self.assertEqual(u.maintenance_core(),0);self.assertEqual([x.args[0] for x in run.call_args_list],['download.py','graph_discovery.py','recovery.py','orchestrator.py','service.py'])
    def test_cycle_stops_on_failure(self):
        with patch.object(u,'settings',return_value=('automatic',0,1,1)),patch.object(u,'execute',side_effect=[0,74]) as run:self.assertEqual(u.maintenance_core(),74);self.assertEqual(run.call_count,2)

    def test_recovery_deferral_still_audits(self):
        with patch.object(u,'settings',return_value=('automatic',0,1,1)),patch.object(u,'execute',side_effect=[0,0,75,0,0]) as run,patch.object(u,'message') as log:
            self.assertEqual(u.maintenance_core(),0)
            self.assertEqual(run.call_args.args,('service.py','audit','--console-report'))
            self.assertIn(('RECOVERY','Maintenance recovery deferred | exit=75','WARNING'),[call.args for call in log.call_args_list])
    def test_recovery_does_not_hide_audit_failure(self):
        with patch.object(u,'settings',return_value=('automatic',0,1,1)),patch.object(u,'execute',side_effect=[0,0,75,0,74]):
            self.assertEqual(u.maintenance_core(),74)

    def test_full_failure_delay_survives_recovery_success_and_restart(self):
        import contextlib
        with patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(self.root)}),patch.object(u,'exclusive',return_value=contextlib.nullcontext()),patch.object(u,'settings',return_value=('automatic',0,86400,300)),patch.object(u,'wait_due',side_effect=['manual','retry',None,'scheduled',None,'manual',None]),patch.object(u,'maintenance',side_effect=[1,1,0]),patch.object(u,'retry_only',return_value=0):
            u.usage.record_sweep(True,'no_candidates')
            for failures,delay in [(1,300),(2,600),(0,86400)]:
                self.assertEqual(u.schedule_maintenance(),0)
                state=json.loads(u.MAINTENANCE.read_text())
                self.assertEqual(state['full_failures'],failures)
                self.assertAlmostEqual(state['next_due_epoch']-time.time(),delay,delta=5)

    def test_schedule_history_and_manual_pass(self):
        import contextlib
        u.MAINTENANCE.write_text(json.dumps({'state':'idle','history':[{'result':'pass_finished'}],'next_due_epoch':time.time()+120}))
        with patch.object(u,'exclusive',return_value=contextlib.nullcontext()),patch.object(u,'settings',return_value=('automatic',0,100,5)),patch.object(u,'wait_due',side_effect=['manual',None]),patch.object(u,'maintenance',return_value=0):
            self.assertEqual(u.schedule_maintenance(),0)
        state=json.loads(u.MAINTENANCE.read_text());self.assertEqual(len(state['history']),2);self.assertEqual(state['history'][-1]['trigger'],'manual');self.assertEqual(state['history'][-1]['result'],'pass_finished')
    def test_initial_window_continues_without_resetting_daily_timer(self):
        import contextlib
        with patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(self.root)}),patch.object(u,'exclusive',return_value=contextlib.nullcontext()),patch.object(u,'settings',return_value=('automatic',0,86400,300)),patch.object(u,'wait_due',side_effect=['manual','recovery',None]) as wait,patch.object(u,'maintenance',return_value=0),patch.object(u,'recovery_only',return_value=0) as continuation:
            u.usage.record_sweep(False,'window')
            self.assertEqual(u.schedule_maintenance(),0)
            continuation.assert_called_once()
            self.assertEqual(wait.call_args_list[1].args[0],wait.call_args_list[2].args[0])
            self.assertIsNotNone(wait.call_args_list[1].args[1])
            u.usage.configure(acquisition='paused')
            self.assertFalse(u.recovery_continuation())
    def test_requested_scope_from_initial_startup(self):
        with patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(self.root)}),patch.object(u,'settings',return_value=('automatic',0,86400,300)),patch.object(u,'maintenance_core_scoped',side_effect=lambda:os.environ.get('MIRROR_REVIEW_SCOPE')):
            self.assertEqual(u.maintenance_core(),'requested')
            with u.review_scope(bootstrap=True):
                self.assertTrue(u.usage.restricted());self.assertTrue(u.usage.initial_review())
                self.assertFalse(u.usage.wanted('https://apps.razer.com/synapse/products/101/ui/manifest.json'))
            u.usage.record_sweep(True,'no_candidates')
            self.assertEqual(u.maintenance_core(),'requested')
            u.usage.configure(scope='full')
            self.assertEqual(u.maintenance_core(),'full')
    def test_new_model_wakes_recovery_without_daily_maintenance(self):
        with patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(self.root)}):
            u.usage.record_sweep(True,'no_candidates')
            u.usage.record_pending('https://apps.razer.com/synapse/products/170/mw/manifest.json')
            clock=[1000]
            with patch.object(u.time,'time',side_effect=lambda:clock[0]),patch.object(u.STOP,'wait',side_effect=lambda seconds:clock.__setitem__(0,clock[0]+seconds)):
                self.assertEqual(u.wait_due(87400,87400),'recovery')
                self.assertEqual(clock[0],1002)
            self.assertTrue(u.recovery_continuation())

    def test_schedule_interrupted_history(self):
        import contextlib
        u.MAINTENANCE.write_text(json.dumps({'state':'running','current':{'started':'synthetic'},'history':[]}))
        with patch.object(u,'exclusive',return_value=contextlib.nullcontext()),patch.object(u,'settings',return_value=('automatic',0,100,5)),patch.object(u,'wait_due',return_value=None):self.assertEqual(u.schedule_maintenance(),0)
        self.assertEqual(json.loads(u.MAINTENANCE.read_text())['history'][0]['result'],'interrupted_restart')

class Diagnostics(unittest.TestCase):
    def fixture(self):return {'schema':1,'event':'http','status':404,'category':'unresolved_resource','host':'apps.razer.com','public_path':None,'method':'HEAD','alias_declaration':'none','body_bytes_written':0,'credential_headers':{'cookie':False,'authorization':False,'proxy_authorization':False},'query_shape':'feedback_navigation_unrecognized'}
    def test_group_no_raw_query(self):
        with patch.object(h.policy,'typed_describe',return_value=self.fixture()),patch.object(h.policy,'STRICT_PRIVACY',return_value=None):
            req=Mock(path='/unknown.js?secret=abc');a=h.describe(req,404);req.path='/unknown.js?secret=xyz';b=h.describe(req,404)
            self.assertEqual(a['unresolved_group'],b['unresolved_group']);self.assertEqual(a['resource_kind'],'.js');self.assertNotIn('secret',json.dumps(a));self.assertNotIn('unknown.js',json.dumps(a))
    def test_private_excluded(self):
        row=self.fixture();row['credential_headers']['cookie']=True
        with patch.object(h.policy,'typed_describe',return_value=row):self.assertNotIn('unresolved_group',h.describe(Mock(path='/unknown.js'),404))
    def test_summary_feedback_shape(self):
        row=self.fixture();row.update(unresolved_group='a'*24,resource_kind='.js')
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'log';p.write_text(json.dumps(row)+'\n'+'broken\n[]\n');r=summary.complete(p)
            self.assertEqual(r['malformed_records'],2);self.assertEqual(r['totals']['http_records'],1);self.assertEqual(r['unresolved_groups'][0]['count'],1)
    def test_catalog_independent_only(self):
        cat=Mock();cat.rows={'https://apps.razer.com/a.js':{},'https://apps.razer.com/b.js':{}};cat.indexed={'https://apps.razer.com/b.js'};cat.conflicts=set();cat.scanned=1;cat.eligible.return_value={'bytes':None,'sha256':None,'md5':None}
        with tempfile.TemporaryDirectory() as folder,patch.object(c,'read_record',return_value=None):
            cat.root=Path(folder);r=c.catalog_report(cat)
        self.assertEqual(r['eligible_missing'],1);self.assertEqual(r['candidates'][0]['source'],'https://apps.razer.com/a.js')

class CompactReportLogging(unittest.TestCase):
    def test_timestamp_and_http_severity(self):
        import log_display as d
        row={'event':'http','utc':'2026-01-01T01:02:03.123456+01:00','status':200,'method':'GET','transport':'https','body_write_complete':False,'body_bytes_written':1,'category':'served'}
        out=d.compact_line('DIAGNOSTICS '+json.dumps(row))
        self.assertTrue(out.startswith('2026-01-01 00:02:03 UTC | WARNING | HTTPS | GET 200'))
        self.assertIn('transfer incomplete',out)
        row.update(status=503,body_write_complete=True)
        self.assertIn(' | ERROR | ',d.compact_report(row))
        row.update(status=403,category='post_disabled')
        self.assertIn(' | INFO | ',d.compact_report(row))
    def test_scheduler_outcome_severity_and_persistent_schema(self):
        import scheduler,contextlib
        for code,result,level in ((0,'pass_finished','INFO'),(74,'deferred','WARNING'),(1,'failed','ERROR')):
            with tempfile.TemporaryDirectory() as folder,patch.object(scheduler,'run_child',return_value=code),contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(scheduler.schedule('external-certificates',folder,86400,300,threading.Event(),['unused'],True),code)
                self.assertIn(' | '+level+' | SCHEDULER | External certificate check | '+result.replace('_',' ').upper(),out.getvalue())
                saved=json.loads((Path(folder)/'external-certificates_status.json').read_text())
                self.assertEqual(saved['history'][-1]['result'],result)
    def test_recovery_known_outcomes_without_empty_detail(self):
        import log_display as d
        for result, label in (('upstream_404','Resource unavailable'),('upstream_410','Resource gone'),('cooldown','Retry cooldown active'),('budget','Recovery budget reached'),('available','Verified recovery object available')):
            with self.subTest(result=result):
                text=d.compact_report({'event':'recovery','result':result,'detail':'none'})
                self.assertIn(label,text);self.assertNotIn(' | none',text)
        self.assertIn('mime mismatch',d.compact_report({'event':'recovery','result':'recovery_failed','detail':'mime_mismatch'}))
    def test_recovery_null_and_timestamp(self):
        import log_display as d
        row={'event':'recovery','result':'ineligible','detail':'no_independent_declaration','historical_candidate':None}
        out=d.compact_line('RECOVERY '+json.dumps(row))
        self.assertTrue(out.startswith('[timestamp unavailable] | INFO | RECOVERY | INELIGIBLE'))
        self.assertNotIn('historical candidate',out)
        row.update(result='integrity_failed',historical_candidate=1)
        out=d.compact_line('2026-01-01T00:00:00.123456789Z RECOVERY '+json.dumps(row))
        self.assertTrue(out.startswith('2026-01-01 00:00:00 UTC | ERROR | RECOVERY'))
        self.assertIn('historical candidate=1',out)
    def test_maintenance_duration_clock_adjustment(self):
        import log_display as d
        row={'event':'maintenance','result':'pass_finished','trigger':'manual','exit_code':0,'next_delay_seconds':86400,'started':'2026-01-01T00:00:00+00:00','finished':'2026-01-01T00:03:04.020000+00:00'}
        self.assertIn('wall-clock duration=184.02s',d.compact_report(row))
        row['finished']='2025-12-31T23:59:00+00:00'
        self.assertIn('duration unavailable (clock adjusted)',d.compact_report(row))
    def test_multiline_and_structured_report(self):
        import log_display as d
        row={'mode':'dependency_graph_observation','finished_utc':'2026-01-01T00:00:00Z','counts':{'upstream':{'digest_match':127,'changed_candidate':1}},'live_attempts':128,'inventory_stable':True,'resources_written':0}
        old=list(d.compact_stream(json.dumps(row,indent=2).splitlines()))
        self.assertEqual(len(old),1)
        self.assertEqual(old[0],d.compact_line('DISCOVERY '+json.dumps(row)))
        self.assertIn('DISCOVERY | Upstream review | attempted=128 | changed=1',old[0]);self.assertNotIn('digest matches=',old[0])
    def test_staging_and_zero_coverage(self):
        import log_display as d
        row={'stage':{'mode':'isolated_staging','documents_archived':31,'objects_added':0,'objects_reused':31,'production_resources_written':0,'production_activation':False},'coverage':{'universe_count':1727,'remaining':575},'candidate_count':6}
        self.assertIn('UPDATE | Package review | attempted=unknown | changed=unknown',d.compact_report(row))
        row['stage'].update(attempted=31,changed_resources=0,changed_urls=[])
        row['coverage'].update(universe_count=0,remaining=0)
        self.assertIn('UPDATE | Package review | attempted=31 | changed=0',d.compact_report(row))
    def test_activation_state_and_mime_detail_are_distinct_and_filtered(self):
        import log_display as d
        row={'stage':{'mode':'isolated_staging','documents_archived':31,'objects_added':0,'objects_reused':31,'production_resources_written':0,'production_activation':False},'coverage':{'universe_count':100,'remaining':100},'candidate_count':0,'activation_enabled':True,'activation':{'overlay_entries':2,'changed':False}}
        url='https://apps.razer.com/sophie/manifest.json'
        row['stage'].update(attempted=31,changed_resources=1,changed_urls=[url]);row['activation'].update(changed_resources=1,changed_urls=[url])
        line=d.compact_report(row);self.assertIn('UPDATE | Package review | attempted=31 | changed=1',line);self.assertNotIn('activation enabled=',line);self.assertNotIn('overlay entries=',line)
        row={'event':'recovery','result':'recovery_failed','detail':'mime_mismatch','mime_diagnostic':{'expected':['audio/wav'],'received':'text/html','payload':'html'}}
        self.assertIn('expected MIME=audio/wav | received MIME=text/html | payload hint=html',d.compact_report(row))
        row['mime_diagnostic'].update(received='secret',payload='private')
        self.assertNotIn('secret',d.compact_report(row));self.assertNotIn('private',d.compact_report(row))
    def test_multiline_unknown_truncated_interleaved_passthrough(self):
        import log_display as d
        for lines in (['{','  "unknown": 2','}'],['{','  "unknown": 2'],['{','  "unknown": 2','another log','}']):
            self.assertEqual(list(d.compact_stream(lines)),lines)
    def test_report_record_preserves_fields_and_adds_time(self):
        import log_display as d,io,contextlib
        record={'event':'recovery','result':'ineligible','detail':'no_independent_declaration','historical_candidate':None}
        with contextlib.redirect_stdout(io.StringIO()) as out: d.report_record('RECOVERY',record)
        line=out.getvalue().strip();self.assertRegex(line,r'^\d{4}-\d{2}-\d{2} .* UTC \| INFO \| RECOVERY \| INELIGIBLE \| no independent declaration$');self.assertNotIn('None',line)
    def test_runtime_flags_and_cli_audit_contract(self):
        import service as b
        with patch.object(b,'settings',return_value=('automatic',0,1,1)),patch.object(b,'execute',return_value=0) as run:
            self.assertEqual(b.maintenance_core(),0)
            self.assertEqual([x.args for x in run.call_args_list],[('download.py',),('graph_discovery.py','--console-report'),('recovery.py','maintenance'),('orchestrator.py','cycle','--console-report'),('service.py','audit','--console-report')])
        for flag in (False,True):
            args=['service.py','audit']+(['--console-report'] if flag else [])
            with patch.object(sys,'argv',args),patch.object(b,'audit') as audit:
                self.assertEqual(b.main(),0);audit.assert_called_once_with(console_report=flag)
    def test_acquisition_console_only_override(self):
        import acquisition as a,logging
        record=logging.LogRecord('synthetic',logging.INFO,'',1,'STAGE | %s',('preserve_visuals',),None)
        record.console_resource_message='ACQUISITION | Preserve visual resources'
        self.assertEqual(a.ConsoleResourceFormatter('%(message)s').format(record),'ACQUISITION | Preserve visual resources')
        self.assertEqual(logging.Formatter('%(message)s').format(record),'STAGE | preserve_visuals')

    def test_update_summary_bounded_and_private_paths_omitted(self):
        import log_display as d
        urls=['https://apps.razer.com/sophie/static/media/cloud_yellow.3e460cca.svg', 'https://apps.razer.com/private?token=SECRET', 'https://apps.razer.com/account/credentials.json']
        with patch('diagnostics.recovery_log_target',side_effect=lambda u:u if 'cloud_yellow' in u else None):
            out=d.update_resource_suffix(urls)
            self.assertIn('cloud_yellow',out);self.assertIn('additional or protected=2',out)
            self.assertNotIn('SECRET',out);self.assertNotIn('credentials',out)
            self.assertEqual(d.update_resource_suffix([]),'')
            self.assertIn('resource names withheld=1',d.update_resource_suffix([urls[1]]))

    def test_maintenance_stage_announcements(self):
        import service as u
        with patch.object(u,'settings',return_value=('automatic',0,1,1)),patch.object(u,'execute',return_value=0),patch.object(u,'message') as log:
            self.assertEqual(u.maintenance_core(),0)
            labels=[c.args[1] for c in log.call_args_list]
            self.assertEqual(labels,['Preserve resources','Check upstream resources','Process eligible recovery resources','Review and activate eligible resource updates','Verify preserved resources and recovery integrity'])

class DiagnosticPresentation(unittest.TestCase):
    def sample(self):
        return {'schema':1,'utc':'2026-01-01T00:00:00.123456+00:00','event':'http','status':200,
                'additional_responses':0,'declared_content_length':99,'body_bytes_written':99,
                'body_write_complete':True,'elapsed_ms':10,'method':'GET','transport':'https',
                'host':'apps.razer.com','public_path':'/synapse/dashboard/service-worker.js',
                'query_present':False,'alias_declaration':'none','credential_headers':{'cookie':False,'authorization':False,'proxy_authorization':False},'category':'served','query_shape':'none'}
    def test_live_and_structured_http_display_parity(self):
        import log_display as d
        row=self.sample(); row.update(body_write_complete=False,transfer_failure='peer_disconnected',expected_body_bytes=120,public_path=None,path_protection='private_resource')
        self.assertEqual(d.console_diagnostic(row),d.compact_report(row))
        self.assertIn('[private resource protected]',d.compact_report(row))
        self.assertIn('expected 120 bytes',d.compact_report(row))
        self.assertNotIn('credential_headers',d.compact_report(row))
    def test_tls_classification_and_display(self):
        import diagnostics as diag,log_display as d
        for reason,category in (('UNEXPECTED_EOF_WHILE_READING','tls_peer_eof'),('TLSV1_ALERT_UNKNOWN_CA','tls_peer_unknown_ca'),('SSLV3_ALERT_BAD_CERTIFICATE','tls_peer_bad_certificate'),('CALLBACK_FAILED','tls_sni_or_callback'),('HTTP_REQUEST','tls_plain_http'),('WRONG_VERSION_NUMBER','tls_protocol_mismatch'),('unknown-private-text','tls_handshake_failed')):
            with self.subTest(reason=reason):
                self.assertEqual(diag.tls_failure_category(Mock(reason=reason)),category)
                row={'schema':1,'utc':'2026-01-01T00:00:00+00:00','event':'connection','category':category,'stage':'tls_handshake','host':'apps.razer.com','peer_timeout':False}
                self.assertEqual(d.console_diagnostic(row),d.compact_report(row))
                self.assertIn(' | TLS | ',d.console_diagnostic(row));self.assertNotIn('unknown-private-text',d.console_diagnostic(row))
                self.assertEqual(d.diagnostic_row(diagnostic_line(row)),row)
                self.assertEqual(d.diagnostic_class(row)[1],'INFO' if category=='tls_peer_eof' else 'WARNING')
        self.assertEqual(diag.tls_failure_category(TimeoutError()),'tls_handshake_failed')
    def test_lossless_readable_roundtrip(self):
        import log_display as d
        row=self.sample(); row.update(extra='a | b\n☃',result='true',status_text='123',nested={'x':'|','z':None})
        line=diagnostic_line(row)
        self.assertTrue(line.startswith('2026-01-01 00:00:00.123456 UTC | INFO | HTTPS | DIAGNOSTIC | event=http | method=GET | status=200'))
        self.assertEqual(len(line.splitlines()),1)
        self.assertEqual(d.diagnostic_row(line),row)
        self.assertEqual(d.diagnostic_row('2026-01-01T00:00:01.123456789Z '+line),row)
        self.assertEqual(d.compact_line(line),d.compact_line('DIAGNOSTICS '+json.dumps(row)))
    def test_structured_and_readable_jsonl_export(self):
        import log_display as d
        row=self.sample();old=json.dumps(row);new=diagnostic_line(row)
        lines=['unrelated','DIAGNOSTICS '+old,new]
        self.assertEqual([json.loads(x) for x in d.export_diagnostics(lines)],[row]*2)
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'records';p.write_text('\n'.join(lines[1:]+[old])+'\n')
            self.assertEqual(summary.complete(p)['totals']['http_records'],3)
            self.assertEqual(summary.complete(p)['malformed_records'],0)
    def test_malformed_records_fail_export_but_remain_visible(self):
        import log_display as d
        line=diagnostic_line(self.sample())+' | status=503'
        self.assertEqual(d.compact_line(line),line)
        with self.assertRaises(ValueError):list(d.export_diagnostics([line]))
        for line in ('DIAGNOSTICS broken','LOGGING {"event":"logging_error","category":"oversized_record"}'):
            with self.assertRaises(ValueError):list(d.export_diagnostics([line]))
    def test_policy_errors_and_no_response(self):
        import log_display as d
        row=self.sample()
        for category in ('account_credentials','account_identifier','device_identifier','invalid_target','post_disabled'):
            row.update(status=403,category=category)
            self.assertIn(' | INFO | HTTPS | ',diagnostic_line(row))
            self.assertIn(' | INFO | HTTPS | ',d.compact_report(row))
        row.update(status=403,category='host_sni_mismatch');self.assertIn(' | WARNING | ',diagnostic_line(row))
        row.update(status=None,category='no_http_response');self.assertIn('GET NO RESPONSE',d.compact_report(row));self.assertIn(' | WARNING | ',diagnostic_line(row))
        row.update(status=503,category='integrity_or_availability');self.assertIn(' | ERROR | ',diagnostic_line(row))
        row={'schema':1,'utc':'2026-01-01T00:00:00+00:00','event':'diagnostic_error','category':'classification_failed'}
        self.assertIn(' | ERROR | DIAGNOSTICS | ',d.compact_line(diagnostic_line(row)))
    def test_enabled_and_disabled_emit_same_filtered_console(self):
        import diagnostics as d,contextlib,io
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder); path=root/'Diagnostics/runtime.jsonl'; outputs=[]
            for flag in ('0','1','0'):
                with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':flag,'MIRROR_FEEDBACK_DIR':folder}),contextlib.redirect_stdout(io.StringIO()) as output:
                    d.emit('http',**{k:v for k,v in self.sample().items() if k not in ('schema','utc','event')})
                outputs.append(output.getvalue().split(' UTC | ',1)[1]);self.assertNotIn('credential_flags',output.getvalue());self.assertNotIn('DIAGNOSTIC |',output.getvalue())
                if len(outputs)==1:self.assertFalse((root/'Diagnostics').exists())
                else:
                    rows=path.read_text().splitlines();self.assertEqual(len(rows),1);row=json.loads(rows[0]);self.assertEqual(row['public_path'],self.sample()['public_path']);self.assertEqual(row['credential_headers'],self.sample()['credential_headers'])
            self.assertEqual(outputs[0],outputs[1]);self.assertEqual(outputs[1],outputs[2])
    def test_optional_file_view_existing_schema(self):
        import log_display as d
        row={'utc':'2026-01-01T00:00:00+00:00','method':'GET','status':403,'category':'account_credentials'}
        self.assertIn(' | INFO | REQUEST FILE | GET 403 | account credentials',d.compact_line(json.dumps(row)))
        self.assertEqual(list(d.export_diagnostics([json.dumps(row)])),[])
    def test_readable_record_atomic_oversize(self):
        env={**os.environ,'PYTHONPATH':str(APPLICATION_DIR/'runtime_logging'),'MIRROR_ATOMIC_LOGGING':'1'}
        worker="import sys;sys.path.insert(0,"+repr(str(APPLICATION_DIR/'runtime_logging'))+");import sitecustomize;print('2026-01-01 00:00:00 UTC | INFO | HTTPS | DIAGNOSTIC | '+'x'*5000)"
        p=subprocess.run([sys.executable,'-S','-c',worker],env=env,capture_output=True,check=True)
        self.assertEqual(json.loads(p.stdout.removeprefix(b'LOGGING '))['category'],'oversized_record')

class LeanDiagnosticTests(unittest.TestCase):
    @contextlib.contextmanager
    def farm(self):
        import data_farm as f
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ,{'MIRROR_INITIAL_ACQUISITION':'0','MIRROR_PORTAL_PORT':'19444'}), patch.object(f,'ACTIVE',False), patch.object(f,'BASE',Path(folder)/'farm'), patch.object(f,'PENDING',{}), patch.object(f,'LIVE',{}), patch.object(f,'LAST',0), patch.object(f,'DIRS',tuple(Path(folder)/d for d in ('data','recovery','refresh'))):
            f.start()
            try:yield f
            finally:f.flush()

    def test_comparison_bytes_suspension_snapshot_and_restore(self):
        import farm_maintenance as runs, farm_backup as backup
        with self.farm() as f,patch.object(f,'suspension_summary',return_value=(28,[])):
            stamp='2026-01-10T01:00:00Z'
            with patch.object(time,'time',return_value=runs.epoch(stamp)+180):
                entry=dict(started=stamp,trigger='scheduled',result='running')
                runs.record(entry)
                with runs.children(entry):
                    f.downloaded(b'1234','updates','scripts')
                    f.downloaded(b'abc','updates','manifests')
                    runs.add('unchanged_bytes',4)
                    runs.add('not_modified',2)
                f.downloaded(b'abc','updates')
                f.flush()
                runs.record(dict(entry,finished='2026-01-10T01:02:00Z',result='pass_finished'))
            def report():
                return f.snapshot()[1]['maintenance']['summaries'][runs.local_date(runs.epoch(stamp)).isoformat()]
            row=report()
            self.assertEqual([row[n] for n in ('bytes','manifests','scripts','unchanged_bytes','not_modified',
                                               'suspended','updated','recovered')],[7,3,4,4,2,28,0,0])
            out=io.BytesIO()
            backup.write_snapshot(f._db(),out)
            raw=out.getvalue()
            def restore(action):
                return backup.restore(f._db(),io.BytesIO(raw),len(raw),action,'https://razer.home.arpa')
            restore(restore('preview')['ticket'])
            self.assertEqual(report(),row)

    def test_hourly_and_layout_restore(self):
        import farm_backup as backup, farm_layout
        with self.farm() as f, patch.object(backup,'REVIEWS',{}):
            layout=farm_layout.defaults()
            layout['units']='GB'
            layout['panels'].reverse()
            farm_layout.save(json.dumps(layout).encode())
            layout['period']='24h'
            self.assertEqual(farm_layout.save(b'{"period":"24h"}'),layout)
            for period in ['24 hours','999','2026-13','</body>',7]:
                with self.assertRaises(ValueError):farm_layout.save(json.dumps({'period':period}).encode())
            f.count('served',120)
            f.count('razer_requests',1,443)
            f.flush()
            before=f.snapshot()[1]
            self.assertEqual(sum(x.get('0',{}).get('served',0) for x in before['hourly'].values()),120)
            self.assertEqual(before['overall']['0']['served'],120)
            output=io.BytesIO()
            backup.write_snapshot(f._db(),output)
            farm_layout.save(b'{"period":"14"}')
            f.count('served',55)
            f.flush()
            def restore(payload,action='preview'):
                return backup.restore(f._db(),io.BytesIO(payload),len(payload),action,'https://razer.home.arpa')
            raw=output.getvalue()
            restore(raw,restore(raw)['ticket'])
            self.assertEqual(farm_layout.saved(),layout)
            after=f.snapshot()[1]
            self.assertEqual(after['overall'],before['overall'])
            self.assertEqual(sum(x.get('0',{}).get('served',0) for x in after['hourly'].values()),120)
            previous=io.BytesIO()
            backup.write_snapshot(f._db(),previous,True)
            raw=previous.getvalue()
            restore(raw,restore(raw)['ticket'])
            self.assertEqual(farm_layout.saved()['period'],'14')
            self.assertEqual(f.snapshot()[1]['overall']['0']['served'],175)
            f.disconnect()

    def test_release_assets_only_and_offline(self):
        from tools import portal_settings as s
        def asset(name,**flags):
            return [dict(dict(draft=False,prerelease=False,assets=[dict(name=name,state='uploaded')]),**flags)]
        name='Razer-Synapse4-Docked_v0.20.1.zip'
        self.assertTrue(s.newer(asset(name)))
        self.assertTrue(s.newer(asset('Razer-Synapse4-Docked_v0.21_Build.zip')))
        self.assertFalse(s.newer(asset(name,draft=True)))
        self.assertFalse(s.newer(asset(name,prerelease=True)))
        for other in ('README.md','Installer_v9.0.zip','Razer-Synapse4-Docked_v0.20_Dashboard.zip','Razer-Synapse4-Docked_v0.9.zip'):
            self.assertFalse(s.newer(asset(other)))
        with patch.object(s.bypass,'enabled',return_value=False),patch.object(s,'check_release') as check:
            self.assertFalse(s.update_available())
            check.assert_not_called()

    def test_recent_device_activity_is_per_model_and_keeps_inventory(self):
        from tools import device_resources as dr
        import usage
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{'MIRROR_CONTROL_DIR':tmp}):
            url='https://apps.razer.com/synapse/products/214/mw/installer-manifest.json'
            self.assertTrue(usage.record(dict(source=url,bytes=32,sha256='1'*64)))
            stamp=int(time.time())
            from contextlib import closing
            with closing(usage.connection(Path(tmp))) as db:
                stamp=db.execute('SELECT seen FROM model_activity WHERE model=?',('214',)).fetchone()[0]
            for age,visible in ((0,True),(604800,True),(604801,False)):
                with patch.object(dr,'_now',return_value=dr.datetime.fromtimestamp(stamp+age,dr.timezone.utc)):
                    self.assertEqual(set(dr.server_activity()[0]),{'00D6'} if visible else set())
            self.assertEqual(usage.requested_models(),{'214'})
            self.assertEqual(len(usage.rows()),1)

    def test_farm_resource_links_and_response_privacy(self):
        """Count GETs, ranges, HEAD, misses and denials exactly once on the production handler."""
        import usage, unresolved
        with self.farm() as f, patch.object(diagnostics,'_emit_record'), patch.object(feedback,'diagnostic'), \
                patch.object(policy,'MODE','offline'), patch.object(server,'OVERLAY_ENABLED',False), \
                patch.object(unresolved,'observe_http'), patch.object(usage,'record'), \
                patch.object(diagnostics,'FARM_PATHS',{}), patch.object(server,'ROOT',f.DIRS[0]):
            hostname='apps.razer.com'
            target='/synapse/public-feature.js'
            url='https://'+hostname+target
            body=b'abcdefg'
            root=server.ROOT/hostname
            root.mkdir(parents=True)
            (root/(hashlib.sha256(url.encode()).hexdigest()+'.resource')).write_bytes(body)
            (server.ROOT/'package_integrity.json').write_text(json.dumps({
                url:dict(source=url,bytes=len(body),sha256=hashlib.sha256(body).hexdigest(),content_type='application/javascript')}))
            srv=host.HTTP(('127.0.0.1',0))
            t=threading.Thread(target=srv.serve_forever,daemon=True)
            t.start()
            def request(method,path,code,**headers):
                c=http.client.HTTPConnection('127.0.0.1',srv.server_port,timeout=5)
                try:
                    c.request(method,path,headers={'Host':hostname,**headers})
                    reply=c.getresponse()
                    raw=reply.read()
                    self.assertEqual(reply.status,code)
                    return raw
                finally:c.close()
            try:
                self.assertEqual(request('GET',target,200),body)
                self.assertEqual(request('GET',target,206,Range='bytes=1-2'),b'bc')
                self.assertEqual(request('HEAD',target,200),b'')
                request('GET','/unlisted-example.js?x=untrusted-value',404)
                request('GET','/missing-auth',403,Authorization='Bearer protected-value')
                request('GET','/synapse/dashboard/manifest.json',404)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join()
            f.export()
            raw=f.public_data()
            view=json.loads(raw)
            self.assertEqual(view['session']['0'],{'served':9,'local_links':3})
            self.assertEqual(view['resources']['local_links'],3)
            self.assertNotIn('requests',view['session']['80'])
            port=view['session']['80']
            self.assertNotIn('razer_other',port)
            self.assertEqual([port[k] for k in ('razer_requests','razer_local',
                                                'razer_blocked','razer_not_found')],[6,3,1,2])
            self.assertGreater(port['razer_in'],100)
            self.assertGreater(port['razer_out'],len(body)+2)
            self.assertEqual(sum(r['seen'] for r in view['live']),6)
            rows=[r['group'] for r in view['live']]
            self.assertIn(['local',hostname,'http','HEAD',target,200],rows)
            self.assertIn(['local',hostname,'http','GET',target,206],rows)
            self.assertIn(['request',hostname,'http','GET','/synapse/dashboard/manifest.json',404],rows)
            self.assertNotIn(b'unlisted-example',raw)
            self.assertNotIn(b'untrusted-value',raw)
            self.assertNotIn(b'protected-value',raw)
            self.assertNotIn(b'missing-auth',raw)
            f.start()
            f.export()
            restarted=json.loads(f.public_data())
            self.assertEqual(restarted['live'],view['live'])
            self.assertFalse(restarted['session'])
            self.assertEqual(restarted['overall']['0']['local_links'],3)
            self.assertEqual(sum(row['total'] for row in restarted['observations']),6)
            self.assertEqual(restarted['overall']['80']['razer_not_found'],2)

    def test_blocked_paths_require_an_observed_public_target(self):
        from types import SimpleNamespace
        from email.message import Message
        with self.farm() as f, patch.object(diagnostics, 'FARM_PATHS', {}):
            def record(host, method, path, wire=None):
                headers = Message()
                headers['Host'] = host
                h = SimpleNamespace(farm_service='razer', command=method, headers=headers,
                                    connection=object(), path=path, body_written=0,
                                    requestline=f'{method} {wire or path} HTTP/1.1')
                info = diagnostics.describe_basic(h, 403)
                diagnostics.farm_response(h, info, 403, True)

            host = 'manifest.razerapi.com'
            for route in diagnostics.LEGACY_MANIFEST_PATHS:
                record(host, 'POST', route)
            record(host, 'POST', route + '?token=do-not-record')
            record(host, 'GET', route)
            record('apps.razer.com', 'GET', '/')
            record('apps.razer.com', 'GET', '/', '//')
            record('apps.razer.com', 'POST', '/account/private')
            record('apps.razer.com', 'GET', '/unreviewed')
            record('apps.razer.com', 'GET', '/synapse/dashboard/index.html?x=private-data')
            f.export()
            raw = f.public_data()
            groups = {tuple(x['group']): x['seen'] for x in json.loads(raw)['live']}
            self.assertEqual(sum(groups.values()), 10)
            for path in diagnostics.LEGACY_MANIFEST_PATHS:
                self.assertEqual(groups['request',host,'http','POST',path,403],1)
            self.assertEqual(groups['request',host,'http','POST',None,403],1)
            self.assertEqual(groups['request',host,'http','GET',None,403],1)
            self.assertEqual(groups['request','apps.razer.com','http','GET','/',403],1)
            self.assertEqual(groups['request','apps.razer.com','http','GET',None,403],2)
            self.assertEqual(groups['request','apps.razer.com','http','POST',None,403],1)
            for value in (b'private-data', b'account/private', b'do-not-record', b'unreviewed'):
                self.assertNotIn(value,raw)

    def test_port_total_and_unknown_path_labels(self):
        import farm_transfers, farm_activity
        self.assertIn("'Both Ports'", farm_transfers.SCRIPT)
        self.assertNotIn('data.docker_ip', farm_transfers.SCRIPT.split('function publishedPorts(')[1].split('\n}')[0])
        self.assertIn("route=path||'Unknown Path'", farm_activity.SCRIPT)
        self.assertIn("retry:['Retry'",farm_transfers.SCRIPT)
        self.assertIn("recovered_files:['Recovered'",farm_transfers.SCRIPT)
        self.assertNotIn('recovery:',farm_transfers.SCRIPT.split('const runSymbols=')[1].split(';')[0])
        self.assertNotIn('Background runs',farm_transfers.SCRIPT)

    def test_paths_after_large_resource_catalog(self):
        from types import SimpleNamespace
        from email.message import Message
        import farm_backup
        d=diagnostics
        with self.farm() as f, patch.object(d,'FARM_PATHS',{}):
            def record(host,method,path,status,source=None):
                headers=Message()
                headers['Host']=host
                h=SimpleNamespace(farm_service='razer',command=method,headers=headers,
                                  connection=object(),path=path,body_written=0,
                                  requestline=f'{method} {path} HTTP/1.1',verified_resource_source=source)
                d.farm_response(h,d.describe_basic(h,status),status,True)
            apps='apps.razer.com'
            for n in range(2258):
                target=f'/synapse/dashboard/static/js/{n}.bundle.js'
                record(apps,'GET',target,200,'https://'+apps+target)
            record(apps,'HEAD',target,200,'https://'+apps+target)
            record(apps,'GET','/api/?x=protected-value',404)
            record(apps,'POST','/api/',403)
            record(apps,'POST','/api/v1/config?x=protected-value',403)
            record(apps,'GET','/api/v1/manifest.json',404)
            record(apps,'POST','/account/secret',403)
            record('discovery3.razerapi.com','GET','/api/v1/endpoints',200)
            record('manifest3.razerapi.com','GET','/api/v1/releases/fGWFx8cI/tags/prod/products',404)
            self.assertEqual(len(d.FARM_PATHS[apps]),2261)
            f.export()
            raw=f.public_data()
            for text in (b'protected-value',b'account/secret'):
                self.assertNotIn(text,raw)
            groups={tuple(row['group']):row['seen'] for row in json.loads(raw)['live']}
            self.assertEqual(sum(groups.values()),2266)
            for key in groups:
                farm_backup.observation_key(list(key))
            self.assertEqual([k for k in groups if k[4] is None],[('request',apps,'http','POST',None,403)])
            self.assertIn(('local',apps,'http','GET',target,200),groups)
            self.assertIn(('request',apps,'http','GET','/api/',404),groups)
            self.assertIn(('request',apps,'http','POST','/api/',403),groups)

    def test_verified_ui_assets_keep_their_names_across_dashboard_and_backup(self):
        from types import SimpleNamespace
        from email.message import Message
        import farm_backup
        d=diagnostics
        host='apps.razer.com'
        headers=Message()
        headers['Host']=host
        headers['Authorization']='Bearer private-value'
        path='/profile-migration/static/css/main.aae74ec8.css'
        url='https://'+host+path
        pin=server.compatibility.RULES['audit_public_pins'][url]
        self.assertFalse(d.observed_public_path(host,path))
        with self.farm() as f, patch.object(d,'FARM_PATHS',{}):
            def request(target,status,digest):
                h=SimpleNamespace(farm_service='razer',command='GET',headers=headers,connection=object(),
                                  path=target,body_written=0,requestline='GET '+target+' HTTP/1.1',
                                  verified_resource_source='https://'+host+target,verified_resource_sha256=digest)
                info=d.describe_basic(h,status)
                self.assertTrue(d.summary_public_path(dict(info,status=status)))
                d.farm_response(h,info,status,True)
            for status in (200,206,403,404):
                request(path,status,pin if status<400 else None)
            request(path,200,'0'*64)
            request('/profile-migration/static/css/main.deadbeef.css',200,pin)
            request('/profile-migration/private-value',403,None)
            f.export()
            raw=f.public_data()
            groups={tuple(row['group']):row['seen'] for row in json.loads(raw)['live']}
            for key in groups:
                farm_backup.observation_key(list(key))
            self.assertEqual({k[5] for k in groups if k[4]==path},{200,206,403,404})
            self.assertEqual(groups['local',host,'http','GET',None,200],2)
            self.assertEqual(groups['request',host,'http','GET',None,403],1)
            self.assertNotIn(b'private-value',raw)
            self.assertNotIn(b'deadbeef',raw)

    def test_added_blocked_hosts_keep_only_public_branches(self):
        from types import SimpleNamespace
        from email.message import Message
        import farm_backup
        d=diagnostics
        with self.farm() as f, patch.object(d,'TELEMETRY_REPEATS',{}), patch.object(d,'SERVICE_PATHS',{}), patch.object(d,'_emit_record'):
            def send(host,target,wire=None):
                headers=Message()
                headers['Host']=host
                h=SimpleNamespace(farm_service='razer',command='POST',headers=headers,connection=object(),
                                  path=target,body_written=0,requestline='POST '+(wire or target)+' HTTP/1.1')
                info=d.describe_basic(h,403)
                d.farm_response(h,info,403,True)
                d.emit('http',status=403,body_bytes_written=0,body_write_complete=True,**info)
            for host in d.OFFLINE_HOSTS:
                send(host,'/api/v1/resources?token=private-value')
                send(host,'/api/v1/resources')
                send(host,'/updates/appcast.xml')
                send(host,'/api/v1/resources','//api/v1/resources')
                for path in ('/account/login','/api/alice','/api/%2f','/api/../feed','/api/12345678'):
                    send(host,path)
                    with self.assertRaises(ValueError):
                        farm_backup.observation_key(['http',host,'http','POST',path,None])
            f.export()
            raw=f.public_data()
            groups={tuple(row['group']):row['seen'] for row in json.loads(raw)['live']}
            self.assertEqual(len(groups),3*len(d.OFFLINE_HOSTS))
            for host in d.OFFLINE_HOSTS:
                for path,n in (('/api/v1/resources',2),('/updates/appcast.xml',1),(None,6)):
                    key=('http',host,'http','POST',path,None)
                    self.assertEqual(groups[key],n)
                    farm_backup.observation_key(list(key))
            for secret in (b'token',b'private-value',b'alice',b'account/login',b'%2f'):
                self.assertNotIn(secret,raw)

    def test_blocked_guide_paths_match_catalog_only(self):
        from tools.device_details import DETAILS
        from log_display import diagnostic_endpoint
        import farm_backup
        paths={row['Guide'].removeprefix('https://dl.razerzone.com') for row in DETAILS.values()
               if row.get('Guide','').startswith('https://dl.razerzone.com/')}
        self.assertIn('/master-guides/Abyssus2014/Abyssus2014OMG-ENG.pdf',paths)
        for path in paths:
            for host in ('dl.razerzone.com','dl.razerzone.com.gccdn.cn'):
                self.assertEqual(diagnostic_endpoint(host,path),path)
                farm_backup.observation_key(['http',host,'https','GET',path,None])
                for bad in (path+'?token=secret',path[:-4]+'-private.pdf',path.replace('/master-guides/','/master-guides/account/')):
                    self.assertIsNone(diagnostic_endpoint(host,bad))
                    with self.assertRaises(ValueError):
                        farm_backup.observation_key(['http',host,'https','GET',bad,None])
            self.assertIsNone(diagnostic_endpoint('cortex.razer.com',path))

    def test_online_guide_activity_is_bounded(self):
        import farm_backup
        from tools.device_details import DETAILS
        paths={r['Guide'].partition('.com')[2] for r in DETAILS.values() if 'Guide' in r}
        self.assertEqual(len(_display.PUBLIC_GUIDES),5)
        self.assertTrue(_display.PUBLIC_GUIDES<=paths)
        for path in _display.PUBLIC_GUIDES:
            for kind,status in (('online',200),('request',503)):
                key=[kind,_display.GUIDE_HOST,'https','GET',path,status]
                self.assertEqual(json.loads(farm_backup.observation_key(key)),key)
                row=dict(category='online_guide' if status==200 else 'guide_unavailable',
                         status=status,host=key[1],transport='https',method='GET',public_path=path)
                self.assertTrue(diagnostics.summary_public_path(row))
                self.assertFalse(diagnostics.summary_public_path(dict(row,public_path=path+'?token')))
                for i,v in ((1,_display.GUIDE_HOST+'.gccdn.cn'),(2,'http'),(3,'POST'),(4,path+'?test'),(5,500)):
                    with self.assertRaises(ValueError):
                        farm_backup.observation_key(key[:i]+[v]+key[i+1:])

    def test_farm_upgrade_single_day_status_reconciliation(self):
        # The previous version kept per-method categories for the most recent run.
        with self.farm() as f:
            db=f._db()
            now=int(time.time())
            day=time.strftime('%Y-%m-%d',time.gmtime(now))
            rows=[('OPTIONS',200,3200),('HEAD',200,27),('GET',503,10),('HEAD',503,1)]
            with db:
                db.execute("DELETE FROM state WHERE name='observation_epoch'")
                db.executemany("INSERT INTO live_groups VALUES(?,?,0,?)",[
                    (json.dumps(['request','apps.razer.com','https',method,None,code]),n,now)
                    for method,code,n in rows])
                for period in ('run',day):
                    db.executemany('INSERT INTO counters VALUES(?,443,?,?)',
                         [(period,key,n) for key,n in [('razer_local',6090),('razer_other',3238),
                             ('razer_blocked',801),('razer_not_found',28),('razer_requests',10157)]])
                db.execute("INSERT INTO counters VALUES(?,0,'local_links',6090)",(day,))
            for _ in range(2):
                f.start()
                view=f.snapshot()[1]
                totals=view['overall']['443']
                self.assertEqual(totals['razer_local'],9317)
                self.assertEqual(totals['razer_unavailable'],11)
                self.assertEqual(totals.get('razer_other',0),0)
                self.assertEqual(totals['razer_requests'],10157)
                self.assertEqual(view['overall']['0'],{'local_links':9317})
                self.assertEqual(sum(r['total'] for r in view['observations']),3238)
                self.assertEqual(sum(r['seen'] for r in view['live']),3238)
            f.disconnect()

    def test_farm_recent_unsplit_status_cannot_invent_local_requests(self):
        with self.farm() as f:
            db=f._db()
            now=int(time.time())
            day=time.strftime('%Y-%m-%d',time.gmtime(now))
            with db:
                db.execute("DELETE FROM state WHERE name='observation_epoch'")
                key=['request','apps.razer.com','https','HEAD',None,200]
                db.execute('INSERT INTO live_groups VALUES(?,?,0,?)',(json.dumps(key),2,now))
                for period in ('run',day):
                    db.execute("INSERT INTO counters VALUES(?,443,'razer_other',3)",(period,))
            f.start()
            self.assertEqual(f.snapshot()[1]['overall'],{'443':{'razer_other':3}})
            f.disconnect()

    def test_local_midnight_activity_and_audit_backup(self):
        import farm_maintenance as runs, farm_backup as backup
        from zoneinfo import ZoneInfo
        midnight=runs.epoch('2026-03-08T05:00:00Z')
        key=('connection','apps.razer.com','resource_tls_accepted')
        with patch.object(runs,'ZONE',ZoneInfo('America/New_York')), \
                patch.object(time,'time',return_value=midnight-10) as clock, \
                patch.object(time,'time_ns',side_effect=lambda:clock.return_value*10**9), self.farm() as f:
            self.assertEqual(runs.local_date(midnight+23*3600).isoformat(),'2026-03-09')
            f.observe(key,0);f.flush()
            clock.return_value=midnight+3
            f.start();f.observe(key,0);f.observe(key,1);f.flush()
            past=json.loads(f.daily_activity('2026-03-07'))
            self.assertEqual(past['live'][0]['seen'],1)
            self.assertEqual(json.loads(f.daily_activity('2026-03-08'))['live'][0]['seen'],2)
            entry=dict(started='2026-03-08T05:00:00Z',trigger='scheduled',result='running')
            runs.record(entry)
            with runs.children(entry):
                for field,count in zip(runs.AUDIT,(3,2,15,2,7)):runs.add(field,count)
                runs.add('checked',24);runs.add('updated',1)
            runs.record(dict(entry,finished='2026-03-08T05:00:01Z',result='pass_finished'))
            f.export()
            report=json.loads(f.public_data())
            self.assertEqual(report['timezone'],'America/New_York')
            self.assertEqual(report['today'],'2026-03-08')
            self.assertEqual(report['maintenance']['last']['detected'],3)
            out=io.BytesIO()
            backup.write_snapshot(f._db(),out)
            raw=out.getvalue()
            backup.read_snapshot(io.BytesIO(raw),len(raw),f.BASE/'import.sqlite3')
            self.assertIn(b'"farm_audit"',raw)

    def test_activity_day_survives_restarts_and_rolls_over_at_midnight_utc(self):
        midnight=20000*86400
        key=('http','ec.razer.com','https','POST','/7/servicelog/put',None)
        tls=('connection','apps.razer.com','resource_tls_accepted')
        tunnel=('bypass','id.razer.com','connected')
        with patch.object(time,'time',return_value=midnight-60) as clock, \
                patch.object(time,'time_ns',side_effect=lambda:clock.return_value*10**9), self.farm() as f:
            def daily():
                f.export()
                report=json.loads(f.public_data())
                self.assertEqual(report['updated'],clock.return_value)
                return {tuple(r['group']):(r['seen'],r['pending']) for r in report['live']}
            f.observe(key,0)
            f.observe(key,1)
            f.observe(tls,0)
            f.observe(tunnel,0)
            self.assertEqual(daily(),{key:(2,1),tls:(1,0),tunnel:(1,0)})
            for _ in range(2):
                clock.return_value+=10
                f.start()
                self.assertEqual(daily(),{key:(2,0),tls:(1,0),tunnel:(1,0)})
            clock.return_value=midnight-1
            f.observe(key,0)
            f.observe(key,1)
            self.assertEqual(daily()[key],(4,1))
            clock.return_value=midnight
            self.assertEqual(daily(),{key:(0,1)})
            f.observe(key,2)
            self.assertEqual(daily(),{key:(1,2)})
            f.repeat(key,dict(repeat_count=2,window_seconds=600))
            self.assertEqual(daily(),{key:(1,0)})
            f.start()
            self.assertEqual(daily(),{key:(1,0)})
            totals={tuple(r['group']):r['total'] for r in json.loads(f.public_data())['observations']}
            self.assertEqual(totals,{key:5,tls:1,tunnel:1})
            clock.return_value+=86400
            self.assertEqual(daily(),{})

    def test_activity_flush_across_utc_dates(self):
        midnight=20000*86400
        key=('local','apps.razer.com','https','GET',None,200)
        with self.farm() as f,patch.object(time,'time',return_value=midnight-1) as clock:
            f.observe(key,0)
            clock.return_value=midnight
            f.observe(key,0)
            f.observe(key,0)
            f.flush()
            for when,hits in ((midnight-1,1),(midnight,2)):
                traffic=f.snapshot(when*1000)[1]
                self.assertEqual([r['seen'] for r in traffic['live']],[hits])
                self.assertEqual(traffic['live'][0]['last_seen'],when)
            f.disconnect()

    def test_farm_event_history_includes_initial_pending_and_closed_once(self):
        import farm_backup as backup
        with self.farm() as f,patch.object(backup,'REVIEWS',{}):
            host='apps.razer.com'
            key=('http','ec.razer.com','https','POST','/7/servicelog/put',None)
            def events():
                f.export()
                return {tuple(row['group']):row for row in json.loads(f.public_data())['observations']}
            f.observe(key,0)
            self.assertEqual(events()[key]['recent'],1)
            for i in range(1,4):f.observe(key,i)
            self.assertEqual(events()[key]['recent'],4)
            f.repeat(key,dict(repeat_count=3,window_seconds=600))
            self.assertEqual(events()[key]['total'],4)
            for event in [('local',host,'https','OPTIONS',None,200),('local',host,'http','HEAD',None,200),
                          ('request',host,'https','GET',None,503),('connection',host,'resource_tls_accepted'),
                          ('bypass','id.razer.com','connected')]:
                f.observe(event,0)
            f.observe(('local','other.invalid','https','HEAD',None,200),0)
            before=events()
            self.assertEqual(sum(r['total'] for r in before.values()),9)
            out=io.BytesIO()
            backup.write_snapshot(f._db(),out)
            blob=out.getvalue()
            self.assertNotIn(b'other.invalid',blob)
            f.observe(key,0)
            self.assertEqual(events()[key]['total'],5)
            path=f.BASE/'staged.db'
            info,_=backup.read_snapshot(io.BytesIO(blob),len(blob),path)
            backup.replace_history(f._db(),path,info['since'],0)
            self.assertEqual(events(),before)
            f.start()
            self.assertEqual(events(),before)
            later=f.snapshot(time.time_ns()//1000000+15*86400000)[1]
            self.assertFalse(any(r['recent'] for r in later['observations']))
            self.assertEqual(sum(r['total'] for r in later['observations']),9)
            f.disconnect()
            for bad in (['local',host,'https','GET','/?private=yes',200],
                        ['local',host,'https','HEAD',None,503],
                        ['request','private.invalid','http','OPTIONS',None,200],
                        ['bypass','id.razer.com','closed']):
                with self.assertRaises(ValueError):backup.observation_key(bad)

    def test_farm_background_import_and_measured_runs(self):
        import datetime,farm_maintenance as m,farm_backup as backup
        with self.farm() as f,patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'automatic'}):
            now=int(time.time())
            iso=lambda t:datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat()
            old=dict(trigger='recovery',started=iso(now-300),finished=iso(now-10),result='pass_finished',extra='private')
            hidden=dict(old,started=iso(now-10000))
            (f.BASE.parent/'maintenance_status.json').write_text(json.dumps(dict(
                history=[old,old,hidden,dict(old,trigger='manual')],next_due_epoch=now+9999)))
            db=f._db()
            with db:
                db.execute("DELETE FROM state WHERE name='background_since'")
                db.execute("UPDATE state SET value=? WHERE name='since'",(now-400,))
            f.start()
            f.start()
            def load():
                f.export()
                return json.loads(f.public_data())['maintenance']
            result=load()
            self.assertEqual(result['last']['trigger'],'recovery')
            self.assertIsNone(result['last']['recovered'])
            self.assertEqual(sum(d.get('recovery',0) for d in result['days'].values()),1)
            self.assertNotIn('private',str(result))
            for i,trigger in enumerate(('recovery','retry')):
                run=dict(trigger=trigger,started=iso(now-6+i))
                m.record(run)
                with m.recovery(run):
                    m.add('recovered',2)
                    m.add('upstream_404',1)
                    f.downloaded(b'123','recovery')
                with m.children(run):m.add('checked',88)
                self.assertEqual(load()['current']['recovered'],2)
                m.record(dict(run,finished=iso(now),result='pass_finished'))
                self.assertEqual(load()['last']['bytes'],3)
                self.assertEqual(load()['last']['upstream_404'],1)
                self.assertEqual(load()['last']['checked'],88)
                self.assertEqual(load()['due'],now+9999)
            snap=io.BytesIO()
            backup.write_snapshot(f._db(),snap)
            snap.seek(0)
            info,_=backup.read_snapshot(snap,len(snap.getvalue()),f.BASE/'backup.db')
            self.assertEqual(info['runs'],3)
            f.start()
            self.assertEqual(load()['last']['trigger'],'retry')

    def test_farm_grouped_requests_and_aggregate_overflow(self):
        import bypass,queue
        with self.farm() as f, patch.object(diagnostics,'FARM_PATH_LIMIT',1),patch.object(diagnostics,'FARM_PATHS',{}), \
                patch.object(bypass,'EVENTS',queue.Queue()),patch.object(bypass,'message'):
            handler=Mock(body_written=0,farm_delivered=False,farm_service='razer')
            info=dict(host='apps.razer.com',method='HEAD',transport='https',category='unresolved_resource')
            for path in ('/synapse/dashboard/','/synapse/dashboard/manifest.json','/synapse/dashboard/'):
                diagnostics.farm_response(handler,dict(info,public_path=path),404,True)
            diagnostics.farm_response(handler,dict(info,host='ec.razer.com',category='diagnostic_host_blocked'),403,True)
            diagnostics.farm_response(handler,dict(info,host='unknown.example',public_path='/user-supplied'),403,True)
            bypass.event('online','id.razer.com','connected',connection_id='a'*16)
            bypass.event('online','id.razer.com','closed',transfer=(1,2,3),connection_id='a'*16)
            bypass.event('online','unknown.example','connected')
            f.export()
            raw=f.public_data()
            rows={tuple(r['group']):r['seen'] for r in json.loads(raw)['live']}
            self.assertEqual(rows,{('request','apps.razer.com','https','HEAD','/synapse/dashboard/',404):2,
                                   ('request','apps.razer.com','https','HEAD',None,404):1,
                                   ('bypass','id.razer.com','connected'):1})
            self.assertNotIn(b'unknown.example',raw)
            self.assertNotIn(b'aaaaaaaaaaaaaaaa',raw)

    def test_farm_scheduler_scope_and_restart(self):
        import farm_maintenance as runs
        with self.farm() as f, patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'automatic'}):
            control=f.BASE.parent
            status=control/'maintenance_status.json'
            future=int(time.time())+3000
            status.write_text(json.dumps({'next_due_epoch':future,'secret':'not-public'}))
            current={'started':supervisor.scheduler.timestamp(),'trigger':'manual'}
            runs.record(current)
            with runs.children(current):
                self.assertEqual(os.environ[runs.ENV],current['started'])
                f.downloaded(b'abc')
                runs.add('updated',2)
                runs.add('checked',777)
            with runs.recovery(current):
                f.downloaded(b'12345','recovery')
                runs.add('recovered',1)
            # An untagged client and a separate retry do not belong to this pass.
            f.downloaded(b'xxxxxx','recovery')
            with runs.children(dict(current,trigger='retry')):
                f.downloaded(b'xx','recovery')
            (control/'maintenance.request').touch()
            f.export()
            raw=f.public_data()
            self.assertNotIn(b'not-public',raw)
            view=json.loads(raw)
            self.assertEqual(view['overall']['0'],{'updates':3,'recovery':13})
            m=view['maintenance']
            self.assertTrue(m['queued'])
            self.assertEqual(m['due'],future)
            self.assertEqual(m['current']['bytes'],8)
            self.assertEqual(m['current']['checked'],777)
            self.assertEqual(m['current']['updated'],2)
            self.assertEqual(m['current']['recovered'],1)
            current.update(finished=supervisor.scheduler.timestamp(),result='pass_finished')
            runs.record(current)
            runs.record(dict(current,trigger='recovery'))
            f.start()
            f.export()
            m=json.loads(f.public_data())['maintenance']
            self.assertIsNone(m['current'])
            self.assertEqual(m['last']['bytes'],8)
            self.assertEqual(m['last']['result'],'pass_finished')
            self.assertEqual(m['days'],{current['started'][:10]:{'manual':1}})
            with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'offline'}):
                f.export()
                offline=json.loads(f.public_data())['maintenance']
                self.assertTrue(offline['offline'])
                self.assertIsNone(offline['due'])
                self.assertFalse(offline['queued'])

    def test_farm_upstream_404_per_pass_and_restore(self):
        import farm_maintenance as runs, farm_backup as backup
        with self.farm() as f, patch.object(backup,'REVIEWS',{}):
            conn=Mock()
            def reply(code):
                conn.getresponse.return_value=Mock(status=code)
                self.assertIs(runs.upstream_response(conn),conn.getresponse.return_value)
            def measure():
                f.export()
                report=json.loads(f.public_data())
                self.assertNotIn('443',report['overall'])
                self.assertFalse(report['live'])
                return report['maintenance']
            def save(previous=False):
                out=io.BytesIO()
                backup.write_snapshot(f._db(),out,previous)
                return out.getvalue()
            def restore(raw):
                def send(action):
                    return backup.restore(f._db(),io.BytesIO(raw),len(raw),action,'https://razer.home.arpa')
                self.assertTrue(send(send('preview')['ticket'])['restored'])
            for i,trigger in enumerate(('manual','scheduled')):
                stamp=f'2024-02-29T0{i}:00:00+00:00'
                run=dict(started=stamp,trigger=trigger)
                runs.record(run)
                self.assertEqual(measure()['current']['upstream_404'],0)
                with runs.children(run):
                    reply(200)
                    reply(410)
                    for _ in range(i+1):reply(404)
                with runs.recovery(run):reply(404)
                reply(404)
                for other in ('retry','recovery'):
                    with runs.children(dict(run,trigger=other)):reply(404)
                self.assertEqual(measure()['current']['upstream_404'],i+2)
                runs.record(dict(run,result='pass_finished',finished=stamp))
                self.assertEqual(measure()['last']['upstream_404'],i+2)
                if i==0:first=save()
            f.start()
            self.assertEqual(measure()['last']['upstream_404'],3)
            restore(first)
            self.assertEqual(measure()['last']['upstream_404'],2)
            restore(save(True))
            self.assertEqual(measure()['last']['upstream_404'],3)
            recent=f.snapshot(runs.epoch('2024-03-01T00:00:00+00:00')*1000)[1]['maintenance']
            self.assertEqual([r['upstream_404'] for r in recent['runs']['2024-02-29']],[2,3])

    def test_farm_backup_v2_and_prior_copy_without_detail(self):
        import farm_backup as b
        with self.farm() as f:
            stamp='2024-02-29T00:00:00+00:00'
            start=1709164800
            rows=[[b.FORMAT,2,start+10,start],['farm_dates','2024-02-29'],
                  ['counters','2024-02-29',443,'razer_requests',5],
                  ['counters','2024-02-29',443,'razer_other',5],
                  ['farm_runs',stamp,start,'manual','pass_finished',start+3,10,4,0,1,2]]
            raw=b''.join(b.encode(row) for row in rows)
            raw+=b.encode(['sha256',hashlib.sha256(raw).hexdigest()])
            stage=f.BASE/'v2.db'
            info,_=b.read_snapshot(io.BytesIO(raw),len(raw),stage)
            db=f._db()
            f.snapshot()
            b.replace_history(db,stage,info['since'],0)
            t=f.snapshot()[1]
            self.assertFalse(t['observations'])
            self.assertEqual(t['maintenance']['last']['upstream_404'],2)
            self.assertEqual(t['overall']['443'],{'razer_requests':5,'razer_other':5})
            with db:
                db.execute('DROP TABLE before_observations')
            prior=io.BytesIO()
            b.write_snapshot(db,prior,previous=True)
            prior.seek(0)
            b.read_snapshot(prior,len(prior.getvalue()),f.BASE/'prior.db')
            f.disconnect()

    def test_farm_backup_v1_preserves_real_history(self):
        import farm_backup as b
        with self.farm() as f, patch.object(b,'REVIEWS',{}):
            stamp='2024-02-29T00:00:00+00:00'
            start=1709164800
            rows=[[b.FORMAT,1,start+10,start],['farm_dates','2024-02-29'],
                  ['counters','2024-02-29',443,'requests',1730],
                  ['counters','2024-02-29',443,'dashboard_requests',1610],
                  ['counters','2024-02-29',443,'razer_requests',120],
                  ['counters','2024-02-29',443,'razer_local',1],
                  ['counters','2024-02-29',443,'razer_blocked',119],
                  ['counters','2024-02-29',0,'local_links',1],
                  ['counters','2024-02-29',9444,'vault_requests',3],
                  ['windows',start*1000,['connection',None,'tls_peer_eof'],4,30],
                  ['farm_runs',stamp,start,'manual','pass_finished',start+3,10,4,0,1]]
            raw=b''.join(map(b.encode,rows))
            raw+=b.encode(['sha256',hashlib.sha256(raw).hexdigest()])
            def submit(action):
                return b.restore(f._db(),io.BytesIO(raw),len(raw),action,'https://razer.home.arpa')
            review=submit('preview')
            self.assertEqual(review['requests'],120)
            self.assertTrue(submit(review['ticket'])['restored'])
            f.start()
            f.export()
            report=json.loads(f.public_data())
            self.assertIsNone(report['maintenance']['last']['upstream_404'])
            self.assertEqual(report['overall'],{'0':{'local_links':1},'443':{
                'razer_requests':120,'razer_local':1,'razer_blocked':119}})
            self.assertFalse(report['lifetime']['groups'])
            out=io.BytesIO()
            b.write_snapshot(f._db(),out)
            for name in (b'dashboard_requests',b'vault_requests',b'tls_peer_eof'):
                self.assertNotIn(name,out.getvalue())

    def test_farm_schedule_integration(self):
        import farm_maintenance as runs
        with self.farm() as f,patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'automatic'}), \
                patch.object(supervisor,'MAINTENANCE',f.BASE.parent/'maintenance_status.json'), \
                patch.object(supervisor,'exclusive',return_value=contextlib.nullcontext()), \
                patch.object(supervisor,'wait_due',side_effect=['scheduled','manual',None]), \
                patch.object(supervisor,'recovery_continuation',return_value=False), \
                patch.object(supervisor.usage,'sweep',return_value={'complete':True}), \
                patch.object(supervisor,'message'),patch.object(supervisor,'report_record'):
            def work():
                self.assertTrue(os.getenv(runs.ENV))
                f.downloaded(b'worked')
                f.flush()
                return 0
            with patch.object(supervisor,'maintenance',side_effect=work):
                self.assertEqual(supervisor.schedule_maintenance(),0)
            self.assertNotIn(runs.ENV,os.environ)
            f.export()
            m=json.loads(f.public_data())['maintenance']
            self.assertEqual(m['last']['trigger'],'manual')
            self.assertEqual(m['last']['bytes'],6)
            for trigger in ('scheduled','manual'):
                self.assertEqual(sum(row.get(trigger,0) for row in m['days'].values()),1)
            self.assertEqual(f._db().execute('SELECT sum(bytes) FROM farm_runs').fetchone(),(12,))

    def test_farm_separate_scheduler_and_empty_maintenance(self):
        import datetime,farm_maintenance as runs
        with self.farm() as f:
            day=datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(days=2)
            old=dict(started=day.isoformat(),finished=(day+datetime.timedelta(seconds=75)).isoformat(),
                     result='pass_finished',trigger='scheduled',details='not-public')
            (f.BASE.parent/'maintenance_status.json').write_text(json.dumps({'history':[old,old,dict(old,trigger='retry')]}))
            f.start()
            f.export()
            earlier=json.loads(f.public_data())['maintenance']
            self.assertIsNone(earlier['last'])
            self.assertEqual(earlier['days'],{})
            self.assertNotIn('not-public',str(earlier))
            runs.record(dict(trigger='scheduled',started=supervisor.scheduler.timestamp()))
            f.start()
            f.export()
            m=json.loads(f.public_data())['maintenance']
            self.assertEqual(m['last']['result'],'interrupted_restart')
            self.assertEqual(m['last']['bytes'],0)
            self.assertIsNone(m['last']['finished'])
            self.assertEqual(sum(r['scheduled'] for r in m['days'].values()),1)
            later=f.snapshot(time.time_ns()//1000000+366*86400000)[1]['maintenance']
            self.assertEqual(later['days'],m['days'])
            self.assertTrue(m['runs'])
            self.assertEqual(later['runs'],{})
            self.assertEqual(later['last'],m['last'])

    def test_farm_totals_and_last_check_follow_local_date(self):
        import datetime, farm_maintenance as runs, sqlite3
        from zoneinfo import ZoneInfo
        from contextlib import closing
        now=int(datetime.datetime(2026,12,25,1,tzinfo=datetime.timezone.utc).timestamp())
        with self.farm() as f, closing(sqlite3.connect(':memory:')) as db, patch.object(runs,'ZONE',ZoneInfo('America/New_York')):
            db.executescript(runs.SCHEMA)
            for i in range(2):
                start=now+120*i
                db.execute('INSERT INTO farm_runs VALUES(?,?,?,?,?,?,?,?,?)',
                    (str(i),start,'retry','pass_finished',start+10,400+i,30+i,i,i))
                db.execute('INSERT INTO farm_responses VALUES(?,?)',(str(i),2-i))
            report=runs.report(db,f.BASE,now+10*86400)
            self.assertEqual(report['runs'],{})
            row=report['summaries']['2026-12-24']
            self.assertEqual([row[k] for k in ('count','bytes','checked','recovered','updated','upstream_404','duration')],[2,801,31,1,1,3,20])
            db.execute('UPDATE farm_runs SET bytes=NULL WHERE stamp=?',('0',))
            self.assertIsNone(runs.report(db,f.BASE,now+180)['summaries']['2026-12-24']['bytes'])

    def test_device_local_last_delivery_preserves_utc_history(self):
        import datetime, farm_maintenance as runs, usage
        from zoneinfo import ZoneInfo
        from tools import device_resources as device
        from contextlib import closing
        instant=datetime.datetime(2026,12,25,1,30,tzinfo=datetime.timezone.utc)
        url='https://apps.razer.com/synapse/products/170/mw/manifest.json'
        with tempfile.TemporaryDirectory() as tmp, patch.object(usage,'control',return_value=Path(tmp)), patch.object(runs,'ZONE',ZoneInfo('America/New_York')):
            with closing(usage.connection(Path(tmp))) as db, db:
                db.execute('INSERT INTO resources VALUES(?,?,?,?)',(url,12,'a'*64,'2026-12-25'))
                usage.touch_model(db,url,instant,served=True)
            with patch.object(device,'_now',return_value=instant):
                self.assertEqual(device.server_activity()[0]['00AA']['served'],'2026-12-24 20:30:00 EST')
            with patch.object(device,'_now',return_value=instant+datetime.timedelta(days=8)):
                self.assertEqual(device.server_activity()[0],{})
            with closing(usage.connection(Path(tmp),readonly=True)) as db:
                self.assertEqual(db.execute('SELECT last_seen_day FROM resources').fetchone()[0],'2026-12-25')

    def test_farm_week_of_details_keeps_calendar_and_backups(self):
        import farm_maintenance as runs, farm_backup as backup
        with self.farm() as f:
            day='2026-12-31'
            with f._db() as db:
                for i in range(18):
                    stamp=f'{day}T23:{i:02}:00+00:00'
                    runs.save(db,dict(started=stamp,finished=stamp,result='pass_finished',
                                      trigger='recovery' if i<17 else 'retry'))
            f.start()
            cutoff=runs.epoch('2027-01-07T00:00:00+00:00')
            for now,expected in ((cutoff-1,18),(cutoff,0)):
                with patch.object(time,'time_ns',return_value=now*10**9):
                    f.export()
                for month in (None,'2026-12'):
                    m=json.loads(f.public_data(month))['maintenance']
                    self.assertEqual(m['days'][day],{'recovery':17,'retry':1})
                    self.assertEqual(len(m['runs'].get(day,[])),expected)
            out=io.BytesIO()
            backup.write_snapshot(f._db(),out)
            self.assertEqual(sum(json.loads(row)[0]=='farm_runs' for row in out.getvalue().splitlines()),18)

    def test_farm_calendar_and_archive_round_trip(self):
        """An old combined counter must never be reclassified as Razer traffic."""
        import volume_archive
        with self.farm() as f, tempfile.TemporaryDirectory() as tmp:
            db=f._db()
            with db:
                db.executemany('INSERT INTO counters VALUES(?,?,?,?)',[
                    ('2024-02-29',443,'requests',18325),('2024-02-29',9444,'requests',3),
                    ('2024-02-29',443,'blocked',9257),('2024-02-29',443,'not_found',7),
                    ('2024-02-29',0,'local_links',271),('2024-02-29',0,'served',107000000),
                    ('2024-03-01',443,'requests',2)])
            history=[dict(started='2024-02-29T0'+hour+':15:00+00:00',trigger='manual',
                          finished='2024-02-29T0'+hour+':18:23+00:00',result='pass_finished',
                          details='private-fixture') for hour in ('1','2')]
            import farm_maintenance
            with db:
                for entry in history+history:
                    farm_maintenance.save(db,entry)
            f.start()
            f._count_together(443,('requests','razer_requests','blocked','razer_blocked'),46)
            f.export()
            live=json.loads(f.public_data())
            self.assertEqual(live['first_day'],'2024-02-29')
            self.assertNotIn('2024-02-29',live['daily'])
            self.assertEqual(live['overall']['443']['razer_requests'],46)
            self.assertEqual(live['overall']['0']['local_links'],271)
            raw=f.public_data('2024-02')
            self.assertNotIn(b'private-fixture',raw)
            feb=json.loads(raw)
            self.assertEqual(set(feb),{'month','updated','daily','maintenance'})
            self.assertEqual(list(feb['daily']),['2024-02-29'])
            self.assertEqual(feb['daily']['2024-02-29'],{'0':{'local_links':271,'served':107000000}})
            self.assertEqual(feb['maintenance']['days'],{'2024-02-29':{'manual':2}})
            self.assertEqual(feb['maintenance']['runs'],{})
            last=live['maintenance']['last']
            self.assertEqual(last['finished']-last['began'],203)
            self.assertEqual(last['bytes'],0)
            self.assertEqual(json.loads(f.public_data('2024-01'))['daily'],{})
            arc=io.BytesIO()
            volume_archive.backup(f.BASE.parent,arc)
            arc.seek(0)
            volume_archive.restore(Path(tmp),arc)
            arc.seek(0)
            volume_archive.verify(Path(tmp),arc)
            with patch.object(f,'BASE',Path(tmp)/f.BASE.name):
                f.start()
                f._count_together(443,('requests','razer_requests','blocked','razer_blocked'),139)
                f.export()
                reopened=json.loads(f.public_data())
                self.assertEqual(reopened['session']['443']['razer_requests'],139)
                self.assertEqual(reopened['overall']['443']['razer_requests'],185)
                self.assertEqual(reopened['since'],live['since'])
                restored=json.loads(f.public_data('2024-02'))
                for key in ('daily','maintenance'):
                    self.assertEqual(restored[key],feb[key])

    def _home(self,f):
        import home_tls
        from tools.verify_tls import DirectHTTPS
        root=f.BASE.parent
        self.enterContext(patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':str(root/'feedback')}))
        vault.setup('Test-home-login-1234')
        external_tls.issue(root/'ca',root/'tls')
        home_tls.tls_context(root/'ca',root/'tls'/'vault')
        manager=external_tls.ExternalTLS(root/'tls')
        manager.reload_home()
        srv=host.TLS(('127.0.0.1',0),manager)
        ctx=ssl.create_default_context(cafile=str(root/'ca'/'ca.crt'))
        def client():
            return DirectHTTPS('razer.home.arpa','127.0.0.1',ctx,port=srv.server_port)
        def login():
            with contextlib.closing(client()) as c:
                c.request('POST','/data-farm-login','password=Test-home-login-1234',
                          {'Host':'razer.home.arpa','Origin':'https://razer.home.arpa',
                           'Content-Type':'application/x-www-form-urlencoded;charset=UTF-8'})
                reply=c.getresponse()
                self.assertEqual(reply.status,204)
                reply.read()
                return reply.getheader('Set-Cookie').split(';')[0]
        return srv,client,login

    def test_farm_monthly_http_and_observed_zero(self):
        with self.farm() as f,patch.object(diagnostics,'emit'),patch.object(feedback,'diagnostic'):
            f.export()
            live=json.loads(f.public_data())
            day=time.strftime('%Y-%m-%d',time.gmtime(live['updated']))
            self.assertEqual(live['daily'][day],{})
            for month in ('','2024-00','2024-13','2024-12?x=1','2024/12','../2024-12','2024-2'):
                self.assertIsNone(f.public_data(month))
            srv,client,login=self._home(f)
            thread=threading.Thread(target=srv.serve_forever,daemon=True)
            thread.start()
            path='/data-farm-'+day[:7]+'.json'
            try:
                cookie=login()
                for method,headers,code in [('GET',{},200),('HEAD',{},200),('GET',{'Cookie':'test'},401)]:
                    c=client()
                    try:
                        c.request(method,path,headers={'Host':'razer.home.arpa','Cookie':cookie,**headers})
                        r=c.getresponse()
                        body=r.read()
                        self.assertEqual(r.status,code)
                        self.assertEqual(r.getheader('Cache-Control'),'no-store')
                        if method=='GET' and code==200:
                            self.assertEqual(json.loads(body)['daily'],{day:{}})
                        else:self.assertEqual(body,b'')
                    finally:c.close()
            finally:
                srv.shutdown();srv.server_close();thread.join()
            f.export()
            self.assertEqual(json.loads(f.public_data())['session'],{})

    def test_data_farm_offline_themes(self):
        import farm_page,farm_themes
        import xml.etree.ElementTree as xml
        self.assertEqual(len(farm_themes.MONTHS),12)
        self.assertEqual(len(set(r[2] for r in farm_themes.MONTHS)),12)
        self.assertEqual(farm_themes.PICKER.count('<option '),15)
        for theme in ('razer','tea'):
            self.assertIn('data-for="'+theme+'"',farm_themes.LANDSCAPE)
            self.assertIn('value="'+theme+'"',farm_themes.PICKER)
        self.assertIn('id="theme"',farm_page.PAGE)
        self.assertIn('id="serviceLink"',farm_page.PAGE)
        self.assertIn('id="filter"',farm_page.PAGE)
        self.assertIn('Show Hover Info',farm_page.PAGE)
        self.assertIn('Suspended Now',farm_page.PAGE)
        self.assertIn('Backup &amp; Restore',farm_page.PAGE)
        self.assertIn('Replace Statistics',farm_page.PAGE)
        self.assertNotIn('Earlier unclassified',farm_page.SCRIPT)
        self.assertIn("if(r.kind==='local'||r.kind==='acquired')return 'Offline'",farm_page.SCRIPT)
        self.assertIn(".flatMap(disposition)",farm_page.SCRIPT)
        self.assertIn("['Secure']:['Secure','Attempt']",farm_page.SCRIPT)
        self.assertIn("name='Downloaded · '+name",farm_page.SCRIPT)
        self.assertIn("name='Offline · '+name",farm_page.SCRIPT)
        self.assertIn("networkGroups('http',true)",farm_page.SCRIPT)
        self.assertIn("domainMetrics(group,true)",farm_page.SCRIPT)
        self.assertIn('Blocked domains · All Time · Additional Occurrences (AO)',farm_page.SCRIPT)
        self.assertIn("['Docker','System'].map",farm_page.SCRIPT)
        self.assertIn('>All Events</option>',farm_page.PAGE)
        self.assertNotIn('>ec.razer.com</option>',farm_page.PAGE)
        self.assertIn('id="breakdown"',farm_page.PAGE)
        self.assertIn("setAttribute('aria-controls','chart')",farm_page.SCRIPT)
        self.assertIn("selectActivityDay",farm_page.SCRIPT)
        self.assertIn('id="runTip"',farm_page.PAGE)
        self.assertIn('zoneCode(run.began)',farm_page.SCRIPT)
        self.assertNotIn('id="passArea"',farm_page.PAGE)
        self.assertNotIn('dayPasses',farm_page.SCRIPT)
        self.assertIn("data?.timezone",farm_page.SCRIPT)
        for old in ('id="legend"','countLegend','chart-keys','optionalStatus','legendMode','This run · '):
            self.assertNotIn(old,farm_page.PAGE+farm_page.SCRIPT)
        for name in ('countMetric','legendSize','day-mark','small-counts','tunnel-count','status-counts',
                     'How are these totals calculated?', 'portStatus(', 'portHelp', "id('since')"):
            self.assertNotIn(name, farm_page.PAGE+farm_page.SCRIPT)
        self.assertIn('Manual Maintenance',farm_page.SCRIPT)
        self.assertIn('Automatic Maintenance',farm_page.SCRIPT)
        self.assertIn('Upstream 404',farm_page.PAGE)
        self.assertNotIn('Earlier run · Measurements unavailable',farm_page.SCRIPT)
        for obsolete in ('id="marks"','Home &amp; Vault','Home & Vault','All HTTP Requests',
                         'Local Links','Local links','local links','Unassigned HTTP','requestHistory','routeHelp'):
            self.assertNotIn(obsolete,farm_page.PAGE+farm_page.SCRIPT)
        self.assertIn('id="prevMonth"',farm_page.PAGE)
        self.assertIn('id="nextMonth"',farm_page.PAGE)
        self.assertIn('Pending Repeats',farm_page.PAGE)
        self.assertIn('id="repeatRange"',farm_page.PAGE)
        self.assertIn('value="14" selected>14 Days',farm_page.PAGE)
        self.assertIn('value="all">All Time',farm_page.PAGE)
        self.assertIn('selectMonth()',farm_page.SCRIPT)
        self.assertNotIn('innerHTML',farm_page.SCRIPT)
        tree=xml.fromstring(farm_themes.LANDSCAPE)
        names={n.get('id') for n in tree.iter() if n.get('id')}
        for use in tree.iter('use'):
            self.assertIn(use.get('href'),{'#'+x for x in names})
        for number in range(1,13):
            self.assertIn('value="'+str(number)+'"',farm_themes.PICKER)
            self.assertIn('data-month="'+str(number)+'"',farm_themes.STYLE)
            self.assertTrue(any(x.get('data-for')==str(number) for x in tree.iter()))

    def test_dashboard_traffic_labels(self):
        import farm_page
        from tools import farm_languages
        page, script = farm_page.PAGE, farm_page.SCRIPT
        for label in ('Secure Traffic', 'Secure Received', 'Secure Sent', 'Local Requests'):
            self.assertIn(label, page)
        self.assertIn('value="bypass">Secure</option>', page)
        self.assertNotIn('value="online">Online</option>', page)
        self.assertNotIn('Guide downloads</small>', page)
        for key, label in [('tls_connections','Razer TLS'), ('bypass_tunnels','Secure'),
                           ('local','Local')]:
            self.assertIn(f"{key}:['{label}',", script)
        self.assertIn('Connections', farm_languages.LABELS['en'])
        self.assertIn('External name', farm_languages.LABELS['en'])
        for old in ('ENCRYPT', 'Razer TLS Connections', 'Online connections', 'Guide requests'):
            self.assertNotIn(old, page + script)

    def test_data_farm_offline_language_options(self):
        import farm_page, farm_themes
        from tools import farm_languages as ui
        self.assertIn(farm_themes.PICKER + ui.PICKER, farm_page.PAGE)
        self.assertEqual(farm_page.PAGE.count('id="language"'), 1)
        self.assertNotIn('<select', ui.PICKER)
        self.assertIn('aria-controls="languagePanel"',ui.PICKER)
        self.assertIn(ui.PANEL,farm_page.PAGE)
        self.assertTrue({'ja','ko','pt-BR','ru','zh-Hans','zh-Hant'}<=set(ui.LABELS))
        self.assertIn('dialog[open]',farm_page.PAGE)
        for dialog in ('welcome','maintenanceResults'):
            self.assertIn('<dialog id="'+dialog+'"',farm_page.PAGE)
        self.assertIn("counter(data.overall||{},'razer_requests')",farm_page.SCRIPT)
        self.assertIn("id('serviceLink').hidden=!posts",farm_page.SCRIPT)
        self.assertIn('modal.showModal()',ui.SCRIPT)
        self.assertIn('picker.textContent=tables[lang][0]',ui.SCRIPT)
        self.assertEqual(next(iter(ui.LABELS)), 'en')
        self.assertIn(ui.SCRIPT, farm_page.SCRIPT)
        self.assertIn('razer.dataFarm.language', ui.SCRIPT)
        self.assertNotIn('fetch(', ui.SCRIPT)
        prompt = 'Consider upgrading to HTTPS'
        column = ui.LABELS['en'].index(prompt)
        for code, terms in ui.LABELS.items():
            with self.subTest(language=code):
                self.assertIn('HTTPS', terms[column])
                if code != 'en':
                    self.assertNotEqual(terms[column], prompt)
                self.assertEqual(ui.PANEL.count('value="' + code + '"'),1)
                self.assertIn('>'+terms[0]+'</button>', ui.PANEL)
                self.assertEqual(len(terms), len(ui.LABELS['en']))
                self.assertTrue(all(s.strip() for s in terms))
        keys = [s.casefold() for s in ui.LABELS['en'][1:]]
        self.assertEqual(len(keys), len(set(keys)))
        for label in ('Language', 'Theme', 'Manifests', 'Driver files', 'Guide', 'Back',
                      'Saving…', 'Not saved yet'):
            self.assertIn(label, ui.LABELS['en'])

    def test_data_farm_file_navigation_and_guide(self):
        from tools import device_panel as panel
        for snippet in ("title==='Manifests'", "title==='Driver files'", "jump(h,'files')",
                        'link.dataset.record=h', 'trail.pop()', "detail('dt','Guide')", "'di-guide'"):
            self.assertIn(snippet, panel.SCRIPT)
        self.assertIn('.di-guide:empty', panel.STYLE)
        self.assertNotIn("protectedFetch('/data-farm-guide'",panel.SCRIPT)
        self.assertNotIn('Save guide',panel.SCRIPT)
        self.assertIn("link.href=url;",panel.SCRIPT)
        self.assertIn("link.append(text);",panel.SCRIPT)
        self.assertNotIn('di-local',panel.STYLE + panel.SCRIPT)
        self.assertNotIn('/data-farm/guides/',panel.SCRIPT)
        self.assertNotIn('link.href=r.details.Guide',panel.SCRIPT)
        self.assertIn('Related model records', panel.SCRIPT)
        self.assertIn('Seen by this server',panel.SCRIPT)
        self.assertIn('Last resource served',panel.SCRIPT)
        self.assertIn('CAT and SYS paths',panel.SCRIPT)
        self.assertIn('ref.origin',panel.SCRIPT)
        self.assertNotIn('.pending',panel.SCRIPT)
        self.assertNotIn('.listed',panel.SCRIPT)


    def test_data_farm_window_expiry_restart_and_labels(self):
        import log_display as display
        with self.farm() as f:
            host='kinesis.us-east-1.amazonaws.com'
            key=('connection',host,'diagnostic_host_tls_accepted')
            end=time.time_ns()//1000000
            first=end-600000
            row=dict(repeat_count=160,window_seconds=600)
            f.repeat(key,row,clock=first)
            self.assertEqual(display.repeat_text(row),' | Additional Occurrences=160 | Total AO=160 | window=10m | Total W=10m')
            f.start()
            row=dict(repeat_count=12,window_seconds=600)
            f.repeat(key,row,clock=end)
            self.assertEqual(display.repeat_text(row),' | Additional Occurrences=12 | Total AO=172 | window=10m | Total W=20m')
            blocked=dict(repeat_count=3,window_seconds=30)
            f.repeat(('http',host,'https','POST','/',None),blocked,clock=end)
            self.assertEqual(display.repeat_text(blocked,True),' | Additional Block Request=3 | Total AO=3 | window=30s | Total W=30s')
            self.assertEqual([display.window_time(s) for s in (0,59,60,90,3600,3723,86400)],['0s','59s','1m','1m 30s','1h','1h 2m 3s','24h'])
            cutoff=first+f.PERIOD*1000
            self.assertEqual(f.snapshot(cutoff-1)[0][0]['additional'],172)
            self.assertEqual([(r['additional'],r['seconds']) for r in f.snapshot(cutoff)[0]],[(12,600),(3,30)])
            self.assertEqual(f.snapshot(end+f.PERIOD*1000)[0],[])
            lifetime=f.snapshot(end+f.PERIOD*1000)[1]['lifetime']
            self.assertEqual(lifetime['domain_seconds']['connection'][host],1200)
            self.assertEqual(lifetime['groups'][0]['additional'],172)

    def test_farm_lifetime_overlaps_restart_and_retention(self):
        with self.farm() as f:
            end=time.time_ns()//1000000-2000
            hostname='ec.razer.com'
            key=('http',hostname,'https','POST','/7/servicelog/put',None)
            tls=('connection',hostname,'diagnostic_host_tls_accepted')
            before=end-40*86400000
            def report():
                f.export()
                return json.loads(f.public_data())
            f.repeat(key,dict(repeat_count=5,window_seconds=600),clock=before)
            first=report()
            self.assertEqual(first['repeats'],[])
            self.assertEqual(first['lifetime']['first_closed'],before//1000)
            # A late report bridges two intervals. Count their union once.
            f.repeat(key,dict(repeat_count=3,window_seconds=600),clock=before+900000)
            f.repeat(key,dict(repeat_count=7,window_seconds=600),clock=before+500000)
            f.repeat(tls,dict(repeat_count=8,window_seconds=600),clock=before+500000)
            f.repeat(key,dict(repeat_count=10,window_seconds=30),clock=end)
            f.observe(key,4)
            second=report()
            self.assertEqual(second['live'][0]['pending'],4)
            self.assertEqual(second['repeats'],[dict(group=list(key),additional=10,seconds=30)])
            history=second['lifetime']
            self.assertEqual(history['domain_seconds'],{'connection':{hostname:600},'http':{hostname:1530}})
            self.assertEqual({tuple(r['group']):(r['additional'],r['seconds']) for r in history['groups']},
                             {key:(25,1830),tls:(8,600)})
            self.assertEqual(history,report()['lifetime'])
            db=f._db()
            with db:
                db.execute("INSERT INTO farm_runs VALUES('older',?,'manual','pass_finished',?,20,7,1,1)",
                           (before//1000,before//1000+4))
            future=f.snapshot(end+3*365*86400000)[1]
            self.assertEqual(future['lifetime']['domain_seconds'],history['domain_seconds'])
            self.assertEqual(future['maintenance']['last']['bytes'],20)
            f.start()
            f.start()
            restored=report()
            self.assertEqual([(r['seen'],r['pending']) for r in restored['live']],[(1,0)])
            self.assertEqual(restored['repeats'],second['repeats'])
            self.assertEqual(restored['lifetime']['domain_seconds'],history['domain_seconds'])
            self.assertCountEqual(restored['lifetime']['groups'],history['groups'])
            self.assertEqual(restored['maintenance']['last']['bytes'],20)
            self.assertEqual(f._db().execute('SELECT COUNT(*) FROM windows').fetchone()[0],5)

    def test_data_farm_durable_traffic_and_inventory(self):
        import bypass
        with self.farm() as f:
            root,rec,fresh=f.DIRS
            (root/'app').mkdir(parents=True)
            (root/'ignored.json').write_bytes(b'index')
            (root/'app'/'item').write_bytes(b'live')
            (root/'app'/'skip.tmp').write_bytes(b'partial')
            (root/'app'/'link').symlink_to(root/'app'/'item')
            rec.mkdir();(rec/'object').write_bytes(b'xy')
            fresh.mkdir();(fresh/'object').write_bytes(b'123')
            with patch.dict(os.environ,{'MIRROR_INITIAL_ACQUISITION':'1'}):f.downloaded(b'1234')
            with f.initial_recovery(True):f.downloaded(b'abc','recovery')
            f.downloaded(b'12','recovery')
            f.downloaded(b'abcde')
            f.count('served',1024)
            peer=Mock();peer.gettimeout.return_value=None
            peer.send.side_effect=[2,3,1,ConnectionResetError()]
            t=bypass.Transfer()
            t.forward(peer,b'12345',from_upstream=True)
            with self.assertRaises(ConnectionResetError):
                t.forward(peer,b'123',from_upstream=False)
            f.export()
            report=json.loads(f.public_data())
            self.assertNotIn('portal',report)
            self.assertEqual(report['overall']['0'],dict(served=1024,recovery=2,initial=7,updates=5))
            self.assertEqual(report['overall']['443'],{'bypass_received':5,'bypass_sent':1})
            self.assertEqual(report['session'],report['overall'])
            self.assertEqual(sum(d.get('0',{}).get('served',0) for d in report['daily'].values()),1024)
            self.assertEqual((report['resources']['files'],report['resources']['bytes']),(3,9))
            self.assertEqual(sorted(p.name for p in f.BASE.glob('*.json')),['repeats.json','resources.json','traffic.json'])
            self.assertNotIn('skip.tmp',str(report))
            f.start()
            f.count('served',1);f.export()
            report=json.loads(f.public_data())
            self.assertEqual(report['session'],{'0':{'served':1}})
            self.assertEqual(report['overall']['0']['served'],1025)
            self.assertFalse(list(f.BASE.glob('.report-*')))

    def test_data_farm_http_report_and_meter(self):
        with self.farm() as f,patch.object(diagnostics,'emit') as output,patch.object(feedback,'diagnostic') as detail:
            f.count('served',2048)
            f.export()
            srv,client,login=self._home(f)
            thread=threading.Thread(target=srv.serve_forever,daemon=True)
            thread.start()
            try:
                cookie=login()
                c=client()
                c.request('GET','/data-farm.json',headers={'Host':'razer.home.arpa','Cookie':cookie})
                reply=c.getresponse()
                raw=reply.read()
                self.assertEqual(reply.status,200)
                self.assertEqual(reply.getheader('Cache-Control'),'no-store')
                self.assertIsNone(reply.getheader('Access-Control-Allow-Origin'))
                self.assertEqual(json.loads(raw)['session']['0']['served'],2048)
                self.assertNotIn(b'192.0.2.99',raw)
                c.close()
                for path in ('/','/data-farm.js','/data-farm/vault/reports.json'):
                    with contextlib.closing(client()) as c:
                        c.request('GET',path,headers={'Host':'razer.home.arpa','Cookie':cookie})
                        reply=c.getresponse()
                        self.assertEqual(reply.status,200)
                        reply.read()
            finally:
                srv.shutdown();srv.server_close();thread.join()
            f.flush()
            counters=f.snapshot()[1]['session']
            self.assertEqual(counters,{'0':{'served':2048}})
            output.assert_not_called()
            detail.assert_not_called()

    def test_farm_backup_replace_today_and_undo(self):
        import farm_backup as backup, farm_maintenance as runs
        with self.farm() as f, patch.object(backup,'REVIEWS',{}):
            key=('http','ec.razer.com','https','POST','/7/servicelog/put',None)
            def download(previous=False):
                stream=io.BytesIO()
                backup.write_snapshot(f._db(),stream,previous)
                return stream.getvalue()
            def send(body,action='preview'):
                return backup.restore(f._db(),io.BytesIO(body),len(body),action,'https://razer.home.arpa')
            def view():
                f.export()
                return json.loads(f.public_data())
            def values():
                r=view()
                return r['resources']['served'],r['lifetime']['groups'][0]['additional'],r['session']['0']['served']
            stamp=supervisor.scheduler.timestamp()
            runs.record(dict(trigger='manual',started=stamp,finished=stamp,result='pass_finished',extra='vault-private'))
            f.count('served',10)
            f.repeat(key,dict(repeat_count=3,window_seconds=600))
            self.assertEqual(values(),(10,3,10))
            first=download()
            self.assertNotIn(b'vault-private',first)
            self.assertNotIn(b'"run"',first)
            self.assertNotIn(b'live_groups',first)
            f.count('served',55)
            f.repeat(key,dict(repeat_count=7,window_seconds=30))
            f.observe(key,4)
            self.assertEqual(values(),(65,10,65))
            info=send(first)
            self.assertEqual((info['runs'],info['windows']),(1,1))
            self.assertEqual(values(),(65,10,65))
            self.assertTrue(send(first,info['ticket'])['restored'])
            self.assertEqual(values(),(10,3,65))
            self.assertEqual([(r['seen'],r['pending']) for r in view()['live']],[(0,4)])
            self.assertTrue(view()['has_previous'])
            with self.assertRaises(backup.Conflict):send(first,info['ticket'])
            undo=download(True)
            self.assertTrue(send(undo,send(undo)['ticket'])['restored'])
            self.assertEqual(values(),(65,10,65))
            self.assertTrue(send(undo,send(undo)['ticket'])['restored'])
            self.assertEqual(values(),(65,10,65))
            self.assertEqual(view()['history_revision'],3)
            f.start()
            restored=view()
            self.assertEqual(restored['resources']['served'],65)
            self.assertEqual(restored['maintenance']['last']['began'],runs.epoch(stamp))
            self.assertEqual(restored['lifetime']['groups'][0]['additional'],10)
            self.assertEqual([(r['seen'],r['pending']) for r in restored['live']],[(1,0)])
            self.assertFalse(restored['session'])

    def test_farm_backup_invalid_expired_and_interrupted(self):
        import farm_backup as backup, farm_maintenance as runs,sqlite3
        with self.farm() as f, patch.object(backup,'REVIEWS',{}):
            f.count('served',123);f.export()
            out=io.BytesIO()
            db=f._db()
            backup.write_snapshot(db,out)
            raw=out.getvalue()
            def submit(blob,action='preview'):
                return backup.restore(db,io.BytesIO(blob),len(blob),action,'http://192.168.0.5')
            def forged(*rows):
                body=raw.splitlines(True)[0]+b''.join(backup.encode(row) for row in rows)
                return body+backup.encode(['sha256',hashlib.sha256(body).hexdigest()])
            day=['farm_dates','2024-01-01']
            for blob in (raw[:-1],raw+raw,raw.replace(b'123]',b'999]'),forged(day,day),
                         forged(['state','since',1]),forged(['counters','run',0,'served',4]),
                         forged(['counters',day[1],443,'razer_requests',-1]),
                         forged(['windows',1,['http','ec.razer.com','https','POST','/secret',None],7,600])):
                with self.assertRaises((ValueError,sqlite3.IntegrityError)):submit(blob)
            ticket=submit(raw)['ticket']
            with patch.object(backup.time,'monotonic',return_value=time.monotonic()+301):
                with self.assertRaises(backup.Conflict):submit(raw,ticket)
            with self.assertRaises(backup.Conflict):submit(forged(day),submit(raw)['ticket'])
            with db:
                runs.save(db,dict(started=supervisor.scheduler.timestamp(),trigger='manual'))
            with self.assertRaises(backup.Conflict):submit(raw,submit(raw)['ticket'])
            with db:
                runs.interrupt_open_runs(db)
                db.execute("UPDATE counters SET total=500 WHERE day!='run'")
                db.execute("CREATE TEMP TRIGGER test_failure BEFORE INSERT ON main.counters BEGIN SELECT RAISE(ABORT,'test'); END")
            with self.assertRaises(sqlite3.IntegrityError):submit(raw,submit(raw)['ticket'])
            self.assertEqual(db.execute("SELECT total FROM counters WHERE day!='run'").fetchone(),(500,))
            self.assertEqual(backup.revision(db),0)
            self.assertFalse(list(f.BASE.glob('.review-*')))
            self.assertFalse(db.execute("SELECT 1 FROM state WHERE name='previous_saved'").fetchone())

    def test_farm_backup_dashboard_routes(self):
        with self.farm() as f,patch.object(diagnostics,'emit'),patch.object(feedback,'diagnostic'):
            f.count('served',200);f.export()
            srv,client,login=self._home(f)
            t=threading.Thread(target=srv.serve_forever,daemon=True)
            t.start()
            def call(path,code,body=None,action='preview',**extra):
                headers={'Host':'razer.home.arpa','Cookie':cookie,'Sec-Fetch-Site':'same-origin'}
                if body:
                    headers.update({'Origin':'https://razer.home.arpa','X-Data-Farm-Review':action,
                                    'Content-Type':'application/octet-stream'})
                headers.update(extra)
                with contextlib.closing(client()) as c:
                    c.request('POST' if body else 'GET',path,body=body,headers=headers)
                    reply=c.getresponse()
                    self.assertEqual(reply.status,code,reply.read() if reply.status!=code else None)
                    self.assertIsNone(reply.getheader('Access-Control-Allow-Origin'))
                    self.assertEqual(reply.getheader('Cache-Control'),'no-store')
                    return reply.read()
            try:
                cookie=login()
                path='/data-farm-restore'
                call('/data-farm-previous.jsonl',401,Cookie='')
                call('/data-farm-backup.jsonl',401,Cookie='')
                call('/data-farm-previous.jsonl',409)
                raw=call('/data-farm-backup.jsonl',200)
                call(path,403,raw,Origin='https://example.invalid')
                call(path,403,raw,**{'Sec-Fetch-Site':'cross-site'})
                call(path,401,raw,Cookie='private=1')
                call(path,400,b'bad\n')
                call(path,409,raw,'a'*48)
                ticket=json.loads(call(path,200,raw))['ticket']
                self.assertTrue(json.loads(call(path,200,raw,ticket))['restored'])
                self.assertIn(b'Razer Data Farm',call('/data-farm-previous.jsonl',200))
            finally:
                srv.shutdown();srv.server_close();t.join()

    def test_farm_suspended_is_inventory_not_a_request(self):
        import recovery,retry_state
        with self.farm() as f:
            catalog=Mock(root=f.BASE,indexed={'present'},rows={'waiting','changed','paused','present','recovered'})
            catalog.eligible.return_value={'bytes':25}
            for url in ('waiting','changed','paused','present','recovered','retired'):
                key=retry_state.identity(url,{'bytes':10 if url=='changed' else 25})
                for n in range(2 if url=='waiting' else 3):
                    retry_state.failure(f.BASE,url,key,100+n*retry_state.INTERVAL,'failed','http_404')
            with patch.object(recovery,'TypedCatalog',return_value=catalog), \
                 patch.object(recovery,'read_record',side_effect=lambda root,u:u=='recovered'):
                f.export()
                report=json.loads(f.public_data())
                self.assertEqual(report['resources']['suspended'],1)
                self.assertEqual(report['resources']['suspension_reasons'],[{'reason':'Other failures','count':1}])
                self.assertFalse(report['overall'])
                f._count_together(443,('requests','razer_requests','not_found','razer_not_found'),4)
                f.export()
                report=json.loads(f.public_data())
                self.assertEqual(report['resources']['suspended'],1)
                self.assertEqual(report['resources']['suspension_reasons'],[{'reason':'Other failures','count':1}])
                self.assertEqual(report['overall']['443']['razer_not_found'],4)
                self.assertEqual(sum(row.get('443',{}).get('razer_not_found',0) for row in report['daily'].values()),4)
                retry_state.clear(f.BASE,'paused')
                self.assertEqual(f.suspension_summary(),(0,[]))

    def test_farm_domain_windows_exclude_tls_and_overlap(self):
        with self.farm() as f:
            end=time.time_ns()//1000000
            hostname='kinesis.us-east-1.amazonaws.com'
            a=('http',hostname,'https','OPTIONS','/',None)
            b=('http',hostname,'https','POST','/','PutRecord')
            tls=('connection',hostname,'diagnostic_host_tls_accepted')
            def record(key,ago,seconds,n):
                f.repeat(key,dict(repeat_count=n,window_seconds=seconds),clock=end-ago*1000)
            record(a,300,600,150)
            record(b,0,600,7)
            record(tls,0,600,157)
            record(b,400,30,2)   # completely covered by the first HTTP window
            record(a,1200,30,1)  # separate window with an idle gap
            record(('connection',None,'tls_peer_eof'),0,30,3)
            record(('http','ec.razer.com','https','POST','/7/servicelog/put',None),0,600,4)
            f.export()
            public=json.loads(f.public_data())
            unions=public['domain_seconds']
            self.assertEqual(unions['http'],{hostname:930,'ec.razer.com':600})
            self.assertEqual(unions['connection'],{hostname:600})
            branches={tuple(x['group']):(x['additional'],x['seconds']) for x in public['repeats']}
            self.assertEqual(branches[a],(151,630))
            self.assertEqual(branches[b],(9,630))
            self.assertEqual(branches[tls],(157,600))
            f.start()
            self.assertEqual(f.snapshot(end)[1]['domain_seconds'],unions)
            self.assertEqual(f.snapshot(end+(f.PERIOD-300)*1000)[1]['domain_seconds']['http'][hostname],600)
            self.assertEqual(f.snapshot(end+f.PERIOD*1000)[1]['domain_seconds'],{'http':{},'connection':{}})

    def test_explicit_firmware_transport_accounting(self):
        import bypass, farm_backup, queue
        with self.farm() as f,patch.object(bypass,'message'),patch.object(bypass,'EVENTS',queue.Queue()):
            name = 'apps.razer.com'
            self.assertNotIn(name,bypass.TUNNEL_HOSTS)
            self.assertIn(name,external_tls.TLS_NAMES)
            self.assertIn('rzr.to',bypass.ENCRYPT_HOSTS)
            self.assertNotIn('mysupport.razer.com',bypass.TUNNEL_HOSTS|external_tls.TLS_NAMES)
            bypass.event('online',name,'connected')
            self.assertIn(b'route=explicit-proxy',bypass.EVENTS.get_nowait())
            transfer = bypass.Transfer(host=name)
            other = Mock()
            other.gettimeout.return_value=None
            other.send.side_effect=[3,6]
            transfer.forward(other,b'abc',from_upstream=True)
            transfer.forward(other,b'abcdef',from_upstream=False)
            f.export()
            totals=json.loads(f.public_data())['overall']
            self.assertEqual(totals['80'],dict(bypass_tunnels=1,bypass_received=3,bypass_sent=6))
            self.assertFalse(totals.get('443'))
            farm_backup.observation_key(['bypass',name,'connected'])

    def test_secure_activity_combines_all_vendor_tunnels(self):
        import bypass, farm_backup, queue
        with self.farm() as f,patch.object(bypass,'message'),patch.object(bypass,'EVENTS',queue.Queue()):
            self.assertEqual(bypass.ONLINE_HOSTS,{'avatar.razerzone.com','deals.razer.com',
                           'deals-assets-cdn.razerzone.com','deals-images-cdn.razerzone.com'})
            self.assertFalse(bypass.ONLINE_HOSTS & (bypass.ENCRYPT_HOSTS | external_tls.TLS_NAMES))
            self.assertEqual(len(bypass.ENCRYPT_HOSTS),7)
            self.assertEqual(bypass.ONLINE_HOSTS|bypass.ENCRYPT_HOSTS,bypass.TUNNEL_HOSTS)
            for host in sorted(bypass.TUNNEL_HOSTS):
                for outcome in ('connected','unavailable','closed'):
                    bypass.event('online',host,outcome)
                    line=bypass.EVENTS.get_nowait()
                    self.assertIn(b'[ENCRYPT]',line)
                    self.assertNotIn(b'[BYPASS]',line)
                peer=Mock()
                peer.gettimeout.return_value=None
                peer.send.side_effect=[3,5]
                transfer=bypass.Transfer(host=host)
                transfer.forward(peer,b'abc',from_upstream=True)
                transfer.forward(peer,b'12345',from_upstream=False)
                farm_backup.observation_key(['bypass',host,'connected'])
            f.export()
            totals=json.loads(f.public_data())['overall']
            self.assertEqual(totals['443'],dict(bypass_tunnels=11,bypass_received=33,bypass_sent=55))
            self.assertFalse(totals.get('0'))
            f.start()
            f.export()
            self.assertEqual(json.loads(f.public_data())['overall']['443'],totals['443'])

    def test_farm_connection_counters_survive_restart(self):
        import bypass
        with self.farm() as f,patch.object(bypass,'message'),patch.object(bypass,'EVENTS',Mock()):
            hostname=next(iter(bypass.ENCRYPT_HOSTS))
            for outcome in ('unavailable','capacity_limit','connected','closed'):
                bypass.event('online',hostname,outcome)
            for _ in range(3):f.tls_opened(443,'apps.razer.com')
            f.tls_opened(443,'razer.home.arpa')
            f.tls_opened(19444)
            f.export()
            first=json.loads(f.public_data())
            self.assertEqual(first['session']['443'],dict(razer_tls=3,bypass_tunnels=1))
            self.assertNotIn('19444',first['session'])
            self.assertEqual(sum(x['seen'] for x in first['live']),3)
            self.assertLessEqual(first['since'],first['started'])
            f.start()
            f.export()
            second=json.loads(f.public_data())
            self.assertEqual(second['session'],{})
            for group in ('since','overall','daily'):
                self.assertEqual(first[group],second[group])

    def test_farm_approved_traffic_only(self):
        from types import SimpleNamespace
        with self.farm() as f:
            name='apps.razer.com'
            tls=SimpleNamespace(meter_names={name})
            h=SimpleNamespace(path='/example.js',command='GET',headers=Mock(),farm_port=80,
                              server=SimpleNamespace(tls=tls),connection=SimpleNamespace(mirror_name=name))
            for names in ([],[name,name],['id.razer.com'],['apps.razer.com.attacker.invalid'],
                          ['razer.home.arpa'],['pi.hole'],['adguard.home.arpa'],['ec.razer.com']):
                h.headers.get_all.return_value=names
                self.assertEqual(f.http_service(h),'excluded')
            h.headers.get_all.return_value=['APPS.RAZER.COM:80']
            self.assertEqual(f.http_service(h),'razer')
            tls.meter_names=frozenset()
            self.assertEqual(f.http_service(h),'excluded')
            h.farm_port=443
            h.headers.get_all.return_value=[name]
            h.connection.mirror_covered=False
            self.assertEqual(f.http_service(h),'excluded')
            h.connection.mirror_covered=True
            self.assertEqual(f.http_service(h),'razer')
            h.connection.mirror_name='ec.razer.com'
            self.assertEqual(f.http_service(h),'excluded')
            h.connection.mirror_name=name
            h.path='/healthz'
            self.assertEqual(f.http_service(h),'excluded')
            h.command='POST'
            h.path=feedback.ENDPOINT
            self.assertEqual(f.http_service(h),'excluded')

    def test_farm_meter_records_one_service_per_response(self):
        with self.farm() as f:
            class Sink:
                def send_response(self,code,message=None):pass
                def handle_one_request(self):
                    self.rfile.read(1)
                    self.farm_home=self.home
                    self.send_response(100)
                    self.send_response(self.code)
                    self.wfile.write(b'OK')
            class Probe(f.Metered,Sink):
                def __init__(self,port):
                    self.connection=Mock(mirror_name='apps.razer.com')
                    self.headers=Mock()
                    self.headers.get_all.return_value=['apps.razer.com']
                    self.farm_port=port
                    self.farm_portal=port==19444
                    self.path='/feedback/' if self.farm_portal else '/'
                    self.rfile=f.Meter(io.BytesIO(b'123456'),port)
                    self.wfile=f.Meter(io.BytesIO(),port)
                def request(self,code,home=False):
                    self.code,self.home=code,home
                    self.handle_one_request()
            handler=Probe(443)
            handler.request(200,True)
            for code in (200,206,403,404,503):
                handler.request(code)
            portal=Probe(19444)
            portal.request(200,True)
            portal.request(403)
            f.export()
            stats=json.loads(f.public_data())['session']
            self.assertEqual(stats,{'0':{'local_links':2},'443':dict(razer_requests=5,
                razer_local=2,razer_unavailable=1,razer_blocked=1,razer_not_found=1,razer_in=5,razer_out=10)})

    def test_farm_home_errors_and_lists_do_not_enter_mirror(self):
        import dns_lists
        with self.farm() as f,patch.object(diagnostics,'emit'),patch.object(feedback,'diagnostic'):
            srv=host.HTTP(('127.0.0.1',0))
            t=threading.Thread(target=srv.serve_forever,daemon=True)
            t.start()
            try:
                for name,path,code,headers in (
                    ('192.0.2.99','/',403,{}),
                    ('192.0.2.99','/data-farm.js',403,{'Cookie':'private-fixture'}),
                    ('razer.home.arpa','/missing',404,{}),
                    ('razer.home.arpa',next(iter(dns_lists.LINKS)),200,{}),
                    ('unknown.invalid','/',403,{})):
                    c=http.client.HTTPConnection('127.0.0.1',srv.server_port,timeout=5)
                    try:
                        c.request('GET',path,headers={'Host':name,**headers})
                        r=c.getresponse();r.read()
                        self.assertEqual(r.status,code)
                    finally:c.close()
            finally:
                srv.shutdown();srv.server_close();t.join()
            f.export()
            raw=f.public_data()
            view=json.loads(raw)
            self.assertEqual(view['session'],{})
            self.assertEqual(view['overall'],{})
            self.assertEqual(f._db().execute('SELECT count(*) FROM counters').fetchone(),(0,))
            self.assertEqual(view['live'],[])
            self.assertNotIn(b'private-fixture',raw)
            self.assertNotIn(b'192.0.2.99',raw)

    def test_farm_scoped_history_and_tls(self):
        with self.farm() as f:
            db=f._db()
            with db:
                db.executemany('INSERT INTO counters VALUES(?,?,?,?)',
                    [('2025-01-01',443,k,n) for k,n in dict(requests=100,mirror_requests=90,
                        dashboard_requests=10,blocked=60,not_found=5,tls_connections=80).items()])
            f.start()
            f.tls_opened(443,'razer.home.arpa')
            f.tls_opened(443,'apps.razer.com')
            f.tls_opened(443,'ec.razer.com')
            f.tls_opened(19444)
            f.export()
            result=json.loads(f.public_data())
            self.assertNotIn('scoped_since',result)
            self.assertNotIn('mirror_requests',result['overall']['443'])
            self.assertEqual(result['session'],{'443':dict(razer_tls=2)})
            self.assertEqual(result['overall'],result['session'])
            self.assertEqual(f._db().execute("SELECT total FROM counters WHERE day='2025-01-01' AND metric='requests'").fetchone(),(100,))
            f.start();f.export()
            after=json.loads(f.public_data())
            self.assertEqual(after['since'],result['since'])
            self.assertEqual(after['overall'],result['overall'])
            self.assertFalse(after['session'])

    def test_farm_distinguishes_live_and_reported_counts(self):
        import diagnostics as d, log_display as display
        ec=display.EC_SERVICE_LOG_HOST
        aws=display.AWS_KINESIS_HOST
        tls=dict(category='diagnostic_host_tls_accepted',stage='tls_handshake',peer_timeout=False)
        http=dict(category='diagnostic_host_blocked',status=403,transport='https',
                  body_bytes_written=0,body_write_complete=True,public_path=None)
        def pair(host):
            d.emit('connection',host=host,**tls)
            d.emit('http',host=host,method='POST' if host==ec else 'OPTIONS',
                   diagnostic_endpoint_observed=display.EC_SERVICE_LOG_PATH if host==ec else '/',**http)
        def report():
            f.export()
            dashboard=json.loads(f.public_data())
            disk=json.loads((f.BASE/'repeats.json').read_bytes())
            self.assertEqual(disk['live'],dashboard['live'])
            self.assertEqual(disk['groups'],dashboard['repeats'])
            return ({(r['group'][1],r['group'][0]):(r['seen'],r['pending']) for r in dashboard['live']},
                    {(r['group'][1],r['group'][0]):(r['additional'],r['seconds']) for r in dashboard['repeats']})
        with self.farm() as f,patch.object(d,'TELEMETRY_REPEATS',{}),patch.object(d,'TLS_REPEATS',{}),patch.object(d,'extended_enabled',return_value=False),patch.object(d.time,'monotonic',return_value=100) as clock,contextlib.redirect_stdout(io.StringIO()) as out:
            pair(ec)
            live,done=report()
            self.assertEqual(live,{(ec,'connection'):(1,0),(ec,'http'):(1,0)})
            self.assertFalse(done)
            clock.return_value=110
            for _ in range(3):pair(ec)
            for _ in range(158):pair(aws)
            clock.return_value=699
            d.flush_repeats()
            live,done=report()
            self.assertFalse(done)
            self.assertEqual(live,{(ec,'connection'):(4,3),(ec,'http'):(4,3),(aws,'http'):(158,157),(aws,'connection'):(158,157)})
            self.assertEqual(len(out.getvalue().splitlines()),4)
            clock.return_value=700
            d.flush_repeats()
            live,done=report()
            self.assertEqual(live[(ec,'http')],(4,0))
            self.assertEqual(done[(ec,'http')],(3,600))
            self.assertEqual(done[(ec,'connection')],(3,600))
            self.assertEqual(len(out.getvalue().splitlines()),6)
            self.assertIn('Additional Block Request=3 | Total AO=3 | window=10m | Total W=10m',out.getvalue())
            self.assertEqual(live[(aws,'http')],(158,157))
            clock.return_value=710
            d.flush_repeats()
            pair(ec)
            live,done=report()
            self.assertEqual(live[(ec,'http')],(5,1))
            self.assertEqual(done[(aws,'http')],(157,600))
            self.assertEqual(len(out.getvalue().splitlines()),8)
            clock.return_value=715
            d.flush_repeats(force=True)
            before=report()
            self.assertEqual(before[1][(ec,'connection')],(4,615))
            f.start()
            self.assertEqual(report(),before)

    def test_farm_live_group_boundaries_and_privacy(self):
        import diagnostics as d,log_display as display
        with self.farm() as f,patch.object(d,'TELEMETRY_REPEATS',{}),patch.object(d,'TLS_REPEATS',{}),patch.object(d,'_emit_record'),patch.object(d.time,'monotonic',return_value=20) as clock:
            for _ in range(3):
                d.emit('connection',category='tls_peer_eof',stage='tls_handshake',host=None,peer_timeout=False)
                d.emit('connection',category='tls_sni_or_callback',stage='tls_handshake',host='axon-api.razer.com',peer_timeout=False)
            for host in (display.EC_SERVICE_LOG_HOST,'private.invalid'):
                d.emit('http',host=host,method='POST',category='diagnostic_host_blocked',status=403,transport='https',
                       body_bytes_written=0,body_write_complete=True,diagnostic_endpoint_observed='/private-target',
                       diagnostic_operation='private-operation',query='private-query')
            f.export()
            raw=f.public_data()
            self.assertNotIn(b'private',raw)
            live=json.loads(raw)['live']
            self.assertEqual(len(live),1)
            self.assertEqual(live[0]['group'][1],display.EC_SERVICE_LOG_HOST)
            self.assertEqual((live[0]['seen'],live[0]['pending']),(1,0))
            self.assertTrue(all(type(r['last_seen']) is int for r in live))
            clock.return_value=50
            d.flush_repeats()
            f.export()
            self.assertEqual(json.loads(f.public_data())['repeats'],[])
            self.assertTrue(all(r['pending']==0 for r in json.loads(f.public_data())['live']))

    def test_data_farm_live_window_grouping(self):
        import diagnostics as d
        with self.farm() as f,patch.object(d,'TELEMETRY_REPEATS',{}),patch.object(d,'TLS_REPEATS',{}),patch.object(d,'_emit_record') as emit,patch.object(d.time,'monotonic',return_value=10) as clock:
            params=dict(category='diagnostic_host_tls_accepted',stage='tls_handshake',host='kinesis.us-east-1.amazonaws.com',peer_timeout=False)
            for _ in range(4):d.emit('connection',**params)
            self.assertEqual(f.snapshot()[0],[])
            clock.return_value=610
            d.flush_repeats()
            self.assertEqual(emit.call_args.args[0]['total_ao'],3)
            for _ in range(6):d.emit('connection',**params)
            clock.return_value=1210
            d.flush_repeats()
            row=emit.call_args.args[0]
            self.assertEqual((row['repeat_count'],row['total_ao'],row['total_window_seconds']),(6,9,1200))
            d.emit('connection',**params)
            clock.return_value=1223
            d.flush_repeats(force=True)
            self.assertEqual(f.snapshot()[0][0]['seconds'],1213)
            f.export()
            self.assertEqual(json.loads(f.public_data())['repeats'][0]['additional'],10)

    def test_known_axon_tls_repeat_counts(self):
        import diagnostics as d, feedback, summarize
        fields=dict(category='tls_sni_or_callback',stage='tls_handshake',peer_timeout=False)
        with patch.object(d,'TLS_REPEATS',{}),patch.object(d,'extended_enabled',return_value=True),patch.object(feedback,'extended_diagnostic',return_value=True) as detail,patch.object(d.time,'monotonic',return_value=100) as clock,contextlib.redirect_stdout(io.StringIO()) as out:
            for _ in range(363):d.emit('connection',host='axon-assets-cdn.razerzone.com',**fields)
            d.emit('connection',host='axon-api.razer.com',**fields)
            for _ in range(2):d.emit('connection',host='ec.razer.com',**fields)
            self.assertEqual(len(out.getvalue().splitlines()),4)
            clock.return_value=131;d.flush_repeats()
            d.emit('connection',host='axon-assets-cdn.razerzone.com',**fields)
            d.emit('connection',host='axon-assets-cdn.razerzone.com',**fields)
            d.flush_repeats(force=True);self.assertFalse(d.TLS_REPEATS)
            lines=out.getvalue()
            self.assertIn('Additional Occurrences=362',lines);self.assertIn('Additional Occurrences=1',lines)
            with tempfile.TemporaryDirectory() as folder:
                f=Path(folder)/'logs';f.write_text(lines)
                report=summarize.complete(f)
                self.assertEqual(report['operational']['connection_categories']['tls_sni_or_callback'],368)
                self.assertEqual(report['operational']['axon_tls_rejections_by_host'],{'axon-assets-cdn.razerzone.com':365,'axon-api.razer.com':1})
                f.write_text(''.join(json.dumps(x.args[0])+'\n' for x in detail.call_args_list))
                report=summarize.complete(f)
                self.assertEqual(report['connection_categories']['tls_sni_or_callback'],368)
                self.assertEqual(report['malformed_records'],0)
    def test_handshake_eof_repeat_counts_and_warnings(self):
        import diagnostics as d, feedback, summarize
        base=dict(category='tls_peer_eof',stage='tls_handshake',peer_timeout=False)
        warnings=('tls_peer_unknown_ca','tls_peer_bad_certificate','tls_peer_handshake_alert','tls_protocol_mismatch','tls_handshake_failed')
        with patch.object(d,'TELEMETRY_REPEATS',{}),patch.object(d,'TLS_REPEATS',{}),patch.object(d,'extended_enabled',return_value=True),patch.object(feedback,'extended_diagnostic',return_value=True) as detail,patch.object(d.time,'monotonic',return_value=100) as clock,contextlib.redirect_stdout(io.StringIO()) as out:
            for host,num in (('apps.razer.com',43),('manifest3.razerapi.com',3),(None,2)):
                for _ in range(num):d.emit('connection',host=host,**base)
            for category in warnings:
                for _ in range(2):d.emit('connection',host='apps.razer.com',**dict(base,category=category))
            self.assertEqual(len(out.getvalue().splitlines()),13)
            self.assertEqual(detail.call_count,58)
            self.assertEqual(out.getvalue().count(' | WARNING | TLS | '),10)
            clock.return_value=129;d.flush_repeats();self.assertEqual(len(out.getvalue().splitlines()),13)
            clock.return_value=130;d.flush_repeats();self.assertEqual(len(out.getvalue().splitlines()),16)
            self.assertIn('apps.razer.com | Additional Occurrences=42 | Total AO=42 | window=30s',out.getvalue())
            self.assertIn('Peer disconnected during handshake | Additional Occurrences=1 | Total AO=1 | window=30s',out.getvalue())
            self.assertEqual(detail.call_count,58)
            d.emit('connection',host='apps.razer.com',**base)
            clock.return_value=145;d.flush_repeats(force=True);self.assertFalse(d.TELEMETRY_REPEATS)
            self.assertIn('Additional Occurrences=1 | Total AO=1 | window=15s | Total W=15s',out.getvalue())
            with tempfile.TemporaryDirectory() as folder:
                path=Path(folder)/'logs';path.write_text(out.getvalue())
                report=summarize.complete(path)
                self.assertEqual(report['operational']['connection_categories'],{'tls_peer_eof':49,**{w:2 for w in warnings}})
                path.write_text(''.join(json.dumps(c.args[0])+'\n' for c in detail.call_args_list))
                report=summarize.complete(path)
                self.assertEqual(report['connection_categories'],{'tls_peer_eof':49,**{w:2 for w in warnings}})
                self.assertFalse(summarize.failed(report))
    def test_eof_and_telemetry_use_independent_windows(self):
        import diagnostics as d
        host='kinesis.us-east-1.amazonaws.com'
        fields=dict(host=host,stage='tls_handshake',peer_timeout=False)
        with patch.object(d,'TELEMETRY_REPEATS',{}),patch.object(d,'extended_enabled',return_value=False),patch.object(d.time,'monotonic',return_value=100) as clock,contextlib.redirect_stdout(io.StringIO()) as out:
            for category in ('tls_peer_eof','diagnostic_host_tls_accepted'):
                for _ in range(2):d.emit('connection',category=category,**fields)
            self.assertEqual(len(out.getvalue().splitlines()),2)
            clock.return_value=129;d.flush_repeats()
            self.assertEqual(len(out.getvalue().splitlines()),2)
            clock.return_value=130;d.flush_repeats()
            self.assertEqual(len(out.getvalue().splitlines()),3)
            self.assertIn('Peer disconnected during handshake',out.getvalue().splitlines()[-1])
            self.assertIn('window=30s',out.getvalue().splitlines()[-1])
            clock.return_value=699;d.flush_repeats()
            self.assertEqual(len(out.getvalue().splitlines()),3)
            clock.return_value=700;d.flush_repeats()
            self.assertEqual(len(out.getvalue().splitlines()),4)
            self.assertIn('Local TLS handshake completed',out.getvalue().splitlines()[-1])
            self.assertIn('window=10m',out.getvalue().splitlines()[-1])

    def test_telemetry_repeat_counts_and_full_optional_metadata(self):
        import diagnostics as d, feedback, summarize
        import log_display as display
        host=display.AWS_KINESIS_HOST
        fields=dict(host=host,category='diagnostic_host_blocked',method='OPTIONS',status=403,
                    transport='https',public_path=None,diagnostic_endpoint_observed='/',
                    body_bytes_written=0,body_write_complete=True,elapsed_ms=1,
                    alias_declaration='none',credential_headers=dict(cookie=False,authorization=False,proxy_authorization=False))
        tls=dict(host=host,category='diagnostic_host_tls_accepted',stage='tls_handshake')
        with patch.object(d,'TELEMETRY_REPEATS',{}),patch.object(d,'extended_enabled',return_value=True),patch.object(feedback,'extended_diagnostic',return_value=True) as detail,patch.object(d.time,'monotonic',return_value=100) as clock,contextlib.redirect_stdout(io.StringIO()) as out:
            for _ in range(365):
                d.emit('connection',**tls)
                d.emit('http',**fields)
            self.assertEqual(len(out.getvalue().splitlines()),2)
            self.assertEqual(detail.call_count,730)
            clock.return_value=699;d.flush_repeats()
            self.assertEqual(len(out.getvalue().splitlines()),2)
            clock.return_value=700;d.flush_repeats()
            self.assertEqual(len(out.getvalue().splitlines()),4)
            self.assertIn('Additional Block Request=364 | Total AO=364 | window=10m',out.getvalue())
            self.assertIn('Additional Occurrences=364 | Total AO=364 | window=10m',out.getvalue())
            self.assertEqual(detail.call_count,730)
            # Continue reporting in the next window and flush on shutdown.
            d.emit('connection',**tls);d.emit('http',**fields)
            clock.return_value=730;d.flush_repeats(force=True)
            self.assertIn('Additional Block Request=1 | Total AO=1 | window=30s',out.getvalue())
            self.assertEqual(len(out.getvalue().splitlines()),6)
            self.assertFalse(d.TELEMETRY_REPEATS)
            self.assertEqual(detail.call_count,732)
            with tempfile.TemporaryDirectory() as folder:
                f=Path(folder)/'logs';f.write_text(out.getvalue())
                result=summarize.complete(f)
                self.assertFalse(summarize.failed(result))
                op=result['operational']
                self.assertEqual(op['http_counts'],{'OPTIONS 403':366})
                self.assertEqual(op['http_hosts'],{host:366})
                self.assertEqual(op['http_categories'],{'diagnostic_host_blocked':366})
                self.assertEqual(op['connection_categories'],{'diagnostic_host_tls_accepted':366})
                f.write_text(''.join(json.dumps(x.args[0])+'\n' for x in detail.call_args_list))
                result=summarize.complete(f)
                self.assertFalse(summarize.failed(result))
                self.assertEqual(result['counts'],{'OPTIONS 403':366})
                self.assertEqual(result['connection_categories'],{'diagnostic_host_tls_accepted':366})
    def test_diagnostic_no_response_is_not_a_denial(self):
        import diagnostics as d, log_display as display, summarize, hosting
        from email.message import Message
        hostname=display.INSTALLER_GATEWAY_HOST
        stamp='2026-12-18T10:32:52+00:00'
        conn=Mock(spec=ssl.SSLSocket);conn.mirror_name=hostname
        handler=Mock(connection=conn,command=None,path='',requestline='',headers=Message())
        row=d.describe_basic(handler,None)
        self.assertEqual(row['category'],'no_http_response')
        self.assertEqual(row['method'],'OTHER')
        self.assertIsNone(row['public_path'])
        self.assertEqual(row['path_protection'],'path_not_available')
        detailed=hosting.describe(handler,None)
        self.assertEqual(detailed['category'],'no_http_response')
        self.assertFalse(detailed['query_present'])
        self.assertFalse(any(detailed['credential_headers'].values()))
        common=dict(schema=1,event='http',utc=stamp,status=None,body_bytes_written=0,body_write_complete=None,elapsed_ms=16)
        detailed.update(common)
        msg=display.console_diagnostic(detailed)
        self.assertIn('NO HTTP RESPONSE | '+hostname+' | Request method and path unavailable; no upstream forwarding',msg)
        self.assertIn(display.INSTALLER_LOG_REFERENCE,msg)
        self.assertNotIn('blocked locally',msg)
        self.assertNotIn('[telemetry route protected]',msg)
        self.assertIn('transfer unconfirmed',msg)
        self.assertNotIn('observed endpoint=',msg)
        # Even partial parsed requests retain no private route or header values.
        handler.command='POST'
        handler.path='/private-fixture?secret=private-value'
        handler.headers['Authorization']='Bearer private-header'
        handler.headers['Cookie']='private-cookie'
        partial=dict(d.describe(handler,None),**common)
        self.assertFalse(any(partial['credential_headers'].values()))
        self.assertFalse(partial['query_present'])
        self.assertNotIn('private-',json.dumps(partial))
        self.assertIn('POST NO RESPONSE | '+hostname,display.console_diagnostic(partial))
        self.assertNotIn('private-',display.console_diagnostic(partial))
        self.assertIsNone(d._telemetry_key(detailed))
        # Historical native and structured logs remain readable, without counting
        # a missing response as a confirmed denial.
        legacy=dict(detailed,category='diagnostic_host_blocked',path_protection='telemetry_route')
        old_msg=('2026-12-18 10:32:52 UTC | WARNING | HTTPS | OTHER NO RESPONSE | '+hostname+
                 '/[telemetry route protected] | Installer telemetry credential retrieval blocked locally | 0 bytes | transfer unconfirmed | 16ms')
        denied=dict(detailed,category='diagnostic_host_blocked',status=403,method='POST',body_write_complete=True,
                    path_protection='telemetry_route',diagnostic_endpoint_observed='/')
        denial_msg=display.console_diagnostic(denied)
        self.assertIn('Installer telemetry credential retrieval blocked locally',denial_msg)
        self.assertIn('observed endpoint=https://'+hostname+'/',denial_msg)
        tls=dict(schema=1,event='connection',utc=stamp,category='diagnostic_host_tls_accepted',host=hostname,stage='tls_handshake')
        tls_msg=display.console_diagnostic(tls)
        self.assertIn('Local TLS handshake completed | '+hostname+' | upstream forwarding disabled',tls_msg)
        self.assertNotIn('blocked locally',tls_msg)
        old_tls='2026-12-18 10:32:52 UTC | INFO | TLS | Local diagnostic TLS accepted | '+hostname
        with tempfile.TemporaryDirectory() as folder:
            f=Path(folder)/'logs'
            f.write_text('\n'.join((msg,old_msg,denial_msg,tls_msg,old_tls))+'\n')
            result=summarize.complete(f);self.assertFalse(summarize.failed(result))
            op=result['operational']
            self.assertEqual(op['http_categories'],{'no_http_response':2,'diagnostic_host_blocked':1})
            self.assertEqual(op['http_counts'],{'OTHER NO RESPONSE':2,'POST 403':1})
            self.assertEqual(op['connection_categories'],{'diagnostic_host_tls_accepted':2})
            f.write_text(''.join(json.dumps(r)+'\n' for r in (detailed,legacy,denied,tls)))
            result=summarize.complete(f);self.assertFalse(summarize.failed(result))
            self.assertEqual(result['categories'],{'no_http_response':2,'diagnostic_host_blocked':1})
            self.assertEqual(result['counts'],{'OTHER None':2,'POST 403':1})
    def test_telemetry_new_signatures_and_unexpected_results_immediate(self):
        import diagnostics as d, feedback, log_display as display
        base=dict(category='diagnostic_host_blocked',method='POST',status=403,transport='https',
                  public_path=None,diagnostic_endpoint_observed='/',body_bytes_written=0,
                  body_write_complete=True)
        with patch.object(d,'TELEMETRY_REPEATS',{}),patch.object(d,'extended_enabled',return_value=False),patch.object(feedback,'extended_diagnostic') as detail,patch.object(d.time,'monotonic',return_value=100) as clock,contextlib.redirect_stdout(io.StringIO()) as out:
            n=len(display.TELEMETRY_PURPOSES)
            for host in display.TELEMETRY_PURPOSES:
                for _ in range(2):d.emit('http',host=host,**base)
            self.assertEqual(len(out.getvalue().splitlines()),n)
            aws=display.AWS_KINESIS_HOST
            for operation in ('PutRecord','PutRecords'):
                for _ in range(2):d.emit('http',host=aws,diagnostic_operation=operation,**base)
            # Protected paths remain a separate bucket; do not echo raw values.
            d.emit('http',host=aws,**dict(base,diagnostic_endpoint_observed=None))
            # Unconfirmed transfers, non-403 outcomes and handshake errors stay visible.
            for _ in range(2):
                d.emit('http',host=aws,**dict(base,body_write_complete=False))
                d.emit('http',host=aws,**dict(base,status=503))
                d.emit('connection',host=aws,stage='tls_handshake',category='tls_peer_unknown_ca')
            output=out.getvalue()
            self.assertEqual(len(output.splitlines()),n+9)
            self.assertIn('operation=PutRecord',output)
            self.assertIn('operation=PutRecords',output)
            self.assertIn('[telemetry route protected]',output)
            self.assertEqual(output.count('transfer incomplete'),2)
            self.assertEqual(output.count('POST 503'),2)
            self.assertEqual(output.count('Peer rejected certificate authority'),2)
            clock.return_value=700;d.flush_repeats()
            self.assertEqual(len(out.getvalue().splitlines()),2*n+11)
            clock.return_value=1300;d.flush_repeats()
            self.assertFalse(d.TELEMETRY_REPEATS)
            self.assertEqual(len(out.getvalue().splitlines()),2*n+11)
            detail.assert_not_called()
    def test_optional_file_rotation(self):
        import feedback,io
        with tempfile.TemporaryDirectory() as folder,patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'1','MIRROR_FEEDBACK_DIR':folder}),patch.object(feedback,'DETAIL_LIMIT',256):
            row={'schema':1,'utc':'2026-01-01T00:00:00+00:00','event':'connection','category':'tls_peer_eof'}
            for _ in range(3):self.assertTrue(feedback.extended_diagnostic(row))
            dest=Path(folder)/'Diagnostics';self.assertTrue((dest/'runtime.previous.jsonl').exists());self.assertTrue((dest/'runtime.jsonl').exists())
            self.assertEqual([json.loads(x) for x in ((dest/'runtime.previous.jsonl').read_bytes()+(dest/'runtime.jsonl').read_bytes()).splitlines()],[row]*3)
            previous=(dest/'runtime.previous.jsonl').read_bytes();current=(dest/'runtime.jsonl').read_bytes()
            with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'0'}):self.assertTrue(feedback.extended_diagnostic(row))
            self.assertEqual(previous,(dest/'runtime.previous.jsonl').read_bytes());self.assertEqual(current,(dest/'runtime.jsonl').read_bytes())
    def test_optional_file_rejects_link_and_reports_error(self):
        import feedback,diagnostics as d,contextlib,io
        with tempfile.TemporaryDirectory() as folder,patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'1','MIRROR_FEEDBACK_DIR':folder}):
            root=Path(folder);dest=root/'Diagnostics';dest.mkdir();outside=root/'untouched';outside.write_text('unchanged');(dest/'runtime.jsonl').symlink_to(outside)
            with contextlib.redirect_stdout(io.StringIO()) as out:d.emit('connection',category='tls_peer_eof')
            self.assertIn(' | ERROR | DIAGNOSTICS | Diagnostic error | file write failed',out.getvalue());self.assertEqual(outside.read_text(),'unchanged')
    def test_native_http_severity_and_no_reversible_fields(self):
        import log_display as d
        row={'schema':1,'utc':'2026-01-01T00:00:00+00:00','event':'http','transport':'https','method':'GET','status':200,'host':'apps.razer.com','public_path':'/a.js','category':'served','body_bytes_written':25,'body_write_complete':True,'elapsed_ms':12,'credential_headers':{'cookie':False},'alias_declaration':'none'}
        self.assertEqual(d.console_diagnostic(row),'2026-01-01 00:00:00 UTC | INFO | HTTPS | GET 200 | apps.razer.com/a.js | 25 bytes | 12ms')
        row.update(status=503,category='integrity_or_availability');self.assertIn(' | ERROR | HTTPS | ',d.console_diagnostic(row))
        row.update(status=403,category='account_credentials');self.assertIn(' | INFO | HTTPS | ',d.console_diagnostic(row))
        row.update(status=200,category='served',body_write_complete=False);self.assertIn('transfer incomplete',d.console_diagnostic(row));self.assertIn(' | WARNING | HTTPS | ',d.console_diagnostic(row))
    def test_native_oversized_record_guard(self):
        env={**os.environ,'PYTHONPATH':str(APPLICATION_DIR/'runtime_logging'),'MIRROR_ATOMIC_LOGGING':'1'}
        for component in ('HTTPS','TLS'):
            worker="import sys;sys.path.insert(0,"+repr(str(APPLICATION_DIR/'runtime_logging'))+");import sitecustomize;print('2026-01-01 00:00:00 UTC | INFO | "+component+" | '+'x'*5000)"
            result=subprocess.run([sys.executable,'-S','-c',worker],env=env,capture_output=True,check=True)
            self.assertEqual(json.loads(result.stdout.removeprefix(b'LOGGING '))['category'],'oversized_record')



class ConsolidatedRecoveryIntegrity(unittest.TestCase):
    def test_compatibility_identity(self):
        import recovery, integrity
        self.assertTrue(issubclass(recovery.TypedRecovery,recovery.Recovery))
        self.assertTrue(issubclass(recovery.TypedCatalog,recovery.Catalog))
        self.assertIs(integrity.r,recovery)
        self.assertIs(audit,integrity.inventory_summary)
    def test_import_order(self):
        for order in ('import host_policy; import recovery; import integrity','import recovery; import integrity; import host_policy'):
            p=subprocess.run([sys.executable,'-B','-c',order+'; assert recovery.typed_candidates()==host_policy.BAD_ALIASES'],capture_output=True)
            self.assertEqual(p.returncode,0,p.stderr.decode())
    def test_recovery_audit_cli_parity(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'records').mkdir();(root/'objects').mkdir()
            env={**os.environ,'MIRROR_RECOVERY_DIR':folder}
            old=subprocess.run([sys.executable,'-B','-c','import json,integrity,recovery; print(json.dumps(integrity.audit_recovery(recovery.ROOT),indent=2))'],env=env,cwd=APPLICATION_DIR,capture_output=True,check=True)
            new=subprocess.run([sys.executable,'-B','integrity.py','recovery'],env=env,cwd=APPLICATION_DIR,capture_output=True,check=True)
            self.assertEqual(old.stdout,new.stdout)
            self.assertEqual(json.loads(new.stdout)['counts']['verified'],0)
    def test_canonical_recovery_worker_socket(self):
        import socket
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder); data=root/'data'; (data/'Resources').mkdir(parents=True)
            store=root/'recovery'; sock=store/'worker.sock'
            env={**os.environ,'MIRROR_RECOVERY_DIR':str(store),'RAZER_DATA_DIR':str(data),'MIRROR_RECOVERY_MODE':'automatic'}
            proc=subprocess.Popen([sys.executable,'-B','recovery.py'],env=env,cwd=APPLICATION_DIR,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                deadline=time.monotonic()+10
                while not sock.exists() and proc.poll() is None and time.monotonic()<deadline:time.sleep(.05)
                self.assertTrue(sock.exists())
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                    client.settimeout(3);client.connect(str(sock));client.sendall(b'https://invalid.example/private?secret=synthetic\n')
                    self.assertEqual(client.recv(128),b'ineligible\n')
                self.assertEqual(list((store/'records').iterdir()),[])
                self.assertEqual(list((store/'objects').iterdir()),[])
            finally:
                proc.terminate(); stdout,stderr=proc.communicate(timeout=5)
            self.assertNotIn(b'secret=synthetic',stdout+stderr)
            self.assertIn(b'Worker ready',stdout)
    def test_canonical_catalog(self):
        import recovery
        cat=Mock();cat.rows={'https://apps.razer.com/example.js':{'bytes':1}};cat.indexed=set();cat.scanned=0;cat.conflicts=set();cat.root=Path('/unused');cat.eligible.side_effect=lambda u:cat.rows[u]
        with patch.object(recovery,'read_record',return_value=None):
            self.assertEqual(recovery.catalog_report(cat)['eligible_missing'],1)


class HostingConsolidation(unittest.TestCase):
    def test_direct_host_policy_installation(self):
        import contextlib, host_policy as p, hosting, server, feedback, diagnostics
        self.assertTrue(issubclass(hosting.Handler,p.TypedHandler))
        assignments=((server,'resolve_exact',p.exact),(server.compatibility,'candidates',p.typed_candidates),
                     (server.compatibility,'module_base',p.module_base),(server,'resolve',p.typed_resolve),
                     (feedback,'privacy',p.typed_local_privacy),(diagnostics,'describe',p.typed_describe))
        with contextlib.ExitStack() as stack:
            for obj,key,expected in assignments:stack.enter_context(patch.object(obj,key,getattr(obj,key)))
            p.typed_install();p.typed_install()
            for obj,key,expected in assignments:self.assertIs(getattr(obj,key),expected)
            for name in ('recovery_install','device_install','release_install','cookie_install','RecoveryHTTP','DeviceHTTP','ReleaseHTTP','CookieHTTP'):
                self.assertFalse(hasattr(p,name),name)
        self.assertEqual(hosting.READY,u.READY)
    def test_production_listener_policy(self):
        import contextlib, host_policy as p, hosting, server, feedback, diagnostics
        from validation.hosting import TypedServing as Serving
        # Exercise the isolated HTTP fixture with the production handler.
        fixture=Serving('test_api_cookie');fixture.setUp()
        try:
            fixture.srv.RequestHandlerClass=hosting.Handler
            with patch.object(diagnostics,'describe',hosting.describe):
                for test in ('test_api_cookie','test_api_private','test_api_auth','test_cookie_unknown',
                             'test_chroma_exact_and_reordered','test_feedback_navigation','test_wrong_mime_exact',
                             'test_device_retained','test_post_denied'):
                    fixture.worker.reset_mock()
                    getattr(fixture,test)()
                self.assertEqual(fixture.req(fixture.path,headers={'Range':'bytes=0-3'}),(206,fixture.body[:4]))
        finally:fixture.doCleanups()
    def test_native_listeners_and_log_flush_without_proxy(self):
        import socketserver
        http_class,tls_class=host.HTTP,host.TLS
        bindings=[]
        bind=socketserver.TCPServer.server_bind
        def bound(server):
            bindings.append(server.server_address)
            return bind(server)
        callbacks={}
        def register(sig,callback):callbacks[sig]=callback
        with tempfile.TemporaryDirectory() as folder,patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'bypass'}):
            root=Path(folder)
            def stop():callbacks[signal.SIGTERM]()
            timer=threading.Timer(3,stop)
            self.addCleanup(timer.cancel)
            with patch.object(socketserver.TCPServer,'server_bind',bound),patch.object(host,'HTTP',side_effect=lambda addr:http_class(('127.0.0.1',0))) as http,patch.object(host,'TLS',side_effect=lambda addr,tls:tls_class(('127.0.0.1',0),tls)) as tls,patch.object(host.external_tls,'ExternalTLS'),patch.object(host.policy,'typed_install'),patch.object(host.server,'OVERLAY_ENABLED',False),patch.object(host.signal,'signal',side_effect=register),patch.object(host.scheduler,'status',side_effect=lambda *args:timer.start()),patch.object(host,'READY',root/'ready'),patch.object(host.diagnostics,'emit'),patch.object(host.diagnostics,'flush_repeats') as repeats,patch.object(host.bypass,'flush_events') as flush:
                host.serve(grouping=False)
                http.assert_called_once_with(('0.0.0.0',8080))
                self.assertEqual(tls.call_args.args[0],('0.0.0.0',8443))
                self.assertEqual(len(bindings),2)
                self.assertGreaterEqual(flush.call_count,2)
                repeats.assert_called_with(force=True)

    def test_import_order(self):
        for order in ('import hosting, host_policy, recovery','import recovery, host_policy, hosting','import host_policy, recovery, hosting'):
            run=subprocess.run([sys.executable,'-B','-c',order+'; assert recovery.typed_candidates()==host_policy.BAD_ALIASES; assert hosting.policy is host_policy'],capture_output=True)
            self.assertEqual(run.returncode,0,run.stderr.decode())


class CanonicalSummary(unittest.TestCase):
    def report(self, lines):
        import summarize
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'runtime';p.write_text('\n'.join(lines)+'\n');return summarize.complete(p)
    def test_native_startup_and_integrity(self):
        prefix='2026-12-10 22:28:48 UTC | INFO | '
        r=self.report([prefix+x for x in ('CERTIFICATES | External certificate reused','INTEGRITY | files=8829 | invalid=0 | verified recovery=0 | failed recovery=0 | orphan objects=0','SUPERVISOR | Hosting worker started','HOSTING | HTTP and HTTPS ready | Detailed diagnostics disabled','SUPERVISOR | READY | Unified hosting and workers started')]);o=r['operational']
        self.assertEqual(o['totals']['records'],5);self.assertEqual(o['latest_integrity']['files'],8829);self.assertEqual(o['events']['supervisor_ready'],1);self.assertEqual(o['events']['detailed_diagnostics_disabled'],1);self.assertEqual(r['structured_records'],0)
    def test_native_requests_and_privacy(self):
        prefix='2026-12-10 22:28:48 UTC | INFO | '
        r=self.report([prefix+x for x in ('HTTPS | GET 200 | apps.razer.com/private-identifier?secret=private-value | 42 bytes | 1ms','HTTPS | GET 403 | apps.razer.com/[account credentials protected] | account credentials | 0 bytes | 1ms','HTTPS | GET 206 | apps.razer.com/another | 5 bytes | transfer incomplete | peer disconnected | expected 9 bytes | 10ms','CONNECTION | tls peer eof | private.example | tls handshake','PRIVATE IDENTIFIER | arbitrary secret text')]);o=r['operational']
        self.assertEqual(o['http_counts'],{'GET 200':1,'GET 403':1,'GET 206':1});self.assertEqual(o['totals']['reported_body_bytes'],47);self.assertEqual(o['totals']['incomplete_body_writes'],1);self.assertEqual(o['http_categories']['account_credentials'],1);self.assertEqual(o['connection_categories'],{'tls_peer_eof':1});self.assertEqual(o['components']['OTHER'],1)
        for secret in ('private-identifier','private-value','private.example','PRIVATE IDENTIFIER','arbitrary secret text'):self.assertNotIn(secret,json.dumps(r))
    def test_tls_old_and_new_summary_counts(self):
        import log_display as d
        prefix='2026-12-10 22:28:48 UTC | INFO | '
        row={'utc':'2026-12-10T22:28:48+00:00','event':'connection','category':'tls_peer_eof','host':'apps.razer.com','stage':'tls_handshake'}
        lines=[prefix+'CONNECTION | tls peer eof | apps.razer.com | tls handshake',d.console_diagnostic(row),d.console_diagnostic(row)]
        out=self.report(lines)['operational'];self.assertEqual(out['connection_categories'],{'tls_peer_eof':3});self.assertEqual(out['totals']['records'],3)
    def test_known_service_log_endpoint_is_evidence_not_live_http_path(self):
        import log_display as d
        base={'utc':'2026-12-16T00:00:00+00:00','event':'connection','category':'tls_sni_or_callback','host':'ec.razer.com','stage':'tls_handshake'}
        line=d.console_diagnostic(base)
        self.assertIn('account-linked service-log reporting blocked locally',line)
        self.assertIn('known endpoint=https://ec.razer.com/7/servicelog/put',line)
        self.assertIn('live HTTP path not observed',line)
        for host in ('axon-api.razer.com','kinesis-debug-api.razerapi.com','ec.razer.com.example.invalid'):
            self.assertNotIn('https://ec.razer.com/7/servicelog/put',d.console_diagnostic(dict(base,host=host)))
        out=self.report([line])['operational']
        self.assertEqual(out['connection_categories'],{'tls_sni_or_callback':1})
        self.assertEqual(out['http_counts'],{})
        self.assertEqual(out['unresolved_public_base_count'],0)
        self.assertNotIn('known endpoint',json.dumps(out))
        kinesis=dict(base,host='kinesis-debug-api.razerapi.com',category='diagnostic_host_tls_accepted')
        accepted=d.console_diagnostic(kinesis)
        self.assertIn('Local TLS handshake completed | kinesis-debug-api.razerapi.com | upstream forwarding disabled',accepted)
        self.assertIn('Configured Purpose: Application usage telemetry',accepted)
        self.assertIn('Reference: background-manager.log and cef_w11.log',accepted)
        self.assertNotIn(d.KINESIS_BLOCK_LABEL,accepted)
    def test_new_and_historical_relay_records(self):
        prefix='2026-12-28 13:00:00 UTC | INFO | '
        rows=['[BYPASS] | online | host=deals.razer.com | result=connected',
              '[ONLINE] | connection | host=deals.razer.com | result=connected',
              '[ONLINE] | connection | host=avatar.razerzone.com | result=connected',
              '[ENCRYPT] | connection | host=id.razer.com | result=connected',
              '[ONLINE] | connection | host=id.razer.com | result=connected',
              '[ENCRYPT] | connection | host=avatar.razerzone.com | result=connected']
        report=self.report([prefix+x for x in rows])['operational']
        self.assertEqual(report['http_counts'],{})
        self.assertEqual({(r['host'],r['channel']):r['count'] for r in report['bypass_transport_records']},
                         {('deals.razer.com','Secure'):2,('avatar.razerzone.com','Secure'):2,('id.razer.com','Secure'):1})

    def test_bypass_transport_count_not_http(self):
        prefix='2026-12-10 22:28:48 UTC | INFO | [BYPASS] | '
        rows=[prefix+'online | host=id.razer.com | result=connected',prefix+'online | host=axon-api.razer.com | result=idle_timeout | received=12 bytes | sent=10 bytes | route=axon',prefix+'online | host=private.example | result=connected',prefix+'public | host=apps.razer.com | result=recovered']
        r=self.report(rows);o=r['operational'];self.assertEqual(o['totals']['records'],4)
        self.assertEqual(len(o['bypass_transport_records']),2);self.assertEqual(o['http_counts'],{})
        self.assertEqual(o['legacy_public_recovery_records'],[dict(kind='public',host='apps.razer.com',result='recovered',count=1)])
        self.assertEqual(r['malformed_records'],0);self.assertNotIn('private.example',json.dumps(r))
    def test_vault_access_events_exact_and_private(self):
        import log_display
        prefix='2026-12-10 22:28:48 UTC | INFO | VAULT | '
        events=log_display.VAULT_ACCESS_EVENTS
        lines=[(prefix.replace('VAULT','DASHBOARD') if k=='dashboard_sign_in' else prefix)+label for k,label in events.items()]
        lines += [prefix+events['vault_list_served']+' | private-fixture',prefix+'unrecognized private-token']
        r=self.report(lines);o=r['operational']
        self.assertEqual(o['events'],{k:1 for k in events})
        self.assertEqual(o['http_counts'],{})
        self.assertEqual(o['bypass_transport_records'],[])
        self.assertEqual(o['totals']['records'],len(lines))
        self.assertNotIn('private-fixture',json.dumps(r));self.assertNotIn('private-token',json.dumps(r))
    def test_mixed_formats_and_errors(self):
        import summarize,log_display
        row={'schema':1,'event':'startup','category':'diagnostics_enabled','utc':'2026-12-10T22:28:48+00:00'}
        r=self.report(['2026-12-10T22:28:48.000000001Z 2026-12-10 22:28:48 UTC | INFO | DIAGNOSTICS | Privacy-filtered request logging ready','DIAGNOSTICS '+json.dumps(row),diagnostic_line(row),'DIAGNOSTICS {broken','2026-12-10 22:28:48 UTC | WARNING | HTTP | GET invalid | private-secret','LOGGING {"event":"logging_error"}'])
        self.assertEqual(r['structured_records'],2);self.assertEqual(r['operational']['totals']['records'],2);self.assertEqual(r['malformed_records'],1);self.assertEqual(r['logging_errors'],1);self.assertTrue(summarize.failed(r));self.assertNotIn('private-secret',json.dumps(r))
    def test_invalid_structured_extension_not_counted(self):
        row=Diagnostics().fixture();row.update(credential_headers={'cookie':True,'authorization':False,'proxy_authorization':False},public_path='/account/private-fixture.json',typed_asset_request=True)
        r=self.report([json.dumps(row)]);self.assertEqual(r['malformed_records'],1);self.assertEqual(r['cookie_requests'],{});self.assertEqual(r['typed_assets'],[]);self.assertNotIn('private-fixture',json.dumps(r))
    def test_compatibility_entrypoints(self):
        import summarize
        self.assertIs(summarize.summarize,summarize.complete)
        self.assertEqual(list(APPLICATION_DIR.glob('summarize_phase*.py')),[])

class BypassTests(unittest.TestCase):
    def setUp(self):
        import bypass, queue
        self.b=bypass
        self.q=patch.object(bypass,'EVENTS',queue.Queue(maxsize=2048));self.q.start();self.addCleanup(self.q.stop)
        self.drop=patch.object(bypass,'DROPPED',0);self.drop.start();self.addCleanup(self.drop.stop)
    def test_idle_and_session_timeout_distinct(self):
        import socket
        a,b=socket.socketpair();c,d=socket.socketpair()
        try:
            with patch.object(self.b,'IDLE_TIMEOUT',.01),patch.object(self.b,'SESSION_TIMEOUT',1):
                self.assertEqual(self.b.relay(a,c),'idle_timeout')
            with patch.object(self.b,'IDLE_TIMEOUT',1),patch.object(self.b,'SESSION_TIMEOUT',.01):
                self.assertEqual(self.b.relay(a,c),'session_timeout')
        finally:
            for sock in (a,b,c,d):sock.close()
    def test_transfer_bidirectional_and_close(self):
        import socket
        a,b=socket.socketpair();c,d=socket.socketpair()
        try:
            b.sendall(b'client-fixture');b.shutdown(socket.SHUT_WR)
            d.sendall(b'upstream-fixture');d.shutdown(socket.SHUT_WR)
            self.b.relay_logged(a,c,'id.razer.com')
            self.assertEqual(d.recv(1024),b'client-fixture');self.assertEqual(b.recv(1024),b'upstream-fixture')
            row=self.b.EVENTS.get_nowait().decode()
            self.assertRegex(row,r'result=closed \| received=16 bytes \| sent=14 bytes \| duration_ms=\d+')
            self.assertNotIn('fixture',row)
        finally:
            for sock in (a,b,c,d):sock.close()
    def test_transfer_partial_error(self):
        for exc,outcome in [(OSError('private-fixture'),'io_error'),(TimeoutError('private-fixture'),'io_timeout')]:
            other=Mock();other.gettimeout.return_value=15;other.send.side_effect=[3,exc]
            def broken(client,peer,*,transfer,host):
                transfer.forward(other,b'abcdef',from_upstream=True)
            with patch.object(self.b,'relay',side_effect=broken):self.b.relay_logged(Mock(),Mock(),'id.razer.com')
            row=self.b.EVENTS.get_nowait().decode();self.assertIn(f'result={outcome} | received=3 bytes | sent=0 bytes',row);self.assertNotIn('private-fixture',row)
            other.settimeout.assert_called_with(15)
    def test_transfer_idle_and_session_timeout_counts(self):
        import socket
        for idle,session,outcome in [(.02,1,'idle_timeout'),(1,.02,'session_timeout')]:
            a,b=socket.socketpair();c,d=socket.socketpair()
            try:
                d.sendall(b'abc')
                with patch.object(self.b,'IDLE_TIMEOUT',idle),patch.object(self.b,'SESSION_TIMEOUT',session):self.b.relay_logged(a,c,'id.razer.com')
                self.assertIn(f'result={outcome} | received=3 bytes | sent=0 bytes',self.b.EVENTS.get_nowait().decode())
            finally:
                for sock in (a,b,c,d):sock.close()
    def test_transfer_progress_is_cumulative_and_activity_only(self):
        transfer=self.b.Transfer();transfer.last_report-=31
        transfer.progress('id.razer.com');self.assertTrue(self.b.EVENTS.empty())
        transfer.received=12;transfer.sent=4;transfer.progress('id.razer.com')
        self.assertIn('transfer | host=id.razer.com | result=progress | received=12 bytes | sent=4 bytes',self.b.EVENTS.get_nowait().decode())
        transfer.last_report-=31;transfer.progress('id.razer.com');self.assertTrue(self.b.EVENTS.empty())
        transfer.sent=9;transfer.progress('id.razer.com');self.assertIn('received=12 bytes | sent=9 bytes',self.b.EVENTS.get_nowait().decode())
    def test_transfer_log_allowlist_and_persistence(self):
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{'MIRROR_MIN_FREE_BYTES':'0'}):
            root=Path(d)
            for bad in [(1,2,'private-fixture'),(-1,2,3),(True,2,3),{'received':1},(1,2)]:self.b.event('online','id.razer.com','closed',transfer=bad)
            self.b.event('online','kinesis-debug-api.razerapi.com','closed',transfer=(1,2,3))
            self.b.event('public','id.razer.com','recovered',transfer=(1,2,3))
            self.b.event('public','apps.razer.com','recovered')
            self.b.event('public','apps.razer.com','pending')
            self.b.event('transfer','id.razer.com','progress')
            self.assertTrue(self.b.EVENTS.empty())
            self.b.event('online','id.razer.com','closed',transfer=(9,2,123))
            self.b.flush_events(root);row=(root/'Log.txt').read_text();self.assertIn('result=closed | received=9 bytes | sent=2 bytes | duration_ms=123',row);self.assertNotIn('private-fixture',row)
    def test_mode_explicit(self):
        for mode in ('automatic','offline','discovery','bypass'):
            with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':mode}):
                self.assertEqual(self.b.enabled(),mode=='bypass');self.assertEqual(supervisor.settings()[0],mode)
    def test_private_dns_refused(self):
        import socket
        with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'bypass'}), patch.object(socket,'getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',443))]),patch.object(socket,'create_connection') as connect:
            for target in self.b.AUTH_HOSTS | self.b.ONLINE_HOSTS:
                with self.assertRaisesRegex(OSError,'nonpublic resolution'):self.b.connect_public(target)
            connect.assert_not_called()
    def test_native_real_tls(self):
        for target in sorted(self.b.TUNNEL_HOSTS - self.b.AXON_HOSTS):
            with self.subTest(target=target):
                self.tls_roundtrip(target)
                while not self.b.EVENTS.empty():self.b.EVENTS.get_nowait()
    def test_axon_real_tls(self):
        with patch.object(self.b,'axon_configured',return_value=True):
            for target in sorted(self.b.AXON_HOSTS):
                with self.subTest(target=target):
                    self.tls_roundtrip(target)
                    while not self.b.EVENTS.empty():self.b.EVENTS.get_nowait()
    def tls_roundtrip(self,target):
        import socket,subprocess
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);key=root/'key';cert=root/'cert'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+target,'-addext','subjectAltName=DNS:'+target,'-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
            listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen();listener.settimeout(5);self.addCleanup(listener.close)
            received=[]
            def origin():
                try:
                    with listener.accept()[0] as raw,ctx.wrap_socket(raw,server_side=True) as conn:
                        raw=b''
                        while b'\r\n\r\n' not in raw:raw+=conn.recv(4096)
                        headers,body=raw.split(b'\r\n\r\n',1);length=int(next(x.split(b':',1)[1] for x in headers.split(b'\r\n') if x.lower().startswith(b'content-length:')))
                        while len(body)<length:body+=conn.recv(4096)
                        received.append(headers+b'\r\n\r\n'+body);conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK')
                        try:conn.unwrap()
                        except OSError:pass
                except OSError:pass
            t=threading.Thread(target=origin,daemon=True);t.start()
            srv=host.TLS(('127.0.0.1',0),Mock());worker=threading.Thread(target=srv.serve_forever,daemon=True);worker.start()
            try:
                with patch.object(self.b,'connect_public',side_effect=lambda host:socket.create_connection(listener.getsockname(),5)),patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'bypass'}):
                    client_ctx=ssl.create_default_context(cafile=str(cert))
                    class Direct(http.client.HTTPSConnection):
                        def connect(inner):inner.sock=client_ctx.wrap_socket(socket.create_connection(srv.server_address,5),server_hostname=target)
                    c=Direct(target,context=client_ctx,timeout=5)
                    c.request('POST','/login',body=b'synthetic-private-body',headers={'Authorization':'synthetic-secret','Cookie':'session=synthetic'});r=c.getresponse();self.assertEqual((r.status,r.read()),(200,b'OK'));c.close();t.join(5)
                    self.assertIn(b'synthetic-secret',received[0]);self.assertIn(b'synthetic-private-body',received[0]);self.assertNotIn(b'synthetic',b''.join(list(self.b.EVENTS.queue)))
            finally:srv.shutdown();srv.server_close();worker.join(5)
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                with self.b.EVENTS.mutex: rows=b''.join(self.b.EVENTS.queue)
                if b'duration_ms=' in rows:break
                time.sleep(.01)
            self.assertRegex(rows,rb'received=[1-9]\d* bytes \| sent=[1-9]\d* bytes \| duration_ms=\d+')
            self.assertNotIn(b'synthetic',rows)
            self.assertIn(b'[ENCRYPT]',rows)
            if target in self.b.ONLINE_HOSTS:
                self.assertIn(b'route=deals' if target in self.b.DEALS_HOSTS else b'route=avatar',rows)
                self.assertNotIn(b'route=account-host',rows)
            ids=__import__('re').findall(rb'connection_id=([0-9a-f]{16})',rows)
            self.assertGreaterEqual(len(ids),2);self.assertEqual(len(set(ids)),1)
    def test_sni_fragmentation(self):
        client=ssl.create_default_context();incoming=ssl.MemoryBIO();outgoing=ssl.MemoryBIO();session=client.wrap_bio(incoming,outgoing,server_hostname='id.razer.com')
        with self.assertRaises(ssl.SSLWantReadError):session.do_handshake()
        raw=outgoing.read();self.assertEqual(self.b.client_hello_name(raw),(True,'id.razer.com'))
        self.assertEqual(self.b.client_hello_name(raw[:8]),(False,None))
        # Split one complete TLS record across two legal handshake records.
        content=raw[5:];head=lambda b:b'\x16\x03\x01'+len(b).to_bytes(2,'big')+b
        self.assertEqual(self.b.client_hello_name(head(content[:20])+head(content[20:])),(True,'id.razer.com'))
    def test_log_lock_and_privacy(self):
        from operation import exclusive
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{'MIRROR_MIN_FREE_BYTES':'0'}):
            root=Path(d);self.b.event('online','id.razer.com','connected');self.b.event('online','id.razer.com','secret');self.b.event('online','secret','connected')
            with exclusive(root/'.acquisition.lock'):
                self.b.flush_events(root);self.assertFalse((root/'Log.txt').exists())
            self.b.flush_events(root);data=(root/'Log.txt').read_text();self.assertIn('[ENCRYPT] | connection | host=id.razer.com | result=connected',data);self.assertNotIn('secret',data);self.assertEqual((root/'Log.txt').stat().st_mode&0o777,0o600)
    def test_public_recovery_outcome(self):
        import socket
        from unittest.mock import MagicMock
        url='https://apps.razer.com/alisha/test.js';conn=MagicMock();conn.__enter__.return_value=conn;conn.recv.return_value=b'recovered'
        with patch.object(policy,'MODE','bypass'),patch.object(policy.recovery.a,'maintenance_miss',return_value=False),patch.object(socket,'socket',return_value=conn),patch.object(self.b,'event') as event:
            self.assertTrue(policy.request_recovery(url));conn.sendall.assert_called_once_with(url.encode()+b'\n');event.assert_not_called()
            conn.recv.side_effect=TimeoutError
            self.assertEqual(policy.request_recovery(url),'pending')
            event.assert_not_called()
    def test_native_does_not_consume_or_redirect_local(self):
        import socket
        raw=Mock();raw.recv.return_value=b'fixture'
        with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'bypass'}),patch.object(self.b,'client_hello_name',return_value=(True,'apps.razer.com')),patch.object(self.b,'connect_public') as conn:
            self.assertFalse(self.b.native_account(raw));raw.recv.assert_called_once_with(self.b.HELLO_LIMIT,socket.MSG_PEEK);conn.assert_not_called()
        with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'offline'}):
            raw.reset_mock();self.assertFalse(self.b.native_account(raw));raw.recv.assert_not_called()

# Stable suite name required by compatible upgrades.
class TLSFallbackTests(unittest.TestCase):
    """Account allowlist, resource isolation and retired-command regression coverage."""
    def setUp(self):
        import bypass,queue
        self.b=bypass
        for obj,key,value in [(bypass,'EVENTS',queue.Queue(maxsize=2048)),(bypass,'DROPPED',0)]:
            p=patch.object(obj,key,value);p.start();self.addCleanup(p.stop)
        p=patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'bypass'});p.start();self.addCleanup(p.stop)
        folder=tempfile.TemporaryDirectory();self.addCleanup(folder.cleanup)
        p=patch.object(bypass,'AXON_PREFERENCE',Path(folder.name)/'axon-online.enabled');p.start();self.addCleanup(p.stop)
    def test_resource_fallback_cannot_be_enabled(self):
        import subprocess, sys
        self.b.set_axon(False)
        for args in (['enable','127.0.0.1','all','--certificate-free'],['enable','127.0.0.1','apps.razer.com'],['status'],['disable']):
            result=subprocess.run([sys.executable,'-B',self.b.__file__,*args],capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('Use razer status.',result.stderr)
        self.assertFalse(self.b.axon_enabled())
    def test_deals_and_cortex_policy(self):
        import farm_backup
        b=self.b
        cortex='cortex.razer.com'
        for name in b.ONLINE_HOSTS | {cortex}:
            farm_backup.observation_key(['bypass',name,'connected'])
            with self.assertRaises(ValueError):
                farm_backup.observation_key(['http',name,'https','GET','/api/v1/resources',None])
        with self.assertRaises(ValueError):
            farm_backup.observation_key(['bypass','gors.razerapi.com','connected'])
        b.event('online','gors.razerapi.com','connected')
        self.assertTrue(b.EVENTS.empty())
        b.set_axon(False)
        with patch('socket.getaddrinfo') as dns:
            for name in {'avatar.razerzone.com.invalid','sub.avatar.razerzone.com','cortex.razer.com.example.org','dl.razerzone.com.gccdn.cn','sub.dl.razerzone.com','deals.razer.com.example.org','sub.deals.razer.com',
                         'deals-assets-cdn.razerzone.com.gccdn.cn','app-assets.razer.com.ow23c.com'}:
                self.assertFalse(b.admitted(name))
                with self.assertRaises(PermissionError):b.connect_public(name)
            dns.assert_not_called()
        for mode in ('automatic','offline','discovery','bypass'):
            with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':mode}):
                for name in b.ONLINE_HOSTS | b.AUTH_HOSTS:
                    self.assertEqual(b.admitted(name),mode=='bypass')
                self.assertEqual(b.admitted(cortex),mode=='bypass')
        pool=b.NativeSlots()
        for _ in range(24):self.assertTrue(pool.acquire('deals.razer.com'))
        self.assertFalse(pool.acquire('deals-images-cdn.razerzone.com'))
        self.assertTrue(pool.acquire('id.razer.com'))
        pool.release('id.razer.com')
        for _ in range(24):pool.release('deals.razer.com')
        self.assertEqual((pool.active,pool.content_active),(0,0))

    def test_all_nonaccount_hosts_denied(self):
        for name in self.b.EVENT_HOSTS-self.b.AUTH_HOSTS | {'kinesis-debug-api.razerapi.com','ec.razer.com','silverapi.gold.razer.com'}:
            raw=Mock()
            with patch.object(self.b,'peek_name',return_value=name),patch.object(self.b,'connect_public') as connect:
                self.assertFalse(self.b.native_account(raw));connect.assert_not_called()
            with patch('socket.getaddrinfo') as dns,self.assertRaises(PermissionError):self.b.connect_public(name)
            dns.assert_not_called()
    def test_axon_preference_and_exact_host_isolation(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(self.b,'AXON_PREFERENCE',Path(folder)/'axon-online.enabled'):
            p=self.b.AXON_PREFERENCE
            self.assertFalse(p.exists())
            for name in self.b.AXON_HOSTS:
                self.assertTrue(self.b.admitted(name))
            self.b.set_axon(True)
            self.assertTrue(self.b.axon_enabled())
            self.assertEqual(p.stat().st_mode&0o777,0o600)
            for name in self.b.AXON_HOSTS:
                with patch.object(self.b,'peek_name',return_value=name),patch.object(self.b,'connect_public',side_effect=OSError('fixture')) as connect:
                    self.assertTrue(self.b.native_account(Mock()));connect.assert_called_once_with(name)
            for name in self.b.EVENT_HOSTS-self.b.AUTH_HOSTS | {'kinesis-debug-api.razerapi.com','silverapi.gold.razer.com','ec.razer.com','axon-api.razer.com.example.com'}:
                self.assertFalse(self.b.admitted(name))
                with patch('socket.getaddrinfo') as dns,self.assertRaises(PermissionError):self.b.connect_public(name)
                dns.assert_not_called()
            with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':'offline'}):
                self.assertFalse(self.b.axon_enabled())
                self.assertFalse(self.b.admitted('axon-api.razer.com'))
                with self.assertRaises(ValueError):self.b.set_axon(True)
            self.assertTrue(self.b.axon_enabled())
            self.b.set_axon(False);self.assertFalse(self.b.axon_enabled())
            self.assertEqual(p.read_bytes(),b'disabled\n')
            for name in self.b.AXON_HOSTS:
                self.assertFalse(self.b.admitted(name))
                with patch.object(self.b,'peek_name',return_value=name),patch.object(self.b,'connect_public') as connect:
                    self.assertFalse(self.b.native_account(Mock()));connect.assert_not_called()
            p.write_bytes(b'bad');self.assertFalse(self.b.axon_enabled())
            p.unlink();other=Path(folder)/'other';other.write_bytes(b'enabled\n');other.chmod(0o600);p.symlink_to(other)
            self.assertFalse(self.b.axon_enabled())
            self.b.set_axon(False);self.assertFalse(p.is_symlink());self.assertEqual(other.read_bytes(),b'enabled\n')
    def test_axon_default_and_persistent_opt_out(self):
        p=self.b.AXON_PREFERENCE
        self.assertFalse(p.exists())
        for mode in ('offline','automatic','discovery','bypass'):
            with patch.dict(os.environ,{'MIRROR_RECOVERY_MODE':mode}):
                self.assertEqual(self.b.axon_enabled(),mode=='bypass')
                for name in self.b.AXON_HOSTS:
                    self.assertEqual(self.b.admitted(name),mode=='bypass')
        self.assertFalse(p.exists())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            for args in ([],['status']): self.assertEqual(self.b.axon_command(args),2)
            self.assertEqual(self.b.axon_command(['disable']),0)
        self.assertIn('Axon online content: Disabled',out.getvalue())
        self.assertEqual(p.read_bytes(),b'disabled\n')
        self.assertFalse(self.b.axon_enabled())
        import importlib
        # Load a second process-equivalent module against the same state file.
        spec=importlib.util.spec_from_file_location('axon_preference_reload',self.b.__file__)
        fresh=importlib.util.module_from_spec(spec);spec.loader.exec_module(fresh)
        fresh.AXON_PREFERENCE=p
        self.assertFalse(fresh.axon_enabled())
        self.assertEqual(self.b.axon_command(['enable']),0)
        self.assertTrue(fresh.axon_enabled())
        p.chmod(0o644);self.assertFalse(fresh.axon_enabled())
        p.unlink()
        with patch.object(fresh,'AXON_PREFERENCE',p.parent/'missing-control'/p.name):
            self.assertFalse(fresh.axon_enabled())
        with patch.object(fresh.os,'open',side_effect=PermissionError('fixture')):
            self.assertFalse(fresh.axon_enabled())
        self.assertTrue(self.b.axon_enabled())
    def test_axon_native_cap_reserves_account_slots(self):
        pool=self.b.NativeSlots()
        with patch.object(self.b,'axon_configured',return_value=True):
            for _ in range(24):self.assertTrue(pool.acquire('axon-api.razer.com'))
            self.assertFalse(pool.acquire('axon-assets-cdn.razerzone.com'))
            for _ in range(8):self.assertTrue(pool.acquire('id.razer.com'))
            self.assertFalse(pool.acquire('razerid.razer.com'))
        # An in-flight Axon connection can release after opt-out.
        for _ in range(24):pool.release('axon-api.razer.com')
        for _ in range(8):pool.release('id.razer.com')
        self.assertEqual((pool.active,pool.content_active),(0,0))
    def test_axon_dns_private_rejected(self):
        import socket
        with patch.object(self.b,'axon_configured',return_value=True),patch('socket.getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',443))]),patch('socket.create_connection') as connect:
            with self.assertRaises(OSError):self.b.connect_public('axon-api.razer.com')
            connect.assert_not_called()
    def test_native_rejects_plain_proxy_request(self):
        import socket
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);external_tls.issue(root/'ca',root/'tls')
            srv=host.TLS(('127.0.0.1',0),external_tls.ExternalTLS(root/'tls'))
            worker=threading.Thread(target=srv.serve_forever,daemon=True);worker.start()
            try:
                with patch.object(self.b,'connect_public') as connect:
                    with socket.create_connection(srv.server_address,5) as raw:
                        raw.sendall(b'CONNECT id.razer.com:443 HTTP/1.1\r\n\r\n')
                        try:received=raw.recv(4096)
                        except ConnectionResetError:received=b''
                        self.assertNotIn(b'200 Connection Established',received)
                    connect.assert_not_called()
            finally:srv.shutdown();srv.server_close();worker.join(5)
    def test_native_account_capacity_and_release(self):
        pool=self.b.NativeSlots()
        self.assertFalse(pool.acquire('apps.razer.com'))
        for _ in range(32):self.assertTrue(pool.acquire('id.razer.com'))
        self.assertFalse(pool.acquire('razerid.razer.com'))
        for _ in range(32):pool.release('id.razer.com')
        self.assertEqual(pool.active,0)
        with self.assertRaises(RuntimeError):pool.release('id.razer.com')
    def test_native_capacity_limit_visible(self):
        slots=Mock();slots.acquire.return_value=False
        with patch.object(self.b,'peek_name',return_value='id.razer.com'),patch.object(self.b,'NATIVE_SLOTS',slots),patch.object(self.b,'connect_public') as connect:
            self.assertTrue(self.b.native_account(Mock()));connect.assert_not_called()
        self.assertIn(b'result=capacity_limit',b''.join(self.b.EVENTS.queue))
    def test_native_slot_released_on_upstream_failure(self):
        pool=self.b.NativeSlots()
        with patch.object(self.b,'peek_name',return_value='id.razer.com'),patch.object(self.b,'NATIVE_SLOTS',pool),patch.object(self.b,'connect_public',side_effect=OSError('private fixture')):
            self.assertTrue(self.b.native_account(Mock()));self.assertTrue(self.b.native_account(Mock()))
        self.assertEqual(pool.active,0)
        rows=b''.join(self.b.EVENTS.queue);self.assertEqual(rows.count(b'result=unavailable'),2);self.assertNotIn(b'private fixture',rows)
    def test_real_untrusted_resource_never_routes_online(self):
        import socket
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);external_tls.issue(root/'ca',root/'tls')
            srv=host.TLS(('127.0.0.1',0),external_tls.ExternalTLS(root/'tls'));t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
            try:
                with patch.object(self.b,'connect_public') as connect:
                    for _ in range(3):
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            with socket.create_connection(srv.server_address,3) as raw:ssl.create_default_context().wrap_socket(raw,server_hostname='apps.razer.com')
                    ctx=ssl.create_default_context(cafile=str(root/'tls'/'ca.crt'))
                    with ctx.wrap_socket(socket.create_connection(srv.server_address,3),server_hostname='apps.razer.com') as raw:self.assertTrue(raw.version())
                    connect.assert_not_called()
            finally:srv.shutdown();srv.server_close();t.join(5)
