"""Vault functionality validation."""

import base64,hashlib,http.client,io,json,os,ssl,tempfile,threading,time,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
import certificates,feedback,vault,vault_zip,dashboard_http,home_tls,vault_reports,hosting,external_tls
MOUSE='SYNTHETIC123456'; KEY='SYNTHETIC654321'; PORTAL='Synthetic-Portal-Password-01'; FALLBACK='Synthetic-Fallback-Password-02'; EMAIL='Test.User@example.invalid'
def device(cat,product,serial):return {'category':cat,'productId':product,'serialNumber':serial,'productName':{'en':'Razer Synthetic '+cat}}
def attachment(records=None):
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED) as z:
        if records is not None:z.writestr('localStorage.json',json.dumps({'connectedDeviceInfo':json.dumps(records)}))
        z.writestr('log.txt','Synthetic data only')
    return b.getvalue()
def submission(a=None,serial='',email=EMAIL):
    return json.dumps({'data':{'title':'Synthetic','description':'Fixture only','serial_number':serial,'extra_data':email+'\nDeveloper: unrelated@example.invalid' if email else '', 'zip_log':base64.b64encode(a).decode() if a else ''}},indent=2).encode()
class Storage(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)/'feedback';self.env=patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':str(self.root),'MIRROR_VAULT_REQUIRED':'1'});self.env.start();self.guard=patch.object(feedback,'MIN_FREE',0);self.guard.start();vault.setup(PORTAL)
    def tearDown(self):self.guard.stop();self.env.stop();self.tmp.cleanup()
    def test_encryption_cannot_be_disabled(self):
        for flag in ('0','1',''):
            with patch.dict(os.environ,{'MIRROR_VAULT_REQUIRED':flag}):
                with self.assertRaises(ValueError):feedback.save(submission(email=''),'application/json')
                ident=feedback.save(submission(),'application/json')
                self.assertTrue(next(r for r in vault.inspect_reports() if r['id']==ident)['verified'])
        with patch.dict(os.environ):
            os.environ.pop('MIRROR_VAULT_REQUIRED',None)
            with self.assertRaises(ValueError):feedback.save(submission(email=''),'application/json')
        self.assertFalse((self.root/'Feedback').exists())
    def test_minimum_password_and_reset(self):
        self.assertFalse(vault.password_valid('1234567'));self.assertTrue(vault.password_valid('12345678'))
        p=self.root/'.vault/settings.json';r=vault.settings();r['fallback']=FALLBACK;p.write_bytes(vault.json_bytes(r))
        vault.reset_password('12345678');self.assertNotIn('fallback',vault.settings());self.assertTrue(vault.authenticate('12345678',vault.settings()));self.assertFalse(vault.authenticate(PORTAL,vault.settings()))
    def test_reset_public_message(self):
        import contextlib
        output=io.StringIO()
        with patch('sys.stdin.isatty',return_value=True),patch.object(vault.getpass,'getpass',return_value=PORTAL),patch.object(vault,'reset_password') as reset,contextlib.redirect_stdout(output):
            self.assertEqual(vault.prompt_password(),0)
        reset.assert_called_once_with(PORTAL)
        self.assertEqual(output.getvalue(),'PASS: Data Farm password changed. Sign in again on all browsers.\n')
    def test_ca_reset_preserves_encrypted_archive_and_preferences(self):
        import console,contextlib,external_tls
        ca=self.root.parent/'ca';tls=self.root.parent/'tls';external_tls.issue(ca,tls)
        raw=submission();ident=feedback.save(raw,'application/json');row=vault.inspect_reports()[0]
        vault.update_preferences(intake=False)
        report=self.root/'Vault'/ident/row['archive'];_,_,files=vault.payload(raw,'application/json',ident,row['received_utc'])
        snapshot={p:p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        original=external_tls.reset_ca;old=(ca/'ca.crt').read_bytes()
        with patch.object(console,'ca_reset_ready',return_value=True),patch.object(console.sys.stdin,'isatty',return_value=True),patch.object(console.getpass,'getpass',return_value=PORTAL) as prompt,patch('builtins.input',return_value='RESET'),patch.object(external_tls,'reset_ca',side_effect=lambda *_:original(ca,tls)),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(console.main(['ca','reset']),0);prompt.assert_called_once()
        self.assertNotEqual(old,(ca/'ca.crt').read_bytes())
        self.assertEqual(snapshot,{p:p.read_bytes() for p in self.root.rglob('*') if p.is_file()})
        self.assertTrue(vault.authenticate(PORTAL,vault.settings()));self.assertFalse(vault.intake_enabled())
        vault_zip.verify(report,files,EMAIL.lower())

    def test_no_serial_with_attachment(self):
        a=attachment([]);raw=submission(a);ident=feedback.save(raw,'application/json');r=vault.inspect_reports()[0]
        self.assertEqual(r['encryption'],'AES-256');self.assertEqual(r['password_source'],{'method':'email'});self.assertTrue(r['attachment_present'])
        _,_,files=vault.payload(raw,'application/json',ident,r['received_utc']);vault_zip.verify(self.root/'Vault'/ident/r['archive'],files,EMAIL.lower())
    def test_no_identity_rejected(self):
        for a in (None,attachment([])):
            with self.assertRaises(feedback.MissingArchivePassword) as exc:feedback.save(submission(a,email=''),'application/json')
            self.assertEqual(exc.exception.attachment_present,a is not None)
        self.assertFalse((self.root/'Feedback').exists());self.assertFalse((self.root/'Vault').exists())
    def test_no_password_archive_writer_rejected(self):
        for password in (None,''):
            with self.assertRaises(ValueError):vault_zip.create(self.root/'plain.zip',{'test':b'test'},password)
        self.assertFalse((self.root/'plain.zip').exists())
    def test_selected_serial_without_attachment(self):
        self.assertEqual(vault.select(submission(serial=KEY),'application/json',None),(KEY,{'method':'selected_serial'}))
    def test_email_lowercase_and_scope(self):
        self.assertEqual(vault.select(submission(),'application/json',None),(EMAIL.lower(),{'method':'email'}))
        self.assertEqual(vault.select(submission(email='Not an email'),'application/json',None),(None,None))
        self.assertEqual(vault.select(submission(email=''),'application/json',None),(None,None))
    def test_email_explicit_field(self):
        raw=json.dumps({'data':{'email':EMAIL,'extra_data':'other@example.invalid'}}).encode()
        self.assertEqual(vault.select(raw,'application/json',None),(EMAIL.lower(),{'method':'email'}))
    def test_email_lowercase_entire_address(self):
        mixed='Test.User@EXAMPLE.INVALID'
        self.assertEqual(vault.select(submission(email=mixed),'application/json',None),(mixed.lower(),{'method':'email'}))
        raw=json.dumps({'data':{'email':mixed}}).encode()
        self.assertEqual(vault.select(raw,'application/json',None),(mixed.lower(),{'method':'email'}))
        self.assertEqual(vault.select(submission(serial=KEY,email=mixed),'application/json',None),(KEY,{'method':'selected_serial'}))
    def test_existing_fallback_still_listed(self):
        raw=submission();ident=feedback.save(raw,'application/json');r=vault.inspect_reports()[0];p=self.root/'Vault'/ident/r['archive'];_,_,files=vault.payload(raw,'application/json',ident,r['received_utc']);p.unlink();vault_zip.create(p,files,FALLBACK)
        ip=p.parent/'index.json';idx=json.loads(ip.read_bytes());idx.update(encryption='AES-256',password_source={'method':'fallback'},bytes=p.stat().st_size,sha256=vault.file_digest(p));ip.write_bytes(vault.json_bytes(idx))
        self.assertTrue(vault.inspect_reports()[0]['verified']);self.assertEqual(vault.inspect_reports()[0]['password_source'],{'method':'fallback'});vault_zip.verify(p,files,FALLBACK)
    def test_old_fallback_never_used_for_new_reports(self):
        p=self.root/'.vault/settings.json';r=vault.settings();r['fallback']=FALLBACK;p.write_bytes(vault.json_bytes(r))
        with self.assertRaises(ValueError):feedback.save(submission(email=''),'application/json')
    def test_portal_verifier(self):
        r=vault.settings();self.assertTrue(vault.authenticate(PORTAL,r));self.assertFalse(vault.authenticate(FALLBACK,r));self.assertNotIn(PORTAL,(self.root/'.vault/settings.json').read_text());self.assertEqual((self.root/'.vault/settings.json').stat().st_mode&0o777,0o600)
    def test_no_overwrite_settings(self):
        with self.assertRaises(OSError):vault.setup(PORTAL)
    def test_mouse_priority(self):
        a=attachment([device('KEYBOARD',678,KEY),device('MOUSE',170,MOUSE)])
        self.assertEqual(vault.select(submission(a),'application/json',a),(MOUSE,{'method':'device_serial','category':'MOUSE','product_id':170}))
    def test_selected_keyboard(self):
        a=attachment([device('KEYBOARD',678,KEY),device('MOUSE',170,MOUSE)])
        self.assertEqual(vault.select(submission(a,KEY),'application/json',a)[0],KEY)
    def test_keyboard_only(self):
        a=attachment([device('KEYBOARD',678,KEY)]);self.assertEqual(vault.select(submission(a),'application/json',a)[0],KEY)
    def test_ambiguous_mouse(self):
        a=attachment([device('MOUSE',170,MOUSE),device('MOUSE',171,KEY)]);self.assertEqual(vault.select(submission(a),'application/json',a)[0],EMAIL.lower())
    def test_invalid_or_non_razer(self):
        a=attachment([device('MOUSE',170,'000000000000000'),{'category':'MOUSE','productId':170,'serialNumber':MOUSE,'productName':{'en':'Other mouse'}}]);self.assertEqual(vault.device_records(a),[])
    def test_no_attachment_email_zip(self):
        raw=submission();ident=feedback.save(raw,'application/json');r=vault.inspect_reports()[0];self.assertEqual(r['password_source'],{'method':'email'});self.assertFalse(r['attachment_present']);self.assertTrue(r['verified']);p=self.root/'Vault'/ident/r['archive'];self.assertNotIn('diagnostics.zip',zipfile.ZipFile(p).namelist())
        _,_,files=vault.payload(raw,'application/json',ident,r['received_utc']);vault_zip.verify(p,files,EMAIL.lower())
        with self.assertRaises(OSError):vault_zip.verify(p,files,FALLBACK)
        self.assertNotIn(EMAIL.lower(),(p.parent/'index.json').read_text().lower())
        with self.assertRaises(OSError):vault_zip.verify(p,files,EMAIL)
        self.assertEqual(files['submission.json'],raw)
    def test_actual_roundtrip(self):
        a=attachment([device('MOUSE',170,MOUSE)]);raw=submission(a);ident=feedback.save(raw,'application/json');r=vault.inspect_reports()[0];p=self.root/'Vault'/ident/r['archive'];_,_,files=vault.payload(raw,'application/json',ident,r['received_utc']);vault_zip.verify(p,files,MOUSE)
        with self.assertRaises(OSError):vault_zip.verify(p,files,FALLBACK)
        self.assertNotIn(MOUSE,(p.parent/'index.json').read_text());self.assertNotIn(MOUSE,p.name);self.assertFalse((self.root/'Feedback').exists());self.assertEqual(set(x.name for x in p.parent.iterdir()),{'index.json',p.name})
    def test_tampering(self):
        ident=feedback.save(submission(),'application/json');r=vault.inspect_reports()[0];p=self.root/'Vault'/ident/r['archive'];p.write_bytes(b'x'*r['bytes']);self.assertFalse(vault.inspect_reports()[0]['verified'])
    def test_quota(self):
        with patch.object(feedback,'MAX_STORE',1):
            with self.assertRaises(feedback.StorageLimit):feedback.save(submission(),'application/json')
    def test_no_config_fail_closed(self):
        (self.root/'.vault/settings.json').unlink()
        with self.assertRaises(OSError):feedback.save(submission(),'application/json')
        self.assertFalse((self.root/'Feedback').exists())
    def test_failed_encryption_no_plaintext(self):
        with patch.object(vault_zip,'create',side_effect=OSError('test')):
            with self.assertRaises(OSError):feedback.save(submission(),'application/json')
        self.assertEqual(list((self.root/'Vault').iterdir()),[]);self.assertFalse((self.root/'Feedback').exists())
    def test_duplicate_source(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter('ignore');z.writestr('localStorage.json','{}');z.writestr('localStorage.json','{}')
        self.assertEqual(vault.device_records(b.getvalue()),[])
    def test_bounded_source(self):
        a=attachment([device('MOUSE',170,MOUSE)])
        with patch.object(vault,'MAX_STORAGE_JSON',1):self.assertEqual(vault.device_records(a),[])
    def test_numbering_preserves_archives(self):
        raw=submission()
        with vault.locked():
            vault.publish(raw,'application/json','a'*32,'2026-12-09T07:12:11.675963+00:00')
            vault.publish(raw,'application/json','b'*32,'2026-12-07T09:59:51.540340+00:00')
        original={r['id']:r for r in vault.inspect_reports()}
        rows=vault_reports.numbered_reports()
        self.assertEqual([r['id'] for r in rows],['b'*32,'a'*32])
        for i,r in enumerate(rows,1):
            self.assertEqual(r['download_name'],'Feedback_'+str(i)+'_'+original[r['id']]['archive'][9:])
            self.assertEqual(r['number'],i)
        self.assertEqual({r['id']:r for r in vault.inspect_reports()},original)
        self.assertEqual(vault_reports.numbered_reports(),rows)
        self.assertEqual((self.root/'.vault/report-numbers.json').stat().st_mode&0o777,0o600)
        with vault.locked():vault.publish(raw,'application/json','c'*32,'2026-12-01T00:00:00+00:00')
        self.assertEqual({r['id']:r['number'] for r in vault_reports.numbered_reports()},{'b'*32:1,'a'*32:2,'c'*32:3})
    def test_numbering_does_not_reuse_removed_number(self):
        import shutil
        first=feedback.save(submission(),'application/json');self.assertEqual(vault_reports.numbered_reports()[0]['number'],1)
        shutil.rmtree(self.root/'Vault'/first)
        second=feedback.save(submission(),'application/json');r=vault_reports.numbered_reports()[0]
        self.assertEqual(r['id'],second);self.assertEqual(r['number'],2)
    def test_display_utc_date(self):
        self.assertEqual(vault_reports.display_date('2026-12-09T07:12:11.675963+00:00'),'12/09/26 07:12:11 UTC')
        self.assertEqual(vault_reports.display_date('2026-12-09T02:12:11-05:00'),'12/09/26 07:12:11 UTC')
        with self.assertRaises(ValueError):vault_reports.display_date('2026-12-09T07:12:11')
    def test_multipart(self):
        raw=b'--abc\r\nContent-Disposition: form-data; name="title"\r\n\r\nTest\r\n--abc\r\nContent-Disposition: form-data; name="description"\r\n\r\nSynthetic\r\n--abc\r\nContent-Disposition: form-data; name="extra_data"\r\n\r\nTest.User@example.invalid\r\n--abc--\r\n';ident=feedback.save(raw,'multipart/form-data; boundary=abc');r=vault.inspect_reports()[0];self.assertIn('submission.multipart',zipfile.ZipFile(self.root/'Vault'/ident/r['archive']).namelist())
def guide_fixture():
    """One empty page with a calculated cross-reference table."""
    raw=b'%PDF-1.4\n'
    offsets=[]
    for item in (b'<< /Type /Catalog /Pages 2 0 R >>',b'<< /Type /Pages /Count 1 /Kids [3 0 R] >>',
                 b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources << >> >>'):
        offsets.append(len(raw))
        raw+=str(len(offsets)).encode()+b' 0 obj\n'+item+b'\nendobj\n'
    xref=len(raw)
    raw+=b'xref\n0 4\n0000000000 65535 f \n'
    for n in offsets:raw+=f'{n:010d} 00000 n \n'.encode()
    return raw+b'trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n'+str(xref).encode()+b'\n%%EOF\n'



class PortalTests(unittest.TestCase):
    def test_lan_root_and_vault(self):
        self._lan_root_and_vault('127.0.0.1')

    def test_lan_production_listener(self):
        self._lan_root_and_vault('0.0.0.0')

    def test_lan_mapped_addresses(self):
        for address in ('10.0.0.92','172.16.9.8','192.168.1.101'):
            self.assertEqual(dashboard_http.lan_client('::ffff:'+address),address)
        self.assertEqual(dashboard_http.lan_client('::ffff:a00:5c'),'10.0.0.92')
        for address in ('::ffff:127.0.0.1','::ffff:203.0.113.44','::ffff:10.0.0.92%2','::1',
                        '::10.0.0.92','64:ff9b::a00:5c','fd00::10:1','169.254.1.1','invalid'):
            with self.subTest(address=address),self.assertRaises(ValueError):
                dashboard_http.lan_client(address)

    def _lan_root_and_vault(self,bind):
        from contextlib import closing
        import data_farm
        active=patch.object(data_farm,'ACTIVE',True)
        active.start()
        self.addCleanup(active.stop)
        class Local(hosting.HTTP):
            peer=None
            def finish_request(self,request,addr):
                if addr[0] not in ('127.0.0.1','::ffff:127.0.0.1'):return
                # Keep the production listener's address format, replacing loopback with a LAN peer.
                client=self.peer or addr[0].replace('127.0.0.1','10.8.0.92')
                super().finish_request(request,(client,*addr[1:]))
        ip='10.8.0.14'
        with patch.dict(os.environ,{'MIRROR_LAN_IP':ip}),Local((bind,0)) as srv:
            t=threading.Thread(target=srv.serve_forever,daemon=True)
            t.start()
            def visit(path='/',body=None,method='GET',**headers):
                h={'Host':ip}
                if body is not None:h.update({'Origin':'http://'+ip,'Content-Type':'application/x-www-form-urlencoded'})
                with closing(http.client.HTTPConnection('127.0.0.1',srv.server_port,timeout=5)) as c:
                    c.request('POST' if body is not None else method,path,body,h|headers)
                    r=c.getresponse()
                    return r.status,dict(r.getheaders()),r.read()
            try:
                login='/data-farm-login'
                listing='/data-farm/vault/reports.json'
                body='password='+PORTAL
                for method in ('GET','HEAD'):
                    code,headers,page=visit(method=method)
                    self.assertEqual((code,headers.get('Location')),(200,None))
                    self.assertEqual(bool(page),method=='GET')
                    if method=='GET':
                        self.assertEqual(page.count(b'>Consider upgrading to HTTPS</a>'),1)
                        self.assertIn(b'<div id="lanChoice" hidden>',page)
                        self.assertIn(b'id="acceptLAN"',page)
                        self.assertNotIn(b'>Use HTTPS</a>',page)
                self.assertEqual(visit(Host=ip+':80')[0],200)
                self.assertEqual(visit('/data-farm.js')[0],200)
                self.assertEqual(visit(listing)[0],401)
                self.assertEqual(visit(login,body)[0],403)
                body+='&lan=accept'
                self.assertEqual(visit(login,body,Origin='http://other.invalid')[0],403)
                rc,h,_=visit(login,body)
                self.assertEqual(rc,204)
                token=h['Set-Cookie'].split(';')[0]
                self.assertTrue(token.startswith('razer_lan_session='))
                self.assertIn('HttpOnly',h['Set-Cookie'])
                self.assertEqual(self.req('GET',listing,Cookie=token)[0],401)
                self.assertEqual(visit(listing,Cookie=self.login()[1]['Set-Cookie'].split(';')[0])[0],401)
                self.assertEqual(visit('/data-farm-active','',Cookie=token)[0],204)
                response=visit('/data-farm-settings.json',Cookie=token)
                self.assertEqual(response[0],200)
                self.assertEqual(json.loads(response[2])['address'],ip)
                from tools import device_guides as guides
                path='/master-guides/Abyssus2014/Abyssus2014OMG-ENG.pdf'
                with patch.object(guides,'STORE',Path(self.temp.name)/'guides.db'), \
                     patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass',MIRROR_MIN_FREE_BYTES='0'), \
                     patch.object(guides,'fetch',return_value=guide_fixture()) as fetch:
                    self.assertEqual(visit(path)[0],401)
                    self.assertEqual(visit(path,Cookie=token,method='HEAD')[0],404)
                    fetch.assert_not_called()
                    code,headers,pdf=visit(path,Cookie=token,Referer='http://'+ip+'/')
                    self.assertEqual((code,headers.get('Location'),pdf),(200,None,guide_fixture()))
                    self.assertIn('Abyssus2014OMG-ENG.pdf',headers['Content-Disposition'])
                    with patch.dict(os.environ,MIRROR_RECOVERY_MODE='offline'):
                        self.assertEqual(visit(path,Cookie=token,method='HEAD')[::2],(200,b''))
                        self.assertEqual(visit(path,Cookie=token)[::2],(200,pdf))
                        self.assertEqual(visit('/data-farm/guides/0042.pdf',Cookie=token)[2],pdf)
                    fetch.assert_called_once_with(path)
                self.assertIn(b'data-access="signed"',visit(Cookie=token)[2])
                reports=json.loads(visit(listing,Cookie=token)[2])['reports']
                download='/data-farm/vault/download/'+reports[0]['id']
                self.assertEqual(visit(download)[0],403)
                self.assertTrue(visit(download,Cookie=token)[2].startswith(b'PK'))
                self.assertEqual(visit(**{'X-Forwarded-For':ip})[0],403)
                self.assertEqual(visit(Host='10.8.0.11')[0],403)
                for srv.peer in ('10.8.0.92','::ffff:10.8.0.92'):
                    self.assertEqual(visit(listing,Cookie=token)[0],200)
                srv.peer='10.8.0.19'
                self.assertEqual(visit(listing,Cookie=token)[0],401)
                for srv.peer in ('203.0.113.44','::ffff:203.0.113.44','::1'):
                    code,headers,_=visit()
                    self.assertEqual((code,headers.get('Location')),(403,None))
                srv.peer=Local.peer
                self.assertEqual(visit('/data-farm-logout','',Cookie=token)[0],204)
                self.assertEqual(visit(listing,Cookie=token)[0],401)
            finally:
                srv.shutdown()
                t.join()

    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.root=Path(cls.tmp.name)
        import external_tls
        external_tls.issue(cls.root/'ca',cls.root/'tls')
        cls.ctx=home_tls.tls_context(cls.root/'ca',cls.root/'tls'/'vault');cls.clientctx=ssl.create_default_context(cafile=str(cls.root/'ca'/'ca.crt'))
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.env=patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':self.temp.name,'MIRROR_VAULT_REQUIRED':'1'});self.env.start();self.guard=patch.object(feedback,'MIN_FREE',0);self.guard.start();vault.setup(PORTAL);self.ident=feedback.save(submission(),'application/json');
        manager=external_tls.ExternalTLS(self.root/'tls')
        manager.reload_home()
        self.srv=hosting.TLS(('127.0.0.1',0),manager)
        self.srv.auth=dashboard_http.Auth(vault.settings())
        self.t=threading.Thread(target=self.srv.serve_forever,daemon=True);self.t.start()
    def tearDown(self):self.srv.shutdown();self.srv.server_close();self.t.join();self.guard.stop();self.env.stop();self.temp.cleanup()
    def req(self,method,path,body=None,**headers):
        from tools.verify_tls import DirectHTTPS; c=DirectHTTPS(dashboard_http.PORTAL_NAME,'127.0.0.1',self.clientctx,port=self.srv.server_port);c.request(method,path,body,{'Host':'razer.home.arpa',**headers});r=c.getresponse();out=(r.status,dict(r.getheaders()),r.read());c.close();return out
    def login(self,password=PORTAL):return self.req('POST','/data-farm-login','password='+password,Origin='https://razer.home.arpa',**{'Content-Type':'application/x-www-form-urlencoded'})
    def test_storage_and_resolvers_require_dashboard_session(self):
        from tools import storage_panel as storage, resolvers, device_guides as guides
        import acquisition, recovery
        cookie=self.login()[1]['Set-Cookie'].split(';')[0]
        root=Path(self.temp.name)
        (root/'.acquisition.lock').touch()
        (root/'maintenance_status.json').write_text('{"state":"idle"}')
        def post(target,obj,token=cookie,origin='https://razer.home.arpa'):
            return self.req('POST','/data-farm-'+target,json.dumps(obj),Cookie=token,Origin=origin,
                            **{'Content-Type':'application/json'})[0]
        with patch.dict(os.environ,MIRROR_CONTROL_DIR=str(root)),patch.object(guides,'STORE',root/'guides.sqlite3'), \
                patch.object(storage.archive,'BASE',root/'archive'),patch.object(recovery,'ROOT',root),patch.object(acquisition,'ROOT',root):
            route='/data-farm-storage.json'
            raw=guide_fixture()
            guides.store(guides.PATHS['0042'],raw)
            guides.store(guides.PATHS['003C'],raw)
            self.assertEqual(self.req('GET',route)[0],401)
            def groups():
                status,_,body=self.req('GET',route,Cookie=cookie)
                self.assertEqual(status,200)
                return json.loads(body)['groups']
            first=groups()
            self.assertEqual(len(first),2)
            self.assertEqual(first[0]['size'],0)
            remove={'token':first[0]['token'],'confirm':True}
            self.assertEqual(post('storage',remove,''),401)
            self.assertEqual(post('storage',remove,origin='https://invalid.example'),403)
            self.assertEqual(post('storage',dict(remove,confirm=False)),400)
            self.assertEqual(post('storage',dict(remove,path='/data')),400)
            self.assertEqual(post('storage',remove),200)
            self.assertEqual(post('storage',remove),409)
            self.assertEqual(groups()[0]['size'],len(raw))
            self.assertEqual(post('storage',dict(remove,token=groups()[0]['token'])),200)
            self.assertEqual(groups(),[])
            self.assertEqual(guides.inventory(True)[1]['objects'],0)
            path='/manuals/NotInCatalog.PDF'
            with patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass',MIRROR_MIN_FREE_BYTES='0'), \
                    patch.object(guides,'fetch',return_value=raw) as fetch:
                for attempt in range(2):
                    self.assertEqual(guides._obtain(path),raw)
                    self.assertEqual(guides._obtain(path),raw)
                    self.assertEqual(fetch.call_count,attempt+1)
                    saved,=groups()
                    self.assertEqual(saved['title'],'NotInCatalog.PDF')
                    self.assertEqual(post('storage',dict(remove,token=saved['token'])),200)
                    self.assertEqual(groups(),[])
                def receive(path,out,limit,*,folder):
                    import hashlib
                    out.write(b'example')
                    return hashlib.sha256(b'example').hexdigest(),7
                with patch.object(guides.files,'receive',side_effect=receive):
                    guides.files.store('/other/Setup.zip')
                saved,=groups()
                self.assertEqual((saved['kind'],saved['size']),('download',7))
                self.assertEqual(post('storage',dict(remove,token=saved['token'])),200)
                self.assertEqual(groups(),[])
            body={'servers':'9.9.9.9:9953'}
            self.assertEqual(post('resolvers',body,''),401)
            self.assertEqual(post('resolvers',body,origin='https://invalid.example'),403)
            with patch.object(resolvers,'lookup',return_value=['1.1.1.1']) as probe:
                self.assertEqual(post('resolvers',body),200)
                self.assertEqual([c.args[0] for c in probe.call_args_list],
                                 ['axon-api.razer.com','dl.razerzone.com','dl.razer.com','apps.razer.com'])
            with patch.object(resolvers,'lookup',side_effect=TimeoutError()):
                self.assertEqual(post('resolvers',{'servers':'10.0.0.96'}),422)
            self.assertEqual(post('resolvers',{'servers':'::1'}),400)
            self.assertEqual(resolvers.read(),(('9.9.9.9',9953),))
            self.assertEqual(post('resolvers',{'servers':''}),200)
            self.assertFalse(resolvers.read())

    def test_wire_chain_and_actual_short_leaf_renewal(self):
        from validation.certificates import assert_wire_chain
        import external_tls
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);ca=root/'ca';tls=root/'tls';dest=tls/'vault';external_tls.issue(ca,tls)
            original=certificates.openssl
            def short_issue(*args,**kwargs):
                return original(*('1' if x=='365' else x for x in args),**kwargs)
            with patch.object(certificates,'openssl',side_effect=short_issue):home_tls.tls_context(ca,dest)
            self.srv.tls=external_tls.ExternalTLS(tls)
            self.srv.tls.reload_home()
            leaf,key=dest/'portal-fixed.crt',dest/'portal-fixed.key'
            paths=(ca/'ca.crt',ca/'ca.key',tls/'ca.crt',tls/'server.crt',tls/'server.key',leaf,key)
            before=[x.read_bytes() for x in paths]
            assert_wire_chain(self,self.srv.server_port,dashboard_http.PORTAL_NAME,leaf,ca/'ca.crt')
            self.assertEqual(before,[x.read_bytes() for x in paths])
            # Same context swap as the existing 60-second portal refresh loop.
            home_tls.tls_context(ca,dest)
            self.srv.tls=external_tls.ExternalTLS(tls)
            self.srv.tls.reload_home()
            after=[x.read_bytes() for x in paths]
            self.assertEqual(before[:5],after[:5]);self.assertNotEqual(before[5],after[5]);self.assertNotEqual(before[6],after[6])
            assert_wire_chain(self,self.srv.server_port,dashboard_http.PORTAL_NAME,leaf,ca/'ca.crt')
            home_tls.tls_context(ca,dest)
            self.srv.tls=external_tls.ExternalTLS(tls)
            self.srv.tls.reload_home()
            self.assertEqual(after,[x.read_bytes() for x in paths])
            assert_wire_chain(self,self.srv.server_port,dashboard_http.PORTAL_NAME,leaf,ca/'ca.crt')
            self.assertEqual(set(x.name for x in dest.iterdir()),{'portal-fixed.crt','portal-fixed.key'})
    def test_retired_portal_routes_never_issue_a_cookie_or_serve_reports(self):
        for cookie in ('', self.login()[1]['Set-Cookie'].split(';')[0]):
            for path in ('/feedback/','/feedback/reports.json','/feedback/download/'+self.ident):
                code,headers,body=self.req('GET',path,Cookie=cookie)
                self.assertEqual((code,body),(404,b''))
                self.assertNotIn('Location',headers)
                self.assertNotIn('Set-Cookie',headers)
            for path in ('/feedback/login','/feedback/logout'):
                code,headers,_=self.req('POST',path,b'',Cookie=cookie,Origin='https://razer.home.arpa')
                self.assertEqual(code,404)
                self.assertNotIn('Set-Cookie',headers)
    def test_active_session_and_single_confirmed_report_deletion(self):
        token=self.login()[1]['Set-Cookie'].split(';')[0]
        origin='https://razer.home.arpa'
        code,headers,_=self.req('POST','/data-farm-active',b'',Origin=origin,Cookie=token)
        self.assertEqual(code,204)
        self.assertTrue(headers['Set-Cookie'].startswith(token+';'))
        self.assertEqual(self.req('GET','/data-farm-day-2026-12-20.json')[0],401)
        second=feedback.save(submission(),'application/json')
        good=vault.read_index(vault.store()/second)
        path='/data-farm/vault/delete'
        headers={'Origin':origin,'Content-Type':'application/json'}
        body=json.dumps({'confirm':self.ident})
        self.assertEqual(self.req('POST',path,body,**headers)[0],401)
        self.assertEqual(self.req('POST',path,body,Cookie=token,**{**headers,'Origin':'https://other.invalid'})[0],403)
        self.assertEqual(self.req('POST',path,'{"confirm":"../"}',Cookie=token,**headers)[0],400)
        self.assertEqual(self.req('POST',path,body,Cookie=token,**headers)[0],204)
        self.assertFalse((vault.store()/self.ident).exists())
        self.assertEqual(self.req('POST',path,body,Cookie=token,**headers)[0],404)
        self.assertEqual(vault.read_index(vault.store()/second),good)

    def test_signed_dashboard_opens_encrypted_vault_and_signs_out_everywhere(self):
        form={'Origin':'https://razer.home.arpa','Content-Type':'application/x-www-form-urlencoded'}
        path='/data-farm/vault/download/'+self.ident
        reports='/data-farm/vault/reports.json'
        code,headers,body=self.req('GET','/')
        self.assertEqual(code,200)
        self.assertIn(b'data-access="locked"',body)
        self.assertNotIn(self.ident.encode(),body)
        for url in (reports,'/data-farm.json','/data-farm-2026-12.json','/data-farm-backup.jsonl','/data-farm-previous.jsonl'):
            self.assertEqual(self.req('GET',url)[0],401)
        self.assertEqual(self.req('POST','/data-farm-login','password='+PORTAL,**{**form,'Origin':'https://other.invalid'})[0],403)
        status,headers,_=self.req('POST','/data-farm-login','password='+PORTAL,**form)
        self.assertEqual(status,204)
        token=headers['Set-Cookie']
        self.assertTrue(token.startswith('__Host-'))
        self.assertIn('Path=/; Secure; HttpOnly; SameSite=Strict',token)
        self.assertNotIn('Domain=',token)
        c=token.split(';')[0]
        self.assertIn(b'data-access="signed"',self.req('GET','/',Cookie=c)[2])
        status,headers,body=self.req('GET',reports,Cookie=c)
        self.assertEqual(status,200)
        self.assertEqual(headers['Cache-Control'],'no-store')
        record=json.loads(body)['reports'][0]
        self.assertEqual(record['id'],self.ident)
        self.assertIn('Email address',record['unlock'])
        self.assertNotIn(PORTAL.encode(),body)
        self.assertNotIn(EMAIL.lower().encode(),body.lower())
        before=vault.inspect_reports()[0]
        code,headers,body=self.req('GET',path,Cookie=c)
        self.assertEqual(code,200)
        self.assertEqual(hashlib.sha256(body).hexdigest(),before['sha256'])
        self.assertEqual(self.req('POST','/data-farm-logout',b'',Cookie=c,Origin=form['Origin'])[0],204)
        self.assertEqual(self.req('GET',reports,Cookie=c)[0],401)
        self.assertEqual(self.req('GET',path,Cookie=c)[0],403)
        self.assertEqual(self.req('GET','/data-farm.json',Cookie=c)[0],401)
        new=self.login()[1]['Set-Cookie'].split(';')[0]
        self.assertIn(b'data-access="signed"',self.req('GET','/',Cookie=new)[2])
        vault.reset_password('Another-password-02')
        self.assertEqual(self.req('GET',reports,Cookie=new)[0],401)
        self.assertEqual(self.req('GET',path,Cookie=new)[0],403)
        self.assertEqual(self.login()[0],403)
        self.assertEqual(self.login('Another-password-02')[0],204)
        self.assertEqual(before,vault.inspect_reports()[0])
    def test_shared_layout_is_bounded_and_has_no_private_content(self):
        import data_farm,farm_layout
        with patch.object(data_farm,'BASE',Path(self.temp.name)/'stats'):
            data_farm.BASE.mkdir()
            origin='https://razer.home.arpa'
            layout={'units':'MB','panels':[[n,0,0,0] for n in reversed(range(9))]}
            layout['panels'][1]=[7,8,2,341]
            def save(value,cookie='',site=origin):
                return self.req('POST','/data-farm-layout',json.dumps(value),Cookie=cookie,Origin=site,
                                **{'Content-Type':'application/json'})[0]
            self.assertEqual(save(layout),401)
            c=self.login()[1]['Set-Cookie'].split(';')[0]
            self.assertEqual(save(layout,c,'https://elsewhere.invalid'),403)
            self.assertEqual(save(layout,c),200)
            self.assertEqual(farm_layout.saved(),layout)
            layout['panels'][1]=[7,8,2,341,5]
            self.assertEqual(save(layout,c),200)
            layout['panels'][1].append(392)
            self.assertEqual(save(layout,c),200)
            self.assertEqual(farm_layout.saved(),layout)
            for col,top in ((0,392),(6,392),(5,-1),(5,50001),(5,True),(5,'12')):
                invalid=[r.copy() for r in layout['panels']]
                invalid[1][4:]=[col,top]
                self.assertEqual(save(dict(layout,panels=invalid),c),400)
                self.assertEqual(farm_layout.saved(),layout)
            for bad in (dict(layout,units='bad'),dict(layout,panels=layout['panels'][:2]),
                        dict(layout,panels=[[0,0,0,0]]*9),dict(layout,extra=1),
                        dict(layout,panels=[[8,13,2,500]]+layout['panels'][1:])):
                self.assertEqual(save(bad,c),400)
                self.assertEqual(farm_layout.saved(),layout)
            raw=json.dumps(layout,separators=(',',':')).encode()
            for headers in ({},{'Cookie':self.login()[1]['Set-Cookie'].split(';')[0]}):
                html=self.req('GET','/',**headers)[2]
                self.assertIn(raw,html)
                self.assertNotIn(self.ident.encode(),html)
            with data_farm._db() as db:
                db.execute('UPDATE layout SET body=?',('{"units":"untrusted"}',))
            data_farm.disconnect()
            self.assertIsNone(farm_layout.saved())
            self.assertNotIn(b'untrusted',self.req('GET','/')[2])

    def test_dashboard_icons(self):
        from tools import device_icons
        for path,(kind,payload) in device_icons.ASSETS.items():
            code,headers,body=self.req('GET',path)
            self.assertEqual((code,headers['Content-Type']),(200,kind))
            self.assertTrue(body==payload)
            self.assertEqual(headers['Cross-Origin-Resource-Policy'],'same-origin')
            self.assertEqual(self.req('GET',path,Host='example.invalid')[0],400)
            code,headers,body=self.req('HEAD',path)
            self.assertEqual((code,len(body),int(headers['Content-Length'])),(200,0,len(payload)))
        self.assertEqual(device_icons.ASSETS['/fav.ico'],device_icons.ASSETS['/favicon.ico'])

    def test_catalog_bundle_without_observations(self):
        import usage, acquisition as a
        from tools import device_inventory as inv, device_resources as dr
        path='/data-farm-catalog.zip'
        root=Path(self.temp.name)
        with patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(root)}), patch.multiple(
                a,COMPONENT_FILES=root/'c.txt',RECOVERY_FILES=root/'r.txt',PACKAGE_INDEX=root/'p.json'):
            for method in ('GET','HEAD'):
                self.assertEqual(self.req(method,path)[0],401)
            cookie=self.login()[1]['Set-Cookie'].split(';')[0]
            self.assertEqual(self.req('GET',path+'?pid=170',Cookie=cookie)[0],404)
            self.assertEqual(self.req('GET',path,Cookie=cookie,**{'Sec-Fetch-Site':'cross-site'})[0],403)
            self.assertEqual(self.req('HEAD',path,Cookie=cookie)[0],200)
            code,headers,body=self.req('GET',path,Cookie=cookie)
            self.assertEqual(code,200)
            self.assertEqual(headers['Cache-Control'],'no-store')
            with zipfile.ZipFile(io.BytesIO(body)) as z:
                self.assertEqual(z.namelist(),['RazerComponents.txt','resource_recovery_urls.txt','Server-observed models.txt','Device_Details_Profile.txt'])
                self.assertEqual(z.read(dr.PROFILE_FILE).decode(),'No Profile and Hardware Readings was loaded')
                self.assertEqual(z.getinfo(dr.PROFILE_FILE).compress_type, zipfile.ZIP_STORED)
                report=z.read('Server-observed models.txt').decode()
                comp,rec=(z.read(n).decode('utf-8').splitlines() for n in z.namelist()[:2])
            urls=[line.split(a.INSTALL_DELIMITER)[0] for line in comp]
            self.assertEqual(urls,sorted(set(urls)))
            self.assertEqual(rec,sorted(set(rec)))
            files=inv.snapshot()['files'].values()
            manifests={u for f in files if f['kind']=='manifest' for u in f['urls']}
            binaries={u for f in files if f['kind']=='manufacturer' and not f.get('role_review')
                      for u in f['urls'] if dr._classify(u)=='component'}
            self.assertEqual(len(manifests),300)
            self.assertTrue(manifests<=set(rec))
            self.assertTrue(binaries<=set(urls))
            self.assertGreaterEqual(len(binaries),180)
            self.assertTrue(all(u in binaries or dr.manifest_model(u) for u in urls))
            self.assertFalse((root/usage.DB).exists())
            for name in ('c.txt','r.txt','p.json'):
                self.assertFalse((root/name).exists())
            (root/usage.DB).write_bytes(b'unavailable')
            self.assertEqual(self.req('GET',path,Cookie=cookie)[0],200)

    def test_device_resource_bundle(self):
        import usage, acquisition as a
        from tools import device_resources as dr
        from contextlib import closing
        self.enterContext(patch.object(dr,'_now',return_value=dr.datetime(2026,12,27,tzinfo=dr.timezone.utc)))
        path='/data-farm-resources.zip'
        root=Path(self.temp.name)
        components=root/'RazerComponents.txt'
        recovery=root/'resource_recovery_urls.txt'
        index=root/'package_integrity.json'
        with patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(root)}), \
                patch.multiple(a,COMPONENT_FILES=components,RECOVERY_FILES=recovery,PACKAGE_INDEX=index):
            for method in ('GET','HEAD'):
                self.assertEqual(self.req(method,path)[0],401)
            cookie=self.login()[1]['Set-Cookie'].split(';')[0]
            def request(method='GET',target=path,**headers):
                return self.req(method,target,Cookie=cookie,**headers)
            self.assertEqual(request()[0],404)
            self.assertFalse((root/usage.DB).exists())
            self.assertEqual(request(target=path+'?pid=170')[0],404)
            self.assertEqual(request(Host='example.invalid')[0],400)
            self.assertEqual(request(**{'Sec-Fetch-Site':'cross-site'})[0],403)
            self.assertNotEqual(request('POST')[0],200)
            self.assertEqual(json.loads(request(target='/data-farm-devices.json')[2])['server_models'],{})
            driver='https://app-assets.razer.com/files/synapse/devices/170/1.0.0.0/PID00aaDrv_v0.1.1.0.exe'
            manifest='https://apps.razer.com/synapse/products/153/mw/manifest.json'
            light='https://apps.razer.com/synapse/products/153/mw/lighting-manifests/DeviceManifest_153_0.json'
            page='https://apps.razer.com/synapse/dashboard/index.html'
            for num,day in [(153,'2026-12-24'),(170,'2026-12-26'),(678,'2026-12-23')]:
                url=f'https://apps.razer.com/synapse/products/{num}/ui/manifest.json'
                self.assertTrue(usage.record(dict(source=url,bytes=20,sha256='a'*64),root,day))
            with closing(usage.connection(root)) as db,db:
                for source,day in [(manifest,'2026-12-25'),(light,'2026-12-24'),
                                   ('https://apps.razer.com/synapse/products/769/mw/installer-manifest.json','2026-12-22'),
                                   ('https://apps.razer.com/synapse/products/198/ui/manifest.json?serial=private','2026-12-22'),
                                   ('https://apps.razer.com/synapse/products/204/ui/manifest.json','invalid'),
                                   ('https://apps.razer.com/synapse/products/170/mw/lighting-manifests/DeviceManifest_200_0.json','2026-12-25')]:
                    db.execute('INSERT INTO pending VALUES(?,?)',(source,day))
            data=json.loads(request(target='/data-farm-devices.json')[2])
            self.assertEqual(set(data['server_models']),{'0099','00AA','02A6','0301'})
            self.assertEqual(data['server_models']['0099'],dict(served='2026-12-24',pending='2026-12-25'))
            self.assertEqual(data['model_counts']['0099'],dict(served=1,pending=2))
            self.assertEqual(data['server_models']['0301'],dict(pending='2026-12-22'))
            naga=data['files']['e3a8cb0895aabcb22b6065bc161224ed0be8c7a77424419294a1c2cee14e2124']['directory']
            self.assertEqual(sum(naga['selected'].values()),24)
            self.assertEqual(naga.get('repeated',0),0)
            self.assertEqual(sum(bool(f.get('directory',{}).get('repeated')) for f in data['files'].values()),28)
            rows=data['devices']['00AA']['matches']
            refs=[s for m in rows for s in m['companions']]
            self.assertEqual({(s['path'],s.get('origin')) for s in refs if not s['listed']},
                             {('mshidkmdf.sys','Windows component')})
            self.assertFalse(any('origin' in s for s in refs if s['listed']))
            self.assertEqual(data['devices']['0099']['name'],'Basilisk V3')
            self.assertNotIn('00AB',data['server_models'])
            desc=a.report_label(driver)+' - Manifest resource version 1.0.0.0 - Requested'
            components.write_text(driver+a.INSTALL_DELIMITER+desc+'\n'+a.OBSERVED_LIGHTING_170+a.INSTALL_DELIMITER+'private-note\n')
            extra='https://apps.razer.com/synapse/products/170/mw/manifests/manifest-2.8.3.json'
            other=extra.replace('/170/','/180/')
            index.write_text(json.dumps({u:dict(bytes=20,source=u,sha256='a'*64) for u in (extra,other)}))
            recovery.write_text('\n'.join([page,page,driver,manifest,driver+'?token=private',
                'file:///etc/passwd','https://example.invalid/not-a-resource',
                page+'?password=private','https://user:private@apps.razer.com/synapse/dashboard/index.html',
                'https://apps.razer.com/synapse/dashboard/account/private.json',light.replace('_153_', '_170_')]))
            original=[f.read_bytes() for f in (components,recovery,index)]
            with patch.object(a,'capture_url',side_effect=AssertionError),patch.object(a,'load_resource_queues',side_effect=AssertionError):
                code,h,body=request()
            self.assertEqual(code,200)
            self.assertEqual(h['Cache-Control'],'no-store')
            self.assertEqual(h['Content-Type'],'application/zip')
            self.assertEqual(h['Content-Disposition'],'attachment; filename="Razer-TXT-Resources.zip"')
            self.assertEqual(int(h['Content-Length']),len(body))
            with zipfile.ZipFile(io.BytesIO(body)) as z:
                self.assertEqual(z.namelist(),['RazerComponents.txt','resource_recovery_urls.txt','Server-observed models.txt','Device_Details_Profile.txt'])
                self.assertEqual(z.read(dr.PROFILE_FILE).decode(),'No Profile and Hardware Readings was loaded')
                self.assertEqual(z.getinfo(dr.PROFILE_FILE).compress_type, zipfile.ZIP_STORED)
                report=z.read('Server-observed models.txt').decode()
                self.assertIsNone(z.testzip())
                comp,rec=(z.read(n).decode('utf-8').splitlines() for n in z.namelist()[:2])
            for term in ('4 models','Basilisk V3 Pro','Huntsman V3 Pro','Philips Hue','0x00AA','Receiver INF entries (7)',
                         'BLE INF entries (3)','CAT path','SYS path','Hardware IDs and INF files','Related model records',
                         'Device archive','Catalog connections','Links','Drivers','Manifests','Decimal PID','0x00AB','0x00AC'):
                self.assertIn(term,report)
            self.assertNotIn('serial=private',report)
            self.assertIn('Windows component',report)
            self.assertIn('mshidkmdf.sys',report)
            self.assertIn('Last resource served',report)
            self.assertNotIn('2026-12-25',report)
            self.assertNotIn('2026-12-22',report)
            self.assertIn(driver+a.INSTALL_DELIMITER+desc,comp)
            part=[line.split(a.INSTALL_DELIMITER)[0] for line in comp]
            self.assertEqual(part,sorted(set(part)))
            self.assertEqual(rec,sorted(set(rec)))
            self.assertIn(a.OBSERVED_LIGHTING_170,part)
            self.assertIn(light,part)
            self.assertIn(manifest,rec)
            self.assertIn(extra,rec)
            self.assertNotIn(other,rec)
            self.assertIn(page,rec)
            self.assertNotIn(driver,rec)
            self.assertNotIn(light.replace('_153_', '_170_'),part)
            self.assertTrue(all('private' not in line and 'example.invalid' not in line for line in rec+comp))
            self.assertEqual(original,[f.read_bytes() for f in (components,recovery,index)])
            code,headers,empty=request('HEAD')
            self.assertEqual((code,empty),(200,b''))
            self.assertEqual(int(headers['Content-Length']),len(body))
            with dr._EXPORT:
                self.assertEqual(request()[0],429)
            recovery.unlink()
            recovery.symlink_to(components)
            self.assertEqual(request()[0],503)
            self.assertEqual(request(target='/data-farm-resources.zip/extra')[0],404)

    def test_bad_device_history_keeps_catalog_available(self):
        import usage
        root=Path(self.temp.name)
        with patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(root)}):
            (root/usage.DB).write_bytes(b'not an inventory')
            cookie=self.login()[1]['Set-Cookie'].split(';')[0]
            code,headers,body=self.req('GET','/data-farm-devices.json',Cookie=cookie)
            self.assertEqual(code,200)
            data=json.loads(body)
            self.assertIsNone(data['server_models'])
            self.assertEqual(len(data['devices']),674)
            self.assertEqual(self.req('GET','/data-farm-resources.zip',Cookie=cookie)[0],503)

    def test_host_exports_and_locked_settings(self):
        import console,dns_lists
        path='/data-farm-settings.json'
        self.assertEqual(self.req('GET',path)[0],401)
        cookie=self.login()[1]['Set-Cookie'].split(';')[0]
        original=console.ca_info
        with patch.object(console,'ca_info',side_effect=lambda:original(self.root/'tls'/'ca.crt')), \
             patch.dict(os.environ,{'MIRROR_LAN_IP':'10.1.2.3'}):
            self.assertEqual(self.req('GET',path+'?path=key',Cookie=cookie)[0],404)
            code,headers,body=self.req('GET',path,Cookie=cookie)
        self.assertEqual(code,200)
        self.assertNotIn(b'PRIVATE KEY',body)
        info=json.loads(body)
        self.assertEqual(info['address'],'10.1.2.3')
        self.assertEqual(info['names'],dns_lists.activity_names())
        self.assertEqual(info['ca']['pem'],(self.root/'tls'/'ca.crt').read_text())
        self.assertEqual(len(info['lists']),4)
        self.assertEqual(set(info['list_paths'].values()),set(dns_lists.CORE_LINKS))
        allow=set(info['lists']['pihole-allow'].splitlines())
        deny=set(info['lists']['pihole-block'].splitlines())
        self.assertFalse(allow & deny)
        self.assertEqual(set(info['names']),allow|deny|{'razer.home.arpa'})
        self.assertEqual(len(info['names']),len(set(info['names'])))
        self.assertFalse(any('#' in line for line in info['lists'].values()))
        for service in ('pihole','adguard'):
            for key,kind in (('allow','whitelist'),('block','blocklist')):
                self.assertEqual(info['lists'][service+'-'+key].encode(),dns_lists.render('/'+kind+'/razer-'+service+'.txt'))

    def test_click_download_then_local_and_exact_counters(self):
        import data_farm as f, server, host_policy as policy, recovery, usage
        from tools import device_links
        url='https://apps.razer.com/synapse/products/214/mw/installer-manifest.json'
        token=hashlib.sha256(url.encode()).hexdigest()
        path='/data-farm/file/'+token
        self.assertEqual(device_links.fixed()[token],url)
        self.assertEqual(self.req('GET',path)[0],401)
        cookie=self.login()[1]['Set-Cookie'].split(';')[0]
        nav={'Cookie':cookie,'Sec-Fetch-User':'?1','Sec-Fetch-Site':'same-origin','Sec-Fetch-Mode':'navigate'}
        temp=Path(self.temp.name)
        raw=b'{"productId":214,"version":"1.0.0"}'
        def fetch(source,spec,tmp,deadline,room):
            self.assertEqual(source,url)
            tmp.write_bytes(f.downloaded(raw,'recovery'))
            return 'recovered',dict(source=url,status=200,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),content_type='application/json')
        with patch.multiple(f,ACTIVE=True,BASE=temp/'stats',LIVE={},PENDING={},LAST=0), \
             patch.dict(os.environ,{'MIRROR_CONTROL_DIR':str(temp)}), \
             patch.multiple(policy,MODE='bypass',RECOVERY_MISSES={},DEVICE_FLIGHTS={}), \
             patch.object(recovery,'MIN_FREE',0),patch.object(recovery,'ROOT',temp/'recovery'), \
             patch.object(server,'resolve',side_effect=lambda host,path:recovery.read_record(recovery.ROOT,'https://'+host+path)):
            worker=recovery.TypedRecovery(recovery.ROOT,temp/'data',fetch)
            def recover(source,timeout,*,panel):
                self.assertTrue(panel)
                return worker.get(source,panel=panel)=='recovered'
            with patch.object(policy,'_worker_reply',side_effect=recover) as bridge:
                self.assertEqual(self.req('GET',path+'?url=bad',**nav)[0],404)
                self.assertEqual(self.req('HEAD',path,**nav)[0],503)
                self.assertEqual(self.req('GET',path,Purpose='prefetch',**nav)[0],503)
                bridge.assert_not_called()
                self.assertEqual(self.req('GET',path,**nav)[::2],(200,raw))
                with patch.object(policy,'MODE','offline'):
                    self.assertEqual(self.req('GET',path,**nav)[::2],(200,raw))
                self.assertEqual(bridge.call_count,1)
            for _ in range(200):
                f.flush()
                totals=f.snapshot()[1]['overall']
                f.disconnect()
                if totals.get('0',{}).get('served')==2*len(raw) and totals.get('443',{}).get('razer_local')==2:break
                time.sleep(.01)
            self.assertEqual(totals['0']['served'],2*len(raw))
            self.assertEqual(totals['0']['recovery'],len(raw))
            self.assertEqual(totals['0']['local_links'],2)
            self.assertEqual(totals['443']['razer_local'],2)
            self.assertGreater(totals['443']['razer_out'],2*len(raw))
            self.assertNotIn('bypass_sent',totals['443'])
            self.assertFalse(usage.requested_models())

    def test_local_guide_access(self):
        from tools import device_guides as g
        target=g.PATHS['003C']
        cookie=self.login()[1]['Set-Cookie'].split(';')[0]
        link={'Cookie':cookie,'Sec-Fetch-Site':'same-origin','Sec-Fetch-Mode':'navigate',
              'Sec-Fetch-User':'?1','Sec-Fetch-Dest':'document'}
        with patch.object(g,'STORE',Path(self.temp.name)/'guides.db'),patch.object(g,'RETRY',{}), \
             patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass',MIRROR_MIN_FREE_BYTES='0'), \
             patch.object(g,'fetch',return_value=guide_fixture()) as fetch:
            self.assertEqual(self.req('GET',target,**{**link,'Cookie':''})[0],401)
            self.assertEqual(self.req('GET',target,Cookie=cookie)[0],404)
            self.assertEqual(self.req('GET','/data-farm-devices.json',Cookie=cookie)[0],200)
            self.assertEqual(self.req('HEAD',target,**link)[0],404)
            for k,v in [('Purpose','prefetch'),('Sec-Purpose','prefetch;prerender'),('X-Moz','prefetch'),
                        ('Sec-Fetch-Dest','image'),('Sec-Fetch-Mode','no-cors'),('Sec-Fetch-User','?0'),
                        ('Origin','https://example.invalid')]:
                self.assertEqual(self.req('GET',target,**{**link,k:v})[0],404)
            self.assertEqual(self.req('GET',target,**{**link,'Sec-Fetch-Site':'cross-site'})[0],403)
            self.assertEqual(self.req('GET',target,Cookie=cookie,Referer='https://example.invalid/')[0],404)
            for url in (target+'?test',target.replace('1800','0000'),target.replace('/Abyssus/','/../'),
                        target.replace('Abyssus','%41byssus'),'/data-farm/guides/0000.pdf'):
                self.assertEqual(self.req('GET',url,**link)[0],404)
            fetch.assert_not_called()
            code,headers,body=self.req('GET',target,**link)
            self.assertEqual((code,headers['Content-Type'],body),(200,'application/pdf',guide_fixture()))
            self.assertNotIn('Location',headers)
            self.assertTrue(headers['Content-Disposition'].startswith('inline;'))
            self.assertEqual(g.read('0020'),body)
            self.assertEqual(g.inventory(True)[1],dict(objects=1,bytes=len(body),urls=1))
            self.assertEqual(self.req('GET',target,**link)[2],body)
            with patch.dict(os.environ,MIRROR_RECOVERY_MODE='offline'):
                self.assertEqual(self.req('HEAD',target,Cookie=cookie)[2],b'')
                self.assertEqual(self.req('GET',target,Cookie=cookie)[::2],(200,body))
                self.assertEqual(self.req('GET','/data-farm/guides/0020.pdf',Cookie=cookie)[2],body)
                self.assertEqual(self.req('GET','/data-farm/guides/005B.pdf',**link)[0],503)
            with g.database(True) as db:
                db.execute('UPDATE pdf SET body=?',(b'broken',))
            self.assertEqual(self.req('GET',target,**link)[0],503)
            with self.assertRaises(ValueError):g.inventory(verify=True)
            fetch.assert_called_once_with(g.PATHS['003C'])

    def test_guide_click_fallback_and_retry(self):
        from tools import device_guides as g
        target=g.PATHS['005B']
        cookie=self.login()[1]['Set-Cookie'].split(';')[0]
        with patch.object(g,'STORE',Path(self.temp.name)/'guides.db'),patch.object(g,'RETRY',{}), \
             patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass',MIRROR_MIN_FREE_BYTES='0'), \
             patch.object(g,'fetch',side_effect=[TimeoutError(),guide_fixture()]) as fetch:
            def click():
                return self.req('GET',target,Cookie=cookie,Referer='https://razer.home.arpa/')
            self.assertEqual(click()[0],503)
            self.assertIsNone(g.read('005B'))
            code,headers,_=click()
            self.assertEqual((code,headers['Retry-After']),(429,'30'))
            fetch.assert_called_once()
            g.RETRY.clear()
            self.assertEqual(click()[::2],(200,guide_fixture()))
            self.assertEqual(click()[::2],(200,guide_fixture()))
            self.assertEqual(fetch.call_count,2)

    def test_guide_storage_and_restore(self):
        from tools import device_guides as g
        import volume_archive, data_farm, farm_backup
        source=Path(self.temp.name)/'before'
        dest=Path(self.temp.name)/'after'
        source.mkdir();dest.mkdir()
        raw=guide_fixture()
        with patch.object(g,'STORE',source/'guides.db'),patch.object(g,'RETRY',{}), \
             patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass',MIRROR_MIN_FREE_BYTES='0'), \
             patch.object(g,'fetch',return_value=raw) as fetch:
            from log_display import PUBLIC_GUIDES
            self.assertEqual((len(g.PATHS),set(g.PATHS.values())),(6,PUBLIC_GUIDES))
            for pid in g.PATHS:g.acquire(pid)
            self.assertEqual(fetch.call_count,5)
            self.assertEqual(g.inventory(True)[1],dict(objects=1,bytes=len(raw),urls=5))
            with patch.object(data_farm,'DIRS',()),patch('tools.device_delivery.inventory',return_value={}):
                scan=data_farm.scan()
                self.assertEqual(scan['bytes'],len(raw))
                self.assertEqual(scan['stores'],[dict(kind='guides',files=1,bytes=len(raw))])
            key=['guide',g.GUIDE_HOST,'https','GET',g.PATHS['0020'],200]
            self.assertEqual(json.loads(farm_backup.observation_key(key)),key)
            self.assertEqual(data_farm._dashboard_groups([{'group':key}])[0]['group'],key)
            key[4]+='?private'
            self.assertFalse(data_farm.approved_group(key))
            archive=io.BytesIO()
            volume_archive.backup(source,archive);archive.seek(0)
            volume_archive.restore(dest,archive);archive.seek(0)
            volume_archive.verify(dest,archive)
        with patch.object(g,'STORE',dest/'guides.db'),patch.dict(os.environ,MIRROR_RECOVERY_MODE='offline'), \
             patch.object(g,'fetch',side_effect=AssertionError('offline fetch')):
            cookie=self.login()[1]['Set-Cookie'].split(';')[0]
            for pid in g.PATHS:
                self.assertTrue(g.acquire(pid))
                self.assertEqual(g.read(pid),raw)
                self.assertEqual(self.req('GET',g.PATHS[pid],Cookie=cookie)[::2],(200,raw))
            self.assertEqual(g.inventory(True)[1]['urls'],5)

    def test_guide_transport(self):
        from tools import device_guides as g
        from email.message import Message
        from unittest.mock import MagicMock
        raw=guide_fixture()
        path=g.PATHS['003C']
        def receive(status=200,body=raw,mime='application/pdf',length=None):
            r=MagicMock()
            r.__enter__.return_value=r;r.status=status;r.headers=Message()
            r.headers['Content-Type']=mime;r.headers['Content-Length']=str(len(raw) if length is None else length)
            r.read1.side_effect=[body,b'']
            with patch.object(g.bypass,'connect_public') as dial,patch.object(g.files.ssl,'create_default_context') as ctx, \
                 patch.object(g.http.client,'HTTPResponse',return_value=r):
                result=g.fetch(path)
                dial.assert_called_once_with(g.GUIDE_HOST)
                wrap=ctx.return_value.wrap_socket
                self.assertEqual(wrap.call_args.kwargs['server_hostname'],g.GUIDE_HOST)
                wire=wrap.return_value.__enter__.return_value.sendall.call_args.args[0]
                self.assertTrue(wire.startswith(('GET '+path+' HTTP/1.1\r\n').encode()))
                for bad in (b'Cookie',b'Authorization',b'Referer'):self.assertNotIn(bad,wire)
                return result
        self.assertEqual(receive(),raw)
        for args in [dict(status=302),dict(status=206),dict(mime='text/html'),dict(body=raw[:-2]),dict(length=g.LIMIT+1)]:
            with self.assertRaises(ValueError):receive(**args)
        for bad in [b'<html>error',raw[:-9],b'%PDF-1.4\nnot a PDF\nstartxref\n9\n%%EOF\n']:
            with self.assertRaises(ValueError):g.validate_pdf(bad)
        with self.assertRaises(ValueError):g.fetch(path+'?extra=1')
        self.assertEqual(g.files.pdf_path('/master-guides/test.pdf'),True)
        with self.assertRaises(ValueError):g.fetch('/master-guides/%2E%2E/test.pdf')

    def test_public_file_transport(self):
        from tools import device_guides as g
        from email.message import Message
        from unittest.mock import MagicMock
        import hashlib, io
        path='/downloads/Tools%20v2/utility.zip'
        raw=b'sample payload'
        def receive(headers=(),limit=64,body=raw):
            response=MagicMock()
            response.__enter__.return_value=response
            response.headers=Message()
            for name,value in headers:
                response.headers[name]=value
            if not response.headers.get('Content-Type'):
                response.headers['Content-Type']='application/zip'
            response.status=200
            response.read1.side_effect=[body[:3],body[3:],b'']
            out=io.BytesIO()
            with patch.object(g.bypass,'connect_public') as dial,patch.object(g.files.ssl,'create_default_context') as ctx, \
                 patch.object(g.http.client,'HTTPResponse',return_value=response):
                result=g.files.receive(path,out,limit)
                dial.assert_called_once_with('dl.razerzone.com')
                wire=ctx.return_value.wrap_socket.return_value.__enter__.return_value.sendall.call_args.args[0]
                self.assertIn(b'Host: dl.razerzone.com\r\n',wire)
                self.assertEqual(result,(hashlib.sha256(raw).hexdigest(),len(raw)))
                self.assertEqual(out.getvalue(),raw)
        length=('Content-Length',str(len(raw)))
        chunk=('Transfer-Encoding','chunked')
        receive([length])
        receive([chunk])
        with self.assertRaises(ValueError):receive([chunk],limit=4)
        for extra in (length,chunk,('Cache-Control','private, no-store'),('Content-Type','text/html'),
                      ('Vary','Cookie'),('Content-Encoding','gzip'),('Content-Range','bytes 0-1/10')):
            with self.assertRaises(ValueError):receive([length,extra])
        with self.assertRaises(ValueError):receive([length],body=raw[:-1])

    def test_guide_single_fetch_and_failure(self):
        from tools import device_guides as g
        from concurrent.futures import ThreadPoolExecutor
        with patch.object(g,'STORE',Path(self.temp.name)/'guides.db'),patch.object(g,'RETRY',{}), \
             patch.dict(os.environ,MIRROR_RECOVERY_MODE='bypass',MIRROR_MIN_FREE_BYTES='0'):
            gate=threading.Event()
            def upstream(path):
                self.assertTrue(gate.wait(4))
                return guide_fixture()
            with patch.object(g,'fetch',side_effect=upstream) as fetch,ThreadPoolExecutor(max_workers=2) as pool:
                jobs=[pool.submit(g.acquire,pid) for pid in ('0020','003C')]
                gate.set()
                self.assertTrue(all(job.result(timeout=8) for job in jobs))
                fetch.assert_called_once()
            with patch.object(g,'fetch',side_effect=TimeoutError) as failed:
                with self.assertRaises(TimeoutError):g.acquire('005E')
                with self.assertRaises(BlockingIOError):g.acquire('005E')
                failed.assert_called_once()
            self.assertIsNone(g.read('005E'))
            self.assertEqual(g.read('003C'),guide_fixture())
            self.assertEqual(g.inventory(True)[1]['objects'],1)

    def test_device_reference_is_authenticated(self):
        url='/data-farm-devices.json'
        for method in ['GET','HEAD']:
            self.assertEqual(self.req(method,url)[0],401)
        cookie=self.login()[1]['Set-Cookie'].split(';')[0]
        code,h,body=self.req('GET',url,Cookie=cookie)
        self.assertEqual(code,200)
        self.assertEqual(h['Cache-Control'],'no-store')
        data=json.loads(body)
        self.assertEqual(len(data['devices']),674)
        self.assertIn('00AB',data['devices'])
        self.assertEqual(self.req('GET',url+'?name=00AB',Cookie=cookie)[0],404)
        self.assertEqual(self.req('GET',url,Host='example.invalid',Cookie=cookie)[0],400)
        code,h,empty=self.req('HEAD',url,Cookie=cookie)
        self.assertEqual((code,empty),(200,b''))
        self.assertEqual(int(h['Content-Length']),len(body))

    def test_authenticated_download(self):
        code,headers,_=self.login();self.assertEqual(code,204);c=headers['Set-Cookie'];self.assertIn('Secure; HttpOnly; SameSite=Strict',c);cookie=c.split(';')[0];code,headers,body=self.req('GET','/data-farm/vault/reports.json',Cookie=cookie);self.assertEqual(code,200);self.assertIn(self.ident.encode(),body);self.assertNotIn(FALLBACK.encode(),body);self.assertNotIn(PORTAL.encode(),body);self.assertNotIn(EMAIL.lower().encode(),body.lower());self.assertIn(b'Email address',body);r=vault.inspect_reports()[0];code,headers,body=self.req('GET','/data-farm/vault/download/'+self.ident,Cookie=cookie);self.assertEqual(code,200);self.assertEqual(hashlib.sha256(body).hexdigest(),r['sha256']);self.assertIn('attachment;',headers['Content-Disposition'])
    def test_dashboard_access_logging_is_fixed_and_private(self):
        import queue
        from log_display import VAULT_ACCESS_EVENTS
        events=queue.Queue()
        with patch.object(dashboard_http,'message',side_effect=lambda *args:events.put(args)):
            self.assertEqual(self.req('GET','/data-farm/vault/reports.json',Host='private.invalid')[0],400)
            self.assertEqual(self.req('GET','/data-farm/vault/download/'+self.ident)[0],403)
            self.assertEqual(self.login('wrong-private-password')[0],403)
            self.assertEqual(self.req('GET','/data-farm/vault/reports.json')[0],401)
            self.assertTrue(events.empty())
            code,headers,_=self.login();self.assertEqual(code,204)
            self.assertEqual(events.get(timeout=2),('DASHBOARD',VAULT_ACCESS_EVENTS['dashboard_sign_in']))
            c=headers['Set-Cookie'].split(';')[0]
            self.assertEqual(self.req('GET','/data-farm/vault/reports.json',Cookie=c)[0],200)
            self.assertEqual(events.get(timeout=2),('VAULT',VAULT_ACCESS_EVENTS['vault_list_served']))
            code,_,body=self.req('GET','/data-farm/vault/download/'+self.ident,Cookie=c)
            self.assertEqual(code,200)
            self.assertEqual(hashlib.sha256(body).hexdigest(),vault.inspect_reports()[0]['sha256'])
            self.assertEqual(events.get(timeout=2),('VAULT',VAULT_ACCESS_EVENTS['vault_zip_response_completed']))
            self.assertTrue(events.empty())

    def test_interrupted_zip_response_does_not_announce_completion(self):
        from unittest.mock import Mock
        handler=object.__new__(dashboard_http.Handler)
        handler.path='/data-farm/vault/download/'+self.ident
        handler.valid_host=Mock(return_value=True)
        handler.farm_signed_in=True
        handler.server=self.srv
        handler.send_response=Mock();handler.send_header=Mock();handler.end_headers=Mock()
        handler.wfile=Mock();handler.wfile.write.side_effect=BrokenPipeError
        with patch.object(self.srv.auth,'valid',return_value=True),patch.object(dashboard_http,'message') as log:
            handler.do_GET()
            self.assertTrue(handler.wfile.write.called)
            self.assertTrue(handler.close_connection)
            log.assert_not_called()

    def test_numbered_names_and_recovery_help(self):
        code,_,body=self.req('GET','/')
        self.assertEqual(code,200)
        self.assertIn(b'Forgot your password?',body)
        self.assertIn(b'razer dashboard password</code></p>',body)
        self.assertFalse((Path(self.temp.name)/'.vault/report-numbers.json').exists())
        c=self.login()[1]['Set-Cookie'].split(';')[0];r=vault.inspect_reports()[0];alias='Feedback_1_'+r['archive'][9:]
        code,_,body=self.req('GET','/data-farm/vault/reports.json',Cookie=c);self.assertEqual(code,200)
        self.assertIn(alias.encode(),body);self.assertIn(vault_reports.display_date(r['received_utc']).encode(),body)
        self.assertNotIn(r['received_utc'].encode(),body);self.assertEqual(len(json.loads(body)['reports']),1);self.assertNotIn(b'legacy reports',body);self.assertNotIn(b'Original legacy archive password',body)
        code,headers,body=self.req('GET','/data-farm/vault/download/'+self.ident,Cookie=c);self.assertEqual(code,200);self.assertEqual(headers['Content-Disposition'],'attachment; filename="'+alias+'"');self.assertEqual(hashlib.sha256(body).hexdigest(),r['sha256'])
        self.assertEqual(vault.inspect_reports()[0],r)
    def test_single_login_and_collapsed_reset_help(self):
        code,_,body=self.req('GET','/')
        self.assertEqual(code,200)
        self.assertIn(b'<details id="forgotten"><summary>Forgot your password?</summary>',body)
        self.assertNotIn(b'/feedback/',body)
        self.assertNotIn(b'razer dashboard password</code>.',body)
        self.assertNotIn(b'Enter the portal password',body)
        self.assertEqual(self.login('wrong')[2],b'')
        self.assertEqual(self.login()[2],b'')
    def test_historical_archive_popup_without_legacy_labels(self):
        root=Path(self.temp.name);raw=submission();r=vault.inspect_reports()[0];p=root/'Vault'/self.ident/r['archive']
        _,_,files=vault.payload(raw,'application/json',self.ident,r['received_utc']);p.unlink();vault_zip.create(p,files,FALLBACK)
        ip=p.parent/'index.json';idx=json.loads(ip.read_bytes());idx.update(password_source={'method':'fallback'},bytes=p.stat().st_size,sha256=vault.file_digest(p));ip.write_bytes(vault.json_bytes(idx))
        untouched=root/'Feedback'/'unmanaged';untouched.mkdir(parents=True);(untouched/'report').write_bytes(b'untouched')
        c=self.login()[1]['Set-Cookie'].split(';')[0]
        code,_,body=self.req('GET','/data-farm/vault/reports.json',Cookie=c)
        self.assertEqual(code,200);self.assertEqual(len(json.loads(body)['reports']),1);self.assertIn(b'Original archive password',body);self.assertNotIn(b'legacy',body.lower());self.assertNotIn(FALLBACK.encode(),body)
        code,_,body=self.req('GET','/data-farm/vault/download/'+self.ident,Cookie=c);self.assertEqual(code,200);self.assertEqual(hashlib.sha256(body).hexdigest(),idx['sha256']);vault_zip.verify(p,files,FALLBACK)
        self.assertEqual((untouched/'report').read_bytes(),b'untouched')
        self.assertEqual(json.loads(ip.read_bytes()),idx)
    def test_popup_intake_and_download_remain_available_after_disable(self):
        cookie=self.login()[1]['Set-Cookie'].split(';')[0]
        path='/data-farm/vault/reports.json'
        for enabled in (False,True,False):
            vault.update_preferences(intake=enabled)
            self.assertEqual(self.req('GET',path)[0],401)
            code,headers,body=self.req('GET',path,Cookie=cookie)
            self.assertEqual(code,200)
            self.assertEqual(headers['Cache-Control'],'no-store')
            self.assertIs(json.loads(body)['enabled'],enabled)
            self.assertEqual(json.loads(body)['reports'][0]['id'],self.ident)
            self.assertEqual(self.req('GET','/data-farm/vault/download/'+self.ident,Cookie=cookie)[0],200)

    def test_popup_session_privacy_and_sign_out(self):
        path='/data-farm/vault/reports.json'
        for name in ('/','/data-farm.js'):
            code,_,body=self.req('GET',name)
            self.assertEqual(code,200)
            self.assertNotIn(self.ident.encode(),body)
            self.assertNotIn(b'/feedback/',body)
        cookie=self.login()[1]['Set-Cookie'].split(';')[0]
        self.assertEqual(self.req('GET',path,Cookie=cookie,**{'Sec-Fetch-Site':'cross-site'})[0],403)
        self.assertEqual(self.req('POST','/data-farm-logout',b'',Cookie=cookie,Origin='https://razer.home.arpa')[0],204)
        self.assertEqual(self.req('GET',path,Cookie=cookie)[0],401)
        self.assertEqual(self.req('GET',path,Cookie=self.login()[1]['Set-Cookie'].split(';')[0])[0],200)
    def test_invalid_numbering_blocks_download(self):
        c=self.login()[1]['Set-Cookie'].split(';')[0];vault_reports.numbered_reports();p=Path(self.temp.name)/'.vault/report-numbers.json';p.write_text('{}')
        self.assertEqual(self.req('GET','/data-farm/vault/reports.json',Cookie=c)[0],503);self.assertEqual(self.req('GET','/data-farm/vault/download/'+self.ident,Cookie=c)[0],404)
    def test_logout(self):
        c=self.login()[1]['Set-Cookie'].split(';')[0];self.assertEqual(self.req('POST','/data-farm-logout',b'',Cookie=c,Origin='https://razer.home.arpa')[0],204);self.assertEqual(self.req('GET','/data-farm/vault/download/'+self.ident,Cookie=c)[0],403)
    def test_wrong_host_origin(self):
        self.assertEqual(self.req('GET','/data-farm/vault/reports.json',Host='example.invalid')[0],400);self.assertEqual(self.req('POST','/data-farm-login','password='+PORTAL,Origin='https://example.invalid',**{'Content-Type':'application/x-www-form-urlencoded'})[0],403)
    def test_only_home_https_origin(self):
        headers={'Host':'razer.home.arpa:19444','Origin':'https://razer.home.arpa:19444','Content-Type':'application/x-www-form-urlencoded'}
        self.assertEqual(self.req('POST','/data-farm-login','password='+PORTAL,**headers)[0],403)
        headers.update(Host='razer.home.arpa:443',Origin='https://razer.home.arpa')
        self.assertEqual(self.req('POST','/data-farm-login','password='+PORTAL,**headers)[0],204)
        headers['Origin']='https://razer.home.arpa:9444'
        self.assertEqual(self.req('POST','/data-farm-login','password='+PORTAL,**headers)[0],403)
        self.assertEqual(self.req('GET','/data-farm/vault/reports.json',Host='razer.home.arpa:65536')[0],400)
    def test_dns_certificate_reuse_and_legacy_pair_preserved(self):
        import external_tls
        with tempfile.TemporaryDirectory() as folder:
            r=Path(folder);ca=r/'ca';tls=r/'tls';external_tls.issue(ca,tls);dest=tls/'vault';dest.mkdir();legacy=(dest/'portal-dns.crt',dest/'portal-dns.key')
            for p in legacy:p.write_bytes(b'old portal pair fixture')
            paths=(ca/'ca.crt',ca/'ca.key',tls/'server.crt',tls/'server.key',*legacy);before=[x.read_bytes() for x in paths]
            home_tls.tls_context(ca,dest);dns=(dest/'portal-fixed.crt',dest/'portal-fixed.key');first=[x.read_bytes() for x in dns]
            home_tls.tls_context(ca,dest)
            self.assertEqual(before,[x.read_bytes() for x in paths]);self.assertEqual(first,[x.read_bytes() for x in dns]);self.assertTrue(certificates.valid('verify','-CAfile',ca/'ca.crt','-verify_hostname',dashboard_http.PORTAL_NAME,dns[0]));self.assertFalse(certificates.valid('verify','-CAfile',ca/'ca.crt','-verify_ip','192.0.2.1',dns[0]))
    def test_fixed_dns_only_host_policy(self):
        self.assertEqual(home_tls.portal_hosts(),('razer.home.arpa',))
        self.assertEqual(self.req('GET','/data-farm/vault/reports.json',Host='127.0.0.1:9444')[0],400)
        self.assertEqual(self.req('GET','/data-farm/vault/reports.json',Host='razer-mirror.home.arpa:9444')[0],400)
        self.assertEqual(self.req('GET','/',Host='razer.home.arpa')[0],200)
    def test_rate_limit(self):
        for _ in range(5):self.assertEqual(self.login('wrong')[0],403)
        self.assertEqual(self.login()[0],429)
    def test_expiry(self):
        c=self.login()[1]['Set-Cookie'].split(';')[0];token=c.split('=',1)[1];self.srv.auth.sessions[token]=time.monotonic()-1;self.assertEqual(self.req('GET','/data-farm/vault/download/'+self.ident,Cookie=c)[0],403)
    def test_bad_path(self):
        c=self.login()[1]['Set-Cookie'].split(';')[0];self.assertEqual(self.req('GET','/data-farm/vault/download/../settings.json',Cookie=c)[0],404);self.assertEqual(self.req('GET','/data-farm/vault/download/'+'f'*32,Cookie=c)[0],404)
    def test_corrupt_archive_not_served(self):
        c=self.login()[1]['Set-Cookie'].split(';')[0];r=vault.inspect_reports()[0];(Path(self.temp.name)/'Vault'/self.ident/r['archive']).write_bytes(b'x'*r['bytes']);self.assertEqual(self.req('GET','/data-farm/vault/download/'+self.ident,Cookie=c)[0],404)
    def test_network_independent_admission(self):
        self.assertTrue(self.srv.verify_request(None,('127.0.0.1',0)));self.assertTrue(self.srv.verify_request(None,('127.0.0.2',0)));self.assertTrue(self.srv.verify_request(None,('2001:db8::1',0)))
    def test_encrypted_feedback_endpoint(self):
        import server
        before=len(vault.inspect_reports());a=attachment([device('MOUSE',170,MOUSE)]);raw=submission(a)
        srv=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler);srv.socket=self.ctx.wrap_socket(srv.socket,server_side=True);t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
        try:
            with patch.dict(os.environ,{'MIRROR_FEEDBACK_ENABLED':'1'}):
                from tools.verify_tls import DirectHTTPS; c=DirectHTTPS(dashboard_http.PORTAL_NAME,'127.0.0.1',self.clientctx,port=srv.server_port);c.request('POST',feedback.ENDPOINT,raw,{'Host':'apps.razer.com','Origin':'https://apps.razer.com','Content-Type':'application/json'});r=c.getresponse();body=json.loads(r.read());self.assertEqual(r.status,200);self.assertFalse(body['sent_to_razer']);c.close()
            with patch.dict(os.environ,{'MIRROR_FEEDBACK_ENABLED':'1'}):
                from tools.verify_tls import DirectHTTPS; c=DirectHTTPS(dashboard_http.PORTAL_NAME,'127.0.0.1',self.clientctx,port=srv.server_port);c.request('POST',feedback.ENDPOINT,submission(email=''),{'Host':'apps.razer.com','Origin':'https://apps.razer.com','Content-Type':'application/json'});r=c.getresponse();self.assertEqual(r.status,422);r.read();c.close()
            self.assertEqual(len(vault.inspect_reports()),before+1);self.assertFalse((Path(self.temp.name)/'Feedback').exists())
            ident=body['local_report_id'];row=vault.read_index(Path(self.temp.name)/'Vault'/ident);self.assertEqual(row['password_source']['category'],'MOUSE');_,_,files=vault.payload(raw,'application/json',ident,row['received_utc']);vault_zip.verify(Path(self.temp.name)/'Vault'/ident/row['archive'],files,MOUSE)
        finally:srv.shutdown();srv.server_close();t.join()
