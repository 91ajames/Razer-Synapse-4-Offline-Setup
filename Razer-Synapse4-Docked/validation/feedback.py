"""Feedback functionality validation."""

import base64, http.client, io, json, os, ssl, tempfile, threading, unittest, zipfile
from pathlib import Path
from unittest.mock import patch
import external_tls, feedback, server, https_server, vault, vault_zip
class FeedbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)
        self.env=patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':str(self.root/'feedback'),'MIRROR_FEEDBACK_ENABLED':'1','MIRROR_DIAGNOSTICS_ENABLED':'1'}); self.env.start()
        self.guard=patch.object(feedback,'MIN_FREE',0); self.guard.start()
        vault.setup('Synthetic-Portal-Password')
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z: z.writestr('../never-extract.txt','synthetic')
        self.archive=b.getvalue(); self.raw=json.dumps({'data':{'title':'Synthetic test','description':'Local only','extra_data':'Test.User@example.invalid','zip_log':base64.b64encode(self.archive).decode()}},indent=2).encode()
    def tearDown(self): self.guard.stop(); self.env.stop(); self.tmp.cleanup()
    def test_original_bytes_and_inspection(self):
        ident=feedback.save(self.raw,'application/json'); row=vault.inspect_reports()[0]; p=feedback.root()/'Vault'/ident/row['archive']
        _,_,files=vault.payload(self.raw,'application/json',ident,row['received_utc']); vault_zip.verify(p,files,'test.user@example.invalid')
        self.assertFalse((feedback.root()/'Feedback').exists()); self.assertEqual(p.stat().st_mode&0o777,0o600)
        self.assertTrue(row['verified']); p.write_bytes(b'bad'); self.assertFalse(vault.inspect_reports()[0]['verified'])
    def test_invalid(self):
        for raw in [b'{"title":"x","title":"y","description":"z"}',b'{"title":"x","description":"z","zip_log":"bad"}',b'{"title":"x"}',b'{"title":"x","description":"z","extra_data":NaN}']:
            with self.assertRaises((ValueError,zipfile.BadZipFile)): feedback.save(raw,'application/json')
        self.assertFalse((feedback.root()/'Feedback').exists())
    def test_storage_limits(self):
        with patch.object(feedback,'MAX_STORE',1):
            with self.assertRaises(feedback.StorageLimit): feedback.save(self.raw,'application/json')
        with patch.object(feedback,'MIN_FREE',2**60):
            with self.assertRaises(feedback.StorageLimit): feedback.save(self.raw,'application/json')
    def test_symlink(self):
        dest=self.root/'elsewhere'; dest.mkdir(); alternate=self.root/'linked'; alternate.symlink_to(dest,target_is_directory=True)
        with patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':str(alternate)}),self.assertRaises(OSError): feedback.save(self.raw,'application/json')
        self.assertEqual(list(dest.iterdir()),[])
    def test_multipart(self):
        raw=b'--abc\r\nContent-Disposition: form-data; name="title"\r\n\r\nTest\r\n--abc\r\nContent-Disposition: form-data; name="description"\r\n\r\nSynthetic\r\n--abc\r\nContent-Disposition: form-data; name="extra_data"\r\n\r\nTest.User@example.invalid\r\n--abc--\r\n'
        ident=feedback.save(raw,'multipart/form-data; boundary=abc'); row=vault.inspect_reports()[0]; _,_,files=vault.payload(raw,'multipart/form-data; boundary=abc',ident,row['received_utc']); vault_zip.verify(feedback.root()/'Vault'/ident/row['archive'],files,'test.user@example.invalid')
    def test_diagnostics(self):
        feedback.diagnostic('sensitive-token',403,'device_identifier'); p=feedback.root()/'Diagnostics'/'requests.jsonl'; r=json.loads(p.read_text()); self.assertEqual(r['method'],'OTHER'); self.assertEqual(r['category'],'device_identifier'); self.assertNotIn('sensitive-token',p.read_text())
    def test_atomic_failure(self):
        with patch.object(feedback,'write',side_effect=OSError('synthetic')):
            with self.assertRaises(OSError): feedback.save(self.raw,'application/json')
        self.assertEqual(list((feedback.root()/'Vault').iterdir()),[]); self.assertFalse((feedback.root()/'Feedback').exists())
    def test_https_route(self):
        with patch.object(server,'ROOT',self.root/'Resources'):
            tls=self.root/'tls'; external_tls.issue(self.root/'ca',tls)
            srv=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler); srv.socket=https_server.tls_context(tls).wrap_socket(srv.socket,server_side=True); t=threading.Thread(target=srv.serve_forever,daemon=True); t.start()
            ctx=ssl.create_default_context(cafile=str(tls/'ca.crt'))
            def req(method='POST',target=feedback.ENDPOINT,body=None,**headers):
                c=http.client.HTTPSConnection('127.0.0.1',srv.server_port,context=ctx,timeout=5); c.request(method,target,body=body if body is not None else self.raw,headers={'Host':'apps.razer.com','Origin':'https://apps.razer.com','Content-Type':'application/json',**headers}); r=c.getresponse(); result=(r.status,r.read()); c.close(); return result
            try:
                with patch.dict(os.environ,{'MIRROR_FEEDBACK_ENABLED':'0'}): self.assertEqual(req()[0],403)
                self.assertEqual(req(Origin='https://example.invalid')[0],403); self.assertEqual(req(Cookie='secret')[0],403)
                self.assertEqual(req(body=b'bad')[0],400); self.assertEqual(req(target='/not-feedback')[0],405)
                self.assertEqual(req('GET','/test?device_id=synthetic')[0],403); self.assertEqual(req('GET','/test?account_id=synthetic')[0],403)
                code,body=req(); self.assertEqual(code,200); self.assertFalse(json.loads(body)['sent_to_razer']); self.assertFalse((feedback.root()/'Feedback').exists()); self.assertEqual(len(vault.inspect_reports()),1); self.assertTrue(vault.inspect_reports()[0]['verified'])
                text=(feedback.root()/'Diagnostics'/'requests.jsonl').read_text(); self.assertNotIn('synthetic',text); self.assertNotIn('secret',text); self.assertIn('account_identifier',text); self.assertIn('device_identifier',text)
            finally: srv.shutdown(); srv.server_close(); t.join()
    def test_public_container_selector(self):
        from email.message import Message
        path="/synapse/products/769/mw/index.html?containerId=philips-hue"
        self.assertIsNone(feedback.privacy(path,Message(),"apps.razer.com"))
        self.assertEqual(feedback.privacy(path,Message(),"example.invalid"),"device_identifier")
        self.assertEqual(feedback.privacy(path+"&device_id=example",Message(),"apps.razer.com"),"device_identifier")
    def test_http_rejected(self):
        # Verify the transport policy independently of vault configuration.
        srv=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler); t=threading.Thread(target=srv.serve_forever,daemon=True); t.start()
        try:
            c=http.client.HTTPConnection('127.0.0.1',srv.server_port); c.request('POST',feedback.ENDPOINT,self.raw,{'Host':'apps.razer.com','Origin':'https://apps.razer.com','Content-Type':'application/json'}); r=c.getresponse(); self.assertEqual(r.status,404); r.read(); c.close(); self.assertFalse((feedback.root()/'Feedback').exists())
        finally: srv.shutdown(); srv.server_close(); t.join()
