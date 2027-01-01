"""Certificates functionality validation."""

import hashlib,http.client,json,ssl,socket,tempfile,threading,unittest
from pathlib import Path
from unittest.mock import patch
import external_tls as p, server
from tools import verify_tls as v

def assert_wire_chain(test,port,hostname,leaf,ca):
    """Inspect the actual wire chain without trust, then prove trust is independent."""
    expected=[ssl.PEM_cert_to_DER_cert(x.read_text()) for x in (leaf,ca)]
    for version in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
        clean=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        clean.minimum_version=clean.maximum_version=version
        with test.assertRaises(ssl.SSLCertVerificationError):
            with socket.create_connection(('127.0.0.1',port),timeout=5) as raw:
                with clean.wrap_socket(raw,server_hostname=hostname):pass
        # Inspection only: no application requests, credentials or trust-store writes.
        inspect=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        inspect.check_hostname=False;inspect.verify_mode=ssl.CERT_NONE
        inspect.minimum_version=inspect.maximum_version=version
        with socket.create_connection(('127.0.0.1',port),timeout=5) as raw:
            with inspect.wrap_socket(raw,server_hostname=hostname) as peer:
                test.assertEqual(peer.get_unverified_chain(),expected)
        clean.load_verify_locations(cafile=str(ca))
        with socket.create_connection(('127.0.0.1',port),timeout=5) as raw:
            with clean.wrap_socket(raw,server_hostname=hostname) as peer:
                test.assertEqual(peer.get_unverified_chain(),expected)
                test.assertEqual(peer.version(), 'TLSv1.2' if version==ssl.TLSVersion.TLSv1_2 else 'TLSv1.3')


class ExternalTLS(unittest.TestCase):
    def test_offline_only_listener_and_upgrade(self):
        import hosting, bypass, recovery, home_tls
        from contextlib import ExitStack
        self.assertEqual(len(p.OFFLINE_HOSTS),17)
        self.assertFalse(p.OFFLINE_HOSTS & (set(p.SAN_NAMES)|bypass.TUNNEL_HOSTS|recovery.HOSTS))
        self.assertEqual(bypass.AXON_HOSTS,{'axon-api.razer.com','axon-assets-cdn.razerzone.com'})
        with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
            ca,tls=Path(folder)/'ca',Path(folder)/'tls'
            with patch.object(p,'issue_offline'):
                p.issue(ca,tls)
            home_tls.tls_context(ca,tls/'vault')
            paths=[(ca if x.startswith('ca/') else tls)/x.split('/',1)[1] for x in p.PRIMARY_RESET_FILES]
            before=[x.read_bytes() for x in paths]
            with patch.object(p,'DOWNLOAD_HOSTS',frozenset({'dl.razerzone.com'})):
                p.issue_offline(ca,tls)
            self.assertFalse(p.check_offline(tls/'offline.crt',tls/'offline.key',ca/'ca.crt'))
            p.issue(ca,tls)
            self.assertEqual(before,[x.read_bytes() for x in paths])
            san=ssl._ssl._test_decode_cert(str(tls/'offline.crt'))['subjectAltName']
            self.assertTrue({('DNS','dl.razer.com'),('DNS','dl.razerzone.com')} <= set(san))
            previous=p.OFFLINE_HOSTS-{'alexa-927410827.us-east-1.elb.amazonaws.com','o72136.ingest.us.sentry.io'}
            old=previous-{'dl.razerzone.com','dl.razerzone.com.gccdn.cn',
                                 'appsbeta.razer.com','app-assets.razer.com.ow23c.com','gors.razerapi.com'}
            self.assertEqual(len(old),11)
            with patch.object(p,'OFFLINE_HOSTS',old):
                p.issue_offline(ca,tls)
            self.assertFalse(p.check_offline(tls/'offline.crt',tls/'offline.key',ca/'ca.crt'))
            with patch.object(p,'OFFLINE_HOSTS',previous):
                p.issue_offline(ca,tls)
            self.assertFalse(p.check_offline(tls/'offline.crt',tls/'offline.key',ca/'ca.crt'))
            with patch.object(p,'OFFLINE_HOSTS',previous|{'dl.razerzone.com'}):
                p.issue_offline(ca,tls)
            self.assertFalse(p.check_offline(tls/'offline.crt',tls/'offline.key',ca/'ca.crt'))
            p.issue(ca,tls)
            self.assertEqual(before,[x.read_bytes() for x in paths])
            self.assertTrue(p.check_offline(tls/'offline.crt',tls/'offline.key',ca/'ca.crt'))
            leaf=(tls/'offline.crt').read_bytes()
            p.issue(ca,tls)
            self.assertEqual(leaf,(tls/'offline.crt').read_bytes())
            loader=p.ExternalTLS(tls)
            loader.reload_home()
            ctx=ssl.create_default_context(cafile=str(ca/'ca.crt'))
            httpd=hosting.HTTP(('127.0.0.1',0))
            https=hosting.TLS(('127.0.0.1',0),loader)
            for listener in (httpd,https):
                t=threading.Thread(target=listener.serve_forever,daemon=True)
                t.start()
                stack.callback(t.join)
                stack.callback(listener.server_close)
                stack.callback(listener.shutdown)
            tunnel=stack.enter_context(patch.object(bypass,'connect_public',side_effect=AssertionError('unexpected forwarding')))
            fetch=stack.enter_context(patch.object(recovery,'fetch',side_effect=AssertionError('unexpected fetch')))
            for enabled in (False,True):
                with patch.object(bypass,'enabled',return_value=enabled), patch.object(bypass,'axon_enabled',return_value=enabled):
                    for host in sorted(p.OFFLINE_HOSTS):
                        self.assertFalse(bypass.admitted(host))
                        for target in (httpd, https):
                            with socket.create_connection(('127.0.0.1',target.server_port),timeout=5) as raw:
                                with (ctx.wrap_socket(raw,server_hostname=host) if target is https else raw) as peer:
                                    peer.sendall(('POST / HTTP/1.1\r\nHost: '+host+'\r\nContent-Length: 1024\r\nExpect: 100-continue\r\n\r\n').encode())
                                    response=http.client.HTTPResponse(peer)
                                    response.begin()
                                    self.assertEqual(response.status,403)
                                    self.assertEqual(response.read(),b'')
            tunnel.assert_not_called()
            fetch.assert_not_called()
            with socket.create_connection(('127.0.0.1',https.server_port),timeout=5) as raw:
                with self.assertRaises(ssl.SSLError):
                    ctx.wrap_socket(raw,server_hostname='unlisted.pubsub.razersynapse.com')
            old=loader.current()
            (tls/'offline.crt').write_bytes((tls/'server.crt').read_bytes())
            self.assertFalse(loader.reload())
            self.assertIs(old,loader.current())
            p.issue(ca,tls)
            self.assertTrue(loader.reload())
            self.assertEqual(before,[x.read_bytes() for x in paths])


    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.root=Path(cls.tmp.name); cls.ca=cls.root/'ca'; cls.tls=cls.root/'tls'; p.issue(cls.ca,cls.tls)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def test_wire_chain_and_actual_short_leaf_renewal(self):
        # Use disposable certificates only; force an ordinary renewal threshold with a 1-day leaf.
        import hosting
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);ca=root/'ca';tls=root/'tls';original=p.c.openssl
            def short_issue(*args,**kwargs):
                return original(*('1' if x=='365' else x for x in args),**kwargs)
            with patch.object(p.c,'openssl',side_effect=short_issue):p.issue(ca,tls)
            paths=(ca/'ca.crt',ca/'ca.key',tls/'ca.crt',tls/'server.crt',tls/'server.key')
            before=[x.read_bytes() for x in paths];loader=p.ExternalTLS(tls)
            srv=hosting.TLS(('127.0.0.1',0),loader);t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
            try:
                assert_wire_chain(self,srv.server_port,'cdn.razersynapse.com',tls/'server.crt',ca/'ca.crt')
                self.assertEqual(before,[x.read_bytes() for x in paths])
                self.assertFalse(loader.reload());old=loader.current();p.issue(ca,tls)
                self.assertTrue(loader.reload());self.assertIsNot(old,loader.current())
                self.assertEqual(before[:3],[x.read_bytes() for x in paths[:3]])
                self.assertNotEqual(before[3],paths[3].read_bytes())
                self.assertNotEqual(before[4],paths[4].read_bytes())
                assert_wire_chain(self,srv.server_port,'cdn.razersynapse.com',tls/'server.crt',ca/'ca.crt')
                # Rebuilding a loader (restart) continues to send the identical chain.
                srv.tls=p.ExternalTLS(tls)
                assert_wire_chain(self,srv.server_port,'cdn.razersynapse.com',tls/'server.crt',ca/'ca.crt')
                self.assertEqual(set(x.name for x in tls.iterdir()),{'ca.crt','server.crt','server.key','offline.crt','offline.key'})
            finally:srv.shutdown();srv.server_close();t.join()
    def test_authorized_ca_reset_and_resume(self):
        import home_tls
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);ca=root/'ca';tls=root/'tls'
            p.issue(ca,tls);home_tls.tls_context(ca,tls/'vault')
            paths=[(ca if n.startswith('ca/') else tls)/n.split('/',1)[1] for n in p.RESET_FILES]
            before=[x.read_bytes() for x in paths]
            # Failed generation leaves the complete active chain unchanged.
            with patch.object(home_tls,'tls_context',side_effect=OSError('synthetic generation failure')):
                with self.assertRaises(OSError):p.reset_ca(ca,tls)
            self.assertEqual(before,[x.read_bytes() for x in paths]);self.assertFalse((ca/'.reset-pending').exists())
            loader=p.ExternalTLS(tls);old_context=loader.current();publish=p.publish_reset_file
            def interrupted(source,destination):
                if destination==tls/'server.key':raise OSError('synthetic publication interruption')
                publish(source,destination)
            with patch.object(p,'publish_reset_file',side_effect=interrupted):
                with self.assertRaises(OSError):p.reset_ca(ca,tls)
            self.assertTrue((ca/'.reset-pending').is_dir());self.assertFalse(loader.reload());self.assertIs(loader.current(),old_context)
            # Startup/renewal resumes the authorized transaction without a new reset.
            p.issue(ca,tls)
            self.assertFalse((ca/'.reset-pending').exists());self.assertTrue(loader.reload())
            after=[x.read_bytes() for x in paths]
            self.assertTrue(all(a!=b for a,b in zip(before,after)))
            self.assertEqual(after[1],after[4]);self.assertTrue(p.verify_leaf(tls/'server.crt',ca/'ca.crt'))
            self.assertTrue(p.c.valid('verify','-CAfile',ca/'ca.crt','-verify_hostname','razer.home.arpa',tls/'vault/portal-fixed.crt'))
            old=root/'old-ca.crt';old.write_bytes(before[1])
            self.assertFalse(p.c.valid('verify','-CAfile',old,tls/'server.crt'))
            self.assertFalse(p.c.valid('verify','-CAfile',old,tls/'vault/portal-fixed.crt'))
            self.assertTrue(all(x.stat().st_mode&0o077==0 for x in paths))
            p.issue(ca,tls);home_tls.tls_context(ca,tls/'vault')
            self.assertEqual(after,[x.read_bytes() for x in paths])
            p.reset_ca(ca,tls)
            self.assertFalse((ca/'.reset-pending').exists());self.assertNotEqual(after[1],(ca/'ca.crt').read_bytes())
            self.assertTrue(p.verify_leaf(tls/'server.crt',ca/'ca.crt'))
            self.assertTrue(p.c.valid('verify','-CAfile',ca/'ca.crt','-verify_hostname','razer.home.arpa',tls/'vault/portal-fixed.crt'))

    def test_chain_rejects_non_certificate_content(self):
        with tempfile.TemporaryDirectory() as folder:
            bad=Path(folder)/'bad.pem';ca=(self.ca/'ca.crt').read_bytes()
            for content in (ca+ca,ca+b'\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n',b'not a certificate'):
                bad.write_bytes(content)
                with self.assertRaises(ValueError):p.c.server_context(self.tls/'server.crt',self.tls/'server.key',bad)
    def test_connection_endpoint_validation(self):
        for addr in ('127.0.0.1','192.0.2.5','203.0.113.2','169.254.1.1','::1','2001:db8::5','mirror.example.invalid'):
            self.assertEqual(v.endpoint(addr),addr)
        for addr in ('0.0.0.0','::','https://example.invalid','user@example.invalid','192.0.2.5:443','224.0.0.1'):
            with self.assertRaises(ValueError):v.endpoint(addr)
    def test_san_and_reuse(self):
        before=[x.read_bytes() for x in (self.ca/'ca.crt',self.tls/'server.crt',self.tls/'server.key')]; p.issue(self.ca,self.tls); self.assertEqual(before,[x.read_bytes() for x in (self.ca/'ca.crt',self.tls/'server.crt',self.tls/'server.key')]); self.assertTrue(p.verify_leaf(self.tls/'server.crt',self.ca/'ca.crt')); self.assertTrue(p.c.valid('verify','-CAfile',self.ca/'ca.crt','-verify_hostname','id.razer.com',self.tls/'server.crt')); self.assertEqual((self.ca/'ca.key').stat().st_mode&0o777,0o600)
    def test_scheduled_certificate_logging_retains_issuance(self):
        with tempfile.TemporaryDirectory() as folder:
            ca=Path(folder)/'ca';tls=Path(folder)/'tls'
            with patch.object(p,'message') as log:
                p.issue(ca,tls,report_reuse=False)
                log.assert_called_once_with('CERTIFICATES','External certificate issued')
                before=[x.read_bytes() for x in (ca/'ca.crt',tls/'server.crt',tls/'server.key')]
                log.reset_mock();p.issue(ca,tls,report_reuse=False);log.assert_not_called()
                self.assertEqual(before,[x.read_bytes() for x in (ca/'ca.crt',tls/'server.crt',tls/'server.key')])
                p.issue(ca,tls);log.assert_called_once_with('CERTIFICATES','External certificate reused')
    def test_public_certificate_subjects(self):
        import subprocess
        for cert,name in ((self.ca/'ca.crt','Razer Synapse 4 Offline Mirror CA'),(self.tls/'server.crt','Razer Synapse 4 Offline Mirror')):
            subject=subprocess.check_output(['openssl','x509','-in',str(cert),'-noout','-subject','-nameopt','RFC2253'],text=True).strip()
            self.assertEqual(subject,'subject=CN='+name)
    def test_existing_certificate_identity_retained(self):
        with tempfile.TemporaryDirectory() as folder:
            ca=Path(folder)/'ca';tls=Path(folder)/'tls'; original=p.c.openssl
            def prior_issue(*args,**kwargs):
                names={'/CN=Razer Synapse 4 Offline Mirror CA':'/CN=Synthetic Existing Mirror CA','/CN=Razer Synapse 4 Offline Mirror':'/CN=Synthetic Existing Mirror'}
                return original(*(names.get(x,x) for x in args),**kwargs)
            with patch.object(p.c,'openssl',side_effect=prior_issue):p.issue(ca,tls)
            paths=(ca/'ca.crt',ca/'ca.key',tls/'ca.crt',tls/'server.crt',tls/'server.key')
            before=[x.read_bytes() for x in paths];p.issue(ca,tls)
            self.assertEqual(before,[x.read_bytes() for x in paths])
            self.assertTrue(p.verify_leaf(tls/'server.crt',ca/'ca.crt'))
    def test_legacy_san_upgrade_preserves_ca_and_renews_normally(self):
        with tempfile.TemporaryDirectory() as folder:
            ca=Path(folder)/'ca';tls=Path(folder)/'tls'
            with patch.object(p,'SAN_NAMES',tuple(sorted((*p.NAMES,'id.razer.com','kinesis-debug-api.razerapi.com')))):p.issue(ca,tls)
            paths=(ca/'ca.crt',ca/'ca.key',tls/'ca.crt',tls/'server.crt',tls/'server.key')
            before=[x.read_bytes() for x in paths]
            self.assertFalse(p.verify_leaf(paths[3],paths[0]))
            self.assertTrue(p.verify_leaf(paths[3],paths[0],allow_legacy=True))
            p.issue(ca,tls);p.issue(ca,tls,report_reuse=False)
            upgraded=[x.read_bytes() for x in paths]
            self.assertEqual(before[:3],upgraded[:3]);self.assertNotEqual(before[3],upgraded[3]);self.assertNotEqual(before[4],upgraded[4])
            self.assertTrue(p.verify_leaf(paths[3],paths[0]))
            for name in p.OBSERVATION_HOSTS:self.assertTrue(p.c.valid('verify','-CAfile',paths[0],'-verify_hostname',name,paths[3]))
            before=upgraded
            self.assertIsNotNone(p.ExternalTLS(tls).current())
            original=p.c.valid
            def due(*args):
                if args[:3]==('x509','-checkend',30*86400):return False
                return original(*args)
            with patch.object(p.c,'valid',side_effect=due):p.issue(ca,tls,report_reuse=False)
            after=[x.read_bytes() for x in paths]
            self.assertEqual(before[:3],after[:3]);self.assertNotEqual(before[3],after[3]);self.assertNotEqual(before[4],after[4])
            self.assertTrue(p.verify_leaf(paths[3],paths[0]))
            self.assertTrue(p.c.valid('verify','-CAfile',paths[0],'-verify_hostname','id.razer.com',paths[3]))
            p.issue(ca,tls);self.assertEqual(after,[x.read_bytes() for x in paths])
    def test_regional_san_upgrade_preserves_root(self):
        from log_display import AWS_KINESIS_HOSTS
        with tempfile.TemporaryDirectory() as folder:
            ca=Path(folder)/'ca';tls=Path(folder)/'tls'
            with patch.object(p,'SAN_NAMES',p.PRE_REGIONAL_SAN_NAMES):p.issue(ca,tls)
            paths=(ca/'ca.crt',ca/'ca.key',tls/'ca.crt',tls/'server.crt',tls/'server.key')
            before=[x.read_bytes() for x in paths]
            self.assertFalse(p.verify_leaf(paths[3],paths[0]))
            self.assertTrue(p.verify_leaf(paths[3],paths[0],allow_legacy=True))
            p.issue(ca,tls)
            after=[x.read_bytes() for x in paths]
            self.assertEqual(before[:3],after[:3]);self.assertNotEqual(before[3:],after[3:])
            self.assertTrue(p.verify_leaf(paths[3],paths[0]))
            for host in AWS_KINESIS_HOSTS:self.assertTrue(p.c.valid('verify','-CAfile',paths[0],'-verify_hostname',host,paths[3]))
            self.assertFalse(p.c.valid('verify','-CAfile',paths[0],'-verify_hostname','kinesis.us-gov-west-1.amazonaws.com',paths[3]))
            p.issue(ca,tls);self.assertEqual(after,[x.read_bytes() for x in paths])
    def test_legacy_san_compatibility_rejects_unexpected_or_missing_names(self):
        with tempfile.TemporaryDirectory() as folder:
            ca=Path(folder)/'ca';tls=Path(folder)/'tls'
            for names in (p.NAMES[:-1],(*p.NAMES,'unexpected.example.invalid')):
                with patch.object(p,'SAN_NAMES',names):p.issue(ca,tls)
                self.assertFalse(p.verify_leaf(tls/'server.crt',ca/'ca.crt',allow_legacy=True))
                p.issue(ca,tls);self.assertTrue(p.verify_leaf(tls/'server.crt',ca/'ca.crt'))
    def test_incomplete_ca_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            ca=Path(d)/'ca';ca.mkdir();(ca/'ca.key').write_bytes(b'broken')
            with self.assertRaises(RuntimeError):p.issue(ca,Path(d)/'tls')
            self.assertEqual((ca/'ca.key').read_bytes(),b'broken')
    def test_network_independent_admission(self):
        srv=p.MirrorHTTP(('127.0.0.1',0))
        try:
            for addr in ('192.168.1.5','203.0.113.1','2001:db8::1','127.0.0.2'):self.assertTrue(srv.verify_request(None,(addr,123)))
        finally:srv.server_close()
    def test_wildcard_listener_dual_stack(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(server,'ROOT',Path(folder)),patch.object(server,'OVERLAY_ENABLED',False):
            for index in server.INDEXES:(Path(folder)/index).write_text('{}')
            tls=p.ExternalTLS(self.tls);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.load_verify_locations(cafile=str(self.tls/'ca.crt'))
            for secure,srv in ((False,p.MirrorHTTP(('0.0.0.0',0))),(True,p.MirrorTLS(('0.0.0.0',0),tls))):
                t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
                try:
                    addresses=('127.0.0.1','::1') if srv.address_family==socket.AF_INET6 else ('127.0.0.1',)
                    for address in addresses:
                        with socket.create_connection((address,srv.server_port),timeout=5) as raw:
                            peer=ctx.wrap_socket(raw,server_hostname='apps.razer.com') if secure else raw
                            try:
                                peer.sendall(b'GET /healthz HTTP/1.0\r\nHost: apps.razer.com\r\n\r\n');self.assertIn(b'200',peer.recv(4096).split(b'\r\n',1)[0])
                            finally:peer.close()
                finally:srv.shutdown();srv.server_close();t.join()
    def test_wildcard_fallback_ipv4(self):
        with patch.object(server.socket,'has_dualstack_ipv6',return_value=False):
            srv=p.MirrorHTTP(('0.0.0.0',0))
            try:self.assertEqual(srv.address_family,socket.AF_INET)
            finally:srv.server_close()
    def test_tls_reload_retains_context(self):
        loader=p.ExternalTLS(self.tls); before=loader.current(); self.assertFalse(loader.reload()); self.assertIs(before,loader.current()); leaf=self.tls/'server.crt'; old=leaf.read_bytes()
        try: leaf.write_bytes(b'bad'); self.assertFalse(loader.reload()); self.assertIs(before,loader.current())
        finally:leaf.write_bytes(old)
    def test_real_tls_http_and_privacy(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); host='manifest-assets.razersynapse.com'; path=root/host/'test.png';path.parent.mkdir();body=b'abc'*40;path.write_bytes(body)
            for index in server.INDEXES:(root/index).write_text('{}')
            (root/'visual_integrity.json').write_text(json.dumps({'/test.png':{'source':'https://'+host+'/test.png','bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}}))
            with patch.object(server,'ROOT',root),patch.object(server,'OVERLAY_ENABLED',False):
                tls=p.ExternalTLS(self.tls); srv=p.MirrorTLS(('127.0.0.1',0),tls); t=threading.Thread(target=srv.serve_forever,daemon=True);t.start(); ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.load_verify_locations(cafile=str(self.tls/'ca.crt'))
                def req(name,target='/healthz',headers=None,method='GET'):
                    conn=v.DirectHTTPS(name,'127.0.0.1',ctx,port=srv.server_port)
                    try:conn.request(method,target,headers={'Host':name,**(headers or {})});r=conn.getresponse();return r.status,r.read()
                    finally:conn.close()
                try:
                    for name in p.NAMES:self.assertEqual(req(name),(200,b''))
                    self.assertEqual(req(host,'/test.png'),(200,body)); self.assertEqual(req(host,'/test.png',{'Range':'bytes=0-2'}),(206,b'abc'))
                    self.assertEqual(req(host,headers={'Host':'apps.razer.com'}),(403,b'')); self.assertEqual(req(host,headers={'Cookie':'synthetic'}),(403,b'')); self.assertEqual(req(host,method='POST'),(403,b'')); self.assertEqual(req(host,'/example?device_id=synthetic'),(403,b''))
                    with self.assertRaises(ssl.SSLError):req('example.invalid')
                    with self.assertRaises(ssl.SSLError):req('id.razer.com')
                    no=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);conn=v.DirectHTTPS(host,'127.0.0.1',no,port=srv.server_port)
                    with self.assertRaises(ssl.SSLCertVerificationError):conn.connect()
                    conn.close()
                    # Different loopback peer must receive the same domain-validated service.
                    with socket.create_connection(('127.0.0.1',srv.server_port),timeout=2,source_address=('127.0.0.2',0)) as denied:
                        with ctx.wrap_socket(denied,server_hostname=host) as accepted:
                            accepted.sendall(b'GET /healthz HTTP/1.0\r\nHost: '+host.encode()+b'\r\n\r\n');self.assertIn(b'200',accepted.recv(4096).split(b'\r\n',1)[0])
                finally:srv.shutdown();srv.server_close();t.join()
    def test_plain_http_host_policy(self):
        with patch.object(server,'OVERLAY_ENABLED',False):
            srv=p.MirrorHTTP(('127.0.0.1',0));t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
            try:
                conn=http.client.HTTPConnection('127.0.0.1',srv.server_port,timeout=3);conn.request('GET','/healthz',headers={'Host':'example.invalid'});r=conn.getresponse();self.assertEqual(r.status,403);r.read();conn.close()
            finally:srv.shutdown();srv.server_close();t.join()


import hashlib, http.client, json, os, ssl, tempfile, threading, unittest
from pathlib import Path
import certificates, https_server, server

class TLS(unittest.TestCase):
    def test_local_tls(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); tls=root/'tls'; ca_dir=root/'ca'
            restore=patch.object(server,'ROOT',root/'Resources'); restore.start(); self.addCleanup(restore.stop); server.ROOT.mkdir()
            p.issue(ca_dir,tls); original=(tls/'server.crt').read_bytes(); ca=(tls/'ca.crt').read_bytes(); p.issue(ca_dir,tls); self.assertEqual(original,(tls/'server.crt').read_bytes()); self.assertEqual(ca,(tls/'ca.crt').read_bytes()); self.assertEqual((tls/'server.key').stat().st_mode & 0o777,0o600)
            host='manifest-assets.razersynapse.com'; url='https://'+host+'/logo.png'; body=b'0123456789'; asset=server.ROOT/host/'logo.png'; asset.parent.mkdir(); asset.write_bytes(body)
            for index in server.INDEXES: (server.ROOT/index).write_text('{}')
            (server.ROOT/'visual_integrity.json').write_text(json.dumps({'/logo.png':{'source':url,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}}))
            srv=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler); srv.socket=https_server.tls_context(tls).wrap_socket(srv.socket,server_side=True); t=threading.Thread(target=srv.serve_forever,daemon=True); t.start()
            try:
                ctx=ssl.create_default_context(cafile=str(tls/'ca.crt'))
                for version in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
                    ctx.minimum_version=ctx.maximum_version=version
                    for target,headers,code,expected in [('/healthz',{},200,b''),('/logo.png',{'Host':host},200,body),('/logo.png',{'Host':host,'Range':'bytes=2-5'},206,b'2345'),('/missing',{'Host':host},404,b'')]:
                        c=http.client.HTTPSConnection('127.0.0.1',srv.server_port,context=ctx); c.request('GET',target,headers=headers); r=c.getresponse(); self.assertEqual((r.status,r.read()),(code,expected)); c.close()
                with self.assertRaises(ssl.SSLCertVerificationError):
                    c=http.client.HTTPSConnection('127.0.0.1',srv.server_port,context=ssl.create_default_context()); c.request('GET','/healthz')
            finally: srv.shutdown(); srv.server_close(); t.join()


import hashlib, tempfile, unittest, ssl, socket, threading, subprocess
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from tools import verify_tls as probe

class ProbeHandler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        status,body = self.server.responses[self.path]
        self.send_response(status); self.send_header('Content-Length',str(len(body)))
        if status==302:self.send_header('Location','https://example.invalid/')
        self.end_headers(); self.wfile.write(body)

class ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); d=Path(cls.tmp.name); cls.ca=d/'cert.pem';key=d/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=apps.razer.com','-addext','subjectAltName=DNS:apps.razer.com','-keyout',str(key),'-out',str(cls.ca)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        cls.http=ThreadingHTTPServer(('127.0.0.1',0),ProbeHandler);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cls.ca,key);cls.http.socket=ctx.wrap_socket(cls.http.socket,server_side=True)
        cls.t=threading.Thread(target=cls.http.serve_forever,daemon=True);cls.t.start();cls.realconnect=staticmethod(socket.create_connection)
    @classmethod
    def tearDownClass(cls):cls.http.shutdown();cls.http.server_close();cls.t.join();cls.tmp.cleanup()
    def setUp(self):self.http.responses={probe.PATHS[0]:(200,b''),probe.PATHS[1]:(200,b'worker'),probe.PATHS[2]:(404,b'')}
    def call(self):
        with patch.object(probe.socket,'getaddrinfo',return_value=[(2,1,6,'',('192.168.1.10',443))]) as dns:
            # Only override hostname resolution for preflight; real loopback socket below.
            def conn(*a,**k):
                with patch.object(probe.socket,'getaddrinfo',side_effect=lambda *a,**k: [(2,1,6,'',('127.0.0.1',self.http.server_port))]):
                    return self.realconnect(('127.0.0.1',self.http.server_port),2)
            with patch.object(probe.socket,'create_connection',side_effect=conn):return probe.probe('192.168.1.10',self.ca,hashlib.sha256(self.ca.read_bytes()).hexdigest(),check_dns=True)
    def test_missing_flags(self):
        r=self.call();self.assertTrue(r['known_controls_pass']);self.assertEqual(r['rows'][2]['status'],404)
    def test_jws_shape_only(self):
        self.http.responses[probe.PATHS[2]]=(200,b'a.b.c');r=self.call();self.assertTrue(r['rows'][2]['compact_jws_shape_only'])
    def test_redirect_not_followed(self):
        self.http.responses[probe.PATHS[2]]=(302,b'');self.assertEqual(self.call()['rows'][2]['status'],302)
    def test_control_failure(self):
        self.http.responses[probe.PATHS[1]]=(403,b'');self.assertFalse(self.call()['known_controls_pass'])
    def test_bad_pin(self):
        with self.assertRaisesRegex(ValueError,'hash mismatch'):probe.probe('192.168.1.10',self.ca,'0'*64)
    def test_dual_stack_dns_and_mismatch(self):
        with patch.object(probe,'address_set',side_effect=[{'192.0.2.10','2001:db8::10'},{'192.0.2.10','2001:db8::10'}]),patch.object(probe,'request_details',return_value=({'status':200,'bytes':0,'sha256':'0'*64},b'',b'',b'',{})):
            self.assertTrue(probe.probe('mirror.example.invalid',self.ca,hashlib.sha256(self.ca.read_bytes()).hexdigest(),check_dns=True)['known_controls_pass'])
        with patch.object(probe,'address_set',side_effect=[{'192.0.2.10'},{'192.0.2.1'}]),patch.object(probe,'request_details',return_value=({'status':200,'bytes':0,'sha256':'0'*64},b'',b'',b'',{})):
            self.assertFalse(probe.probe('mirror.example.invalid',self.ca,hashlib.sha256(self.ca.read_bytes()).hexdigest(),check_dns=True)['known_controls_pass'])
