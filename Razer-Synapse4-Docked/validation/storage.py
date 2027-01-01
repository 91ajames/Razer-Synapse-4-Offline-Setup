"""Storage functionality validation."""

import io, tempfile, unittest, tarfile, os, socket, json
from pathlib import Path
from unittest.mock import patch
import host as m, volume_archive as v

class Configuration(unittest.TestCase):
    def conf(self):return {'MIRROR_VOLUME_PREFIX':'razer-synapse4-docked',**m.DEFAULTS}
    def test_valid(self):self.assertEqual(m.validate(self.conf()),self.conf())
    def test_fresh_activation_default_and_explicit_opt_out(self):
        import management
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as folder,patch.object(management,'CFG',Path(folder)/'.env'),patch.object(m,'inspect',return_value=None),patch.object(m,'volume_exists',return_value=False):
            management.configure(SimpleNamespace(prefix='razer-synapse4-docked-activation-test',portal_port=None))
            c=m.read_config(management.CFG)
            self.assertEqual(c['MIRROR_AUTO_ACTIVATE'],'1')
            for value in ('1','0'):
                c['MIRROR_AUTO_ACTIVATE']=value
                self.assertEqual(m.validate(c)['MIRROR_AUTO_ACTIVATE'],value)
                with patch.object(m,'call') as call:
                    m.compose(c,'config','-q');self.assertEqual(call.call_args.kwargs['env']['MIRROR_AUTO_ACTIVATE'],value)
    def test_direct_launch_shares_volumes_and_site(self):
        import deployment
        site={'TZ':'America/New_York','MIRROR_BIND_IP':'192.0.2.10'}
        conf=m.validate({**self.conf(),**site,'MIRROR_LAUNCH':'run'})
        args=deployment.run_args(conf,site)
        self.assertEqual(args.count('--mount'),9)
        for role,dest in m.ROLES.items():
            self.assertIn('type=volume,src='+m.vol(conf,role)+',dst='+dest,args)
        self.assertIn('192.0.2.10:80:8080/tcp',args)
        self.assertIn('192.0.2.10:443:8443/tcp',args)
        self.assertIn('TZ=America/New_York',args)
        self.assertEqual(args[-1],m.IMAGE)
        with self.assertRaises(ValueError):deployment.validate_site({'TZ':'../UTC'})
        with self.assertRaises(ValueError):deployment.validate_site({'MIRROR_BIND_IP':'0.0.0.0:80'})
        with patch.object(m,'call') as docker:
            m.compose(conf,'config','-q')
            docker.assert_not_called()

    def test_docker_address_compose_and_direct(self):
        import deployment as d
        ip=d.DEFAULT_IP
        via='10.50.60.10'
        original={'TZ':'America/New_York','MIRROR_BIND_IP':'10.50.60.10'}
        with patch.object(d,'ip_info',return_value=[{'ifname':'eth0','addr_info':[{'local':via,'scope':'global'}]}]):
            site=d.network_settings(original,ip,via)
            with self.assertRaises(RuntimeError):d.network_settings(original,ip,'10.0.0.1')
        self.assertEqual(d.network_settings(site,restore=True),original)
        self.assertEqual(str(d.bridge_subnet(ip)),'172.30.220.0/28')
        self.assertEqual(original['TZ'],site['TZ'])
        for value in ('0.0.0.0','8.8.8.8','172.30.220.0','172.30.220.1','172.30.220.15',via):
            with self.assertRaises((ValueError,RuntimeError)):d.validate_site({**site,d.BRIDGE:value})
        args=d.run_args(self.conf(),site)
        self.assertEqual(args[args.index('--ip')+1],ip)
        self.assertEqual(args[args.index('--network')+1],d.NETWORK)
        self.assertEqual([args[i+1] for i,k in enumerate(args) if k=='-p'],list(d.PORTS))
        self.assertIn('MIRROR_BRIDGE_IP='+ip,args)
        self.assertIn('net.ipv4.ip_unprivileged_port_start=80',args)
        self.assertEqual(args.count('--mount'),9)
        service={'ports':[{'host_ip':'127.0.0.1','published':str(h),'target':t} for h,t in ((18080,80),(18443,443))],
                 'networks':{'clients':{'ipv4_address':ip}},'environment':{d.BRIDGE:ip},
                 'sysctls':{'net.ipv4.ip_unprivileged_port_start':'80'}}
        plan={'services':{'mirror':service},'networks':{'clients':{'name':d.NETWORK,'external':True}}}
        with patch.object(m,'call') as call:
            call.return_value.stdout=json.dumps(plan)
            m.compose(self.conf(),'config','-q',site=site)
            self.assertIn(m.ROOT/'docs/docker-ip.yaml',call.call_args.args)
            self.assertEqual(call.call_args.kwargs['env'][d.BRIDGE],ip)
            m.compose(self.conf(),'config','-q',site=original)
            self.assertNotIn(m.ROOT/'docs/docker-ip.yaml',call.call_args.args)
            service['ports'].append({'published':'80','target':8080})
            with self.assertRaisesRegex(RuntimeError,'port merge'):d.check_compose(plan,site)

    def test_bridge_rejects_overlaps_and_unmanaged_network(self):
        import deployment as d
        site={d.INTERFACE:'eth0',d.VIA:'10.50.60.10',d.BRIDGE:d.DEFAULT_IP,'TZ':'UTC'}
        subnet=d.bridge_subnet(d.DEFAULT_IP)
        net={'Driver':'bridge','Labels':{d.DIRECT_LABEL:m.PROJECT},'Options':{d.TRUSTED:'eth0'},
             'IPAM':{'Config':[{'Subnet':str(subnet),'Gateway':str(subnet[1])}]}}
        self.assertTrue(d.owned_network(net,site,subnet))
        for change in ({'Labels':{}},{'Options':{d.TRUSTED:'eth1'}},{'Containers':{'id':{'Name':'other'}}}):
            self.assertFalse(d.owned_network({**net,**change},site,subnet))
        with patch.object(m,'out',side_effect=['28.2.0','[]','']),patch.object(m,'call') as call, \
                patch.object(d,'interface_for',return_value='eth0'),patch.object(Path,'read_text',return_value='1'), \
                patch.object(d,'ip_info',return_value=[{'dst':'default'},{'dst':'172.30.0.0/16'}]):
            with self.assertRaisesRegex(RuntimeError,'overlaps'):d.ensure_bridge(site,create=True)
            call.assert_not_called()

    @staticmethod
    def lan_fixture():
        import macvlan as lan
        pool={'Subnet':'192.168.40.0/24','Gateway':'192.168.40.1','IPRange':'192.168.40.64/28'}
        obj={'Name':'home_services','Scope':'local','Driver':'macvlan','Options':{'parent':'enp2s0'},
             'IPAM':{'Config':[pool]},'Containers':{'id':{'Name':'dns','IPv4Address':'192.168.40.70/24'}}}
        site={lan.NETWORK:obj['Name'],lan.IP:'192.168.40.30','TZ':'UTC',**lan.read_pool(obj)[0]}
        return site,obj

    def test_macvlan_matches_across_networks(self):
        import deployment as d, macvlan as lan
        from ipaddress import IPv4Interface
        site,obj=self.lan_fixture()
        for host,ip,gw in [('10.60.1.23/8','10.55.1.5','10.0.0.1'),
                           ('172.25.19.99/20','172.25.20.17','172.25.16.1'),
                           ('192.168.45.14/26','192.168.45.29','192.168.45.1')]:
            dev={'enp1s0.17':[IPv4Interface(host)]}
            def ip_info(*args):return [{'gateway':gw,'dev':'enp1s0.17'}] if 'route' in args else []
            with patch.object(lan,'interfaces',return_value=dev),patch.object(lan,'ip_info',side_effect=ip_info):
                profile=lan.plan('mirror_lan',ip,create=True,parent='enp1s0.17')
                lan.check_local(profile)
                self.assertEqual(profile[lan.SUBNET],str(dev['enp1s0.17'][0].network))
                self.assertEqual(profile[lan.GATEWAY],gw)
                with self.assertRaises(RuntimeError):lan.check_local({**profile,lan.IP:host.split('/')[0]})
        previous={'TZ':'UTC','MIRROR_BIND_IP':'192.168.40.3'}
        routed={**previous,d.BRIDGE:d.DEFAULT_IP,d.INTERFACE:'enp2s0',d.VIA:'192.168.40.3'}
        selected=d.network_settings(routed,macvlan=site)
        self.assertFalse(set(selected)&d.ROUTE_KEYS)
        self.assertEqual(d.network_settings(selected,restore=True),previous)
        with self.assertRaises(RuntimeError):d.validate_site({**routed,**site})

    def test_macvlan_refuses_reserved_and_wrong_network(self):
        import deployment as d, macvlan as lan
        site,obj=self.lan_fixture()
        for value in ('192.168.40.0','192.168.40.255','192.168.40.1','192.168.41.8','::1',
                      '127.0.0.1','8.8.8.8','192.168.40.3:80','../../etc'):
            with self.assertRaises((ValueError,RuntimeError)):d.validate_site({**site,lan.IP:value})
        for change in ({'Options':{'parent':'eth1'}},{'Driver':'bridge'},{'Internal':True},
                       {'EnableIPv6':True},{'Options':{'parent':'enp2s0','macvlan_mode':'private'}}):
            with self.assertRaises(RuntimeError):lan.check_pool(site,{**obj,**change})
        lan.check_pool(site,obj)
        with self.assertRaisesRegex(RuntimeError,'automatic pool'):lan.check_pool({**site,lan.IP:'192.168.40.72'},obj)
        obj['IPAM']['Config'][0]['AuxiliaryAddresses']={'nas':site[lan.IP]}
        with self.assertRaisesRegex(RuntimeError,'reserved'):lan.check_pool(site,obj)
        obj['IPAM']['Config'][0].pop('AuxiliaryAddresses')
        obj['Containers']['id']['IPv4Address']=site[lan.IP]+'/24'
        with self.assertRaisesRegex(RuntimeError,'already allocated'):lan.check_pool(site,obj)
        for value in ('../../x','--help','bridge','\ninject'):
            with self.assertRaises(RuntimeError):lan.validate_name(value)

    def test_macvlan_preview_and_external_ownership(self):
        import macvlan as lan
        site,obj=self.lan_fixture()
        with patch.object(lan,'check_local'),patch.object(m,'call') as call,patch.object(m,'out') as out:
            out.side_effect=['linux','[]','','']
            lan.ensure(site,create=True,preview=True)
            call.assert_not_called()
            out.side_effect=['linux','[]','']
            with self.assertRaisesRegex(RuntimeError,'missing'):lan.ensure(site)
            call.assert_not_called()
            with patch.object(lan,'inspect',return_value=obj):
                out.side_effect=['linux','[]',obj['Name'],'']
                lan.ensure(site)
                out.side_effect=['linux','[]',obj['Name']]
                with self.assertRaisesRegex(RuntimeError,'external'):lan.ensure(site,create=True)
                out.side_effect=['linux','[]',obj['Name'],'otherid','/old '+json.dumps({
                    obj['Name']:{'IPAddress':'','IPAMConfig':{'IPv4Address':site[lan.IP]}}})]
                with self.assertRaisesRegex(RuntimeError,'stopped'):lan.ensure(site)
            call.assert_not_called()
            owned={**obj,'Labels':{lan.OWNER:m.PROJECT},'IPAM':{'Config':[
                    {**obj['IPAM']['Config'][0],'IPRange':site[lan.IP]+'/32'}]}}
            with patch.object(lan,'inspect',return_value=owned):
                out.side_effect=['linux','[]','','','']
                lan.ensure(site,create=True)
                call.assert_called_once()
                args=call.call_args.args
                self.assertEqual(args[:4],('network','create','--driver','macvlan'))
                self.assertIn('parent=enp2s0',args)
                self.assertIn(site[lan.IP]+'/32',args)

    def test_macvlan_checks_saved_stack_without_disclosing_settings(self):
        import macvlan as lan,contextlib
        from types import SimpleNamespace
        site,obj=self.lan_fixture()
        value={'services':{'dns':{'environment':{'KEY':'must-stay-private'},
               'networks':{'clients':{'ipv4_address':site[lan.IP]},'backend':None}}}}
        result=SimpleNamespace(returncode=0,stdout=json.dumps(value))
        with patch.object(m,'call',return_value=result) as call,contextlib.redirect_stdout(io.StringIO()) as out:
            lan.stack_addresses([Path(__file__)])
            with self.assertRaisesRegex(RuntimeError,'reserved by dns'):lan.stack_addresses([Path(__file__)],site[lan.IP])
            self.assertIn(site[lan.IP],out.getvalue())
            self.assertNotIn('must-stay-private',out.getvalue())
            self.assertEqual(call.call_args.args[-3:],('config','--format','json'))
            self.assertEqual(call.call_args.kwargs['cwd'],Path(__file__).resolve().parent)
            self.assertEqual(call.call_args.args[1:3],('--profile','*'))

    def test_macvlan_docker_run_and_compose(self):
        import deployment as d, macvlan as lan
        site,obj=self.lan_fixture()
        site[lan.UPSTREAM]='192.168.40.60'
        ip=site[lan.IP]
        with patch.object(d.socket,'socket') as sock:
            d.check_ports(site)
            sock.assert_not_called()
        args=d.run_args(self.conf(),site)
        self.assertNotIn('-p',args)
        self.assertEqual(args.count('--mount'),9)
        self.assertEqual(args[args.index('--network')+1],obj['Name'])
        self.assertEqual(args[args.index('--ip')+1],ip)
        self.assertEqual(args[args.index('--dns')+1],site[lan.UPSTREAM])
        self.assertIn(lan.IP+'='+ip,args)
        self.assertNotIn('NET_ADMIN',args)
        service={'networks':{'lan':{'ipv4_address':ip}},'environment':{lan.IP:ip},
                 'sysctls':{'net.ipv4.ip_unprivileged_port_start':'80'},'dns':[site[lan.UPSTREAM]]}
        plan={'services':{'mirror':service},'networks':{'lan':{'name':obj['Name'],'external':True}}}
        with patch.object(m,'call') as call:
            call.return_value.stdout=json.dumps(plan)
            m.compose(self.conf(),'config','-q',site=site)
            self.assertIn(m.ROOT/'docs/macvlan.yaml',call.call_args.args)
            self.assertIn(m.ROOT/'docs/upstream-dns.yaml',call.call_args.args)
            self.assertNotIn(m.ROOT/'docs/docker-ip.yaml',call.call_args.args)
        for key,wrong in [('ports',[{'published':80}]),('networks',{'default':{}}),('dns',[])]:
            with self.assertRaises(RuntimeError):d.check_compose({**plan,'services':{'mirror':{**service,key:wrong}}},site)
        with self.assertRaises(RuntimeError):d.compatible_site(site,{'docs/docker-ip.yaml':'digest'})
        d.compatible_site(site,{'docs/macvlan.yaml':'x','docs/upstream-dns.yaml':'y'})

    def test_macvlan_probe_inside_service(self):
        import deployment as d, macvlan as lan
        site,obj=self.lan_fixture()
        state={'Id':'service-id','Config':{'Env':[lan.IP+'='+site[lan.IP]]},
               'NetworkSettings':{'Networks':{obj['Name']:{'IPAddress':site[lan.IP]}},'Ports':{'8080/tcp':None}}}
        with patch.object(d.socket,'create_connection') as connect,patch.object(m,'call') as call:
            d.check_running(state,site)
            connect.assert_not_called()
            self.assertEqual(call.call_args.args[:2],('exec','service-id'))
            self.assertEqual(call.call_args.args[-1],site[lan.IP])
            state['NetworkSettings']['Ports']['443/tcp']=[{'HostIp':'0.0.0.0','HostPort':'443'}]
            with self.assertRaisesRegex(RuntimeError,'published'):d.check_running(state,site)

    def test_diagnostics_require_local_policy_and_certificate(self):
        import dns_lists,external_tls
        ip='192.168.50.30'
        with patch.object(external_tls,'verified_hosts',return_value=external_tls.SAN_NAMES) as verified, patch.object(external_tls,'check_offline',return_value=False) as offline_check:
            expected={ip+' ec.razer.com',ip+' kinesis-debug-api.razerapi.com'}
            with self.assertRaises(ValueError):
                dns_lists.client_records(ip,'blocked')
            policy={ip+' '+n for n in external_tls.OBSERVATION_HOSTS}
            offline_check.return_value=True
            extra={ip+' '+name for name in external_tls.OFFLINE_HOSTS}
            self.assertEqual(set(dns_lists.client_records(ip,'blocked').splitlines()),extra)
            self.assertEqual(set(dns_lists.client_records(ip,'diagnostics').splitlines()),expected|extra)
            with patch('bypass.enabled',return_value=False):
                self.assertEqual(set(dns_lists.client_records(ip,'policy').splitlines()),set(dns_lists.client_records(ip).splitlines())|policy|extra)
            offline_check.return_value=False
            self.assertEqual(set(dns_lists.client_records(ip,'diagnostics').splitlines()),expected)
            with patch('bypass.enabled',return_value=False):
                offline=set(dns_lists.client_records(ip,'policy').splitlines())
                self.assertEqual(offline,set(dns_lists.client_records(ip).splitlines())|policy)
            with patch('bypass.enabled',return_value=True),patch('bypass.axon_enabled',return_value=False):
                managed=set(dns_lists.client_records(ip,'policy').splitlines())
                self.assertEqual(managed-offline,{ip+' '+name for name in dns_lists.TUNNEL_HOSTS})
                self.assertTrue(policy <= managed)
            verified.return_value={'ec.razer.com','id.razer.com','kinesis.us-east-1.amazonaws.com'}
            self.assertEqual(dns_lists.client_records(ip,'diagnostics'),ip+' ec.razer.com\n')
            verified.return_value=()
            with self.assertRaises(ValueError):dns_lists.client_records(ip,'diagnostics')
        self.assertTrue({'ec.razer.com','kinesis-debug-api.razerapi.com'}<=dns_lists.BLOCKED)
        self.assertFalse(dns_lists.WHITELIST.intersection(external_tls.OBSERVATION_HOSTS))

    def test_custom_upstreams_and_checked_tls_targets(self):
        from tools import resolvers as dns
        import struct
        from unittest.mock import Mock
        endpoints=dns.parse('9.9.9.9#9953\n[2620:fe::fe]:9953\n192.168.5.3\nfd00::42\n9.9.9.9:9953')
        self.assertEqual(len(endpoints),4)
        self.assertEqual(dns.parse(dns.render(endpoints)),endpoints)
        for address in ('::1','127.0.0.1','0.0.0.0','[fc00::1]:0','169.254.169.254','::ffff:127.0.0.1',
                        'hostname','9.9.9.9:65536','[::1]:abc','fe80::1%1','9.9.9.9:1/../'):
            with self.assertRaises(ValueError):dns.parse(address)
        name=b'apps.razer.com'
        head=struct.pack('!HHHHHH',15,0x8180,1,2,0,0)
        q=b'\x04apps\x05razer\x03com\0\0\1\0\1'
        alias=b'\xc0\x0c'+struct.pack('!HHIH',5,1,5,6)+b'\x03cdn\xc0\x11'
        reply=head+q+alias+b'\x03cdn\xc0\x11'+struct.pack('!HHIH',1,1,5,4)+b'\x01\x01\x01\x01'
        ips,other=dns._answer(reply,15,name,1)
        self.assertEqual([str(a) for a in ips],['1.1.1.1'])
        with self.assertRaises(ValueError):dns._answer(reply,16,name,1)
        with self.assertRaises(ValueError):dns._answer(reply,15,b'fake.example',1)
        with self.assertRaises(ValueError):dns._name(b' '*12+b'\xc0\x0c',12)
        with tempfile.TemporaryDirectory() as temp,patch.dict(os.environ,MIRROR_CONTROL_DIR=temp):
            dns.save(dns.render(endpoints))
            with patch.object(dns,'_query',side_effect=[TimeoutError(),TimeoutError(),ips,set()]) as query, \
                    patch.object(socket,'getaddrinfo',side_effect=AssertionError('system DNS fallback')):
                self.assertEqual(dns.getaddrinfo(name.decode(),443,type=socket.SOCK_STREAM)[0][4],('1.1.1.1',443))
                self.assertEqual(query.call_args.args[0],endpoints[1])
            with patch.object(dns,'_query',return_value={dns.ipaddress.ip_address('10.0.0.9')}):
                with self.assertRaises(socket.gaierror):dns.lookup('apps.razer.com',endpoints)
            conn=Mock(host=name.decode())
            dns.pin(conn,ips)
            with patch.object(socket,'create_connection') as connect:
                conn._create_connection((conn.host,443),12,None)
                self.assertEqual(connect.call_args.args[0],('1.1.1.1',443))
            dns.save('')
            self.assertEqual(dns.read(),())

    def test_storage_usage_separates_disks_and_allocated_blocks(self):
        from tools import storage_panel as pane
        with tempfile.TemporaryDirectory() as temp:
            a=Path(temp)/'data';b=a.with_name('logs')
            a.mkdir();b.mkdir()
            (a/'sample').write_bytes(b'x'*33000)
            (b/'alias').hardlink_to(a/'sample')
            (b/'unique').write_bytes((a/'sample').read_bytes())
            (a/'shortcut').symlink_to(b, target_is_directory=True)
            sizes=[item.stat().st_blocks*512 for item in (a,b,a/'sample',b/'unique')]
            with patch.object(pane,'mounts',return_value=[('Resources',a),('Control',b)]):
                result=pane.disk_usage()
            self.assertEqual(result['docker']['total'],sum(sizes))
            self.assertFalse(result['docker']['partial'])
            self.assertEqual(len(result['volumes']),1)
            self.assertEqual(len(result['docker']['parts']),2)

    def test_probe_each_resolver_before_commit(self):
        from tools import resolvers as dns
        with tempfile.TemporaryDirectory() as temp,patch.dict(os.environ,MIRROR_CONTROL_DIR=temp):
            dns.save('192.168.0.1')
            def answer(host,pool):
                if host=='dl.razerzone.com' and pool[0][1]==9953:raise OSError()
            with patch.object(dns,'lookup',side_effect=answer):
                with self.assertRaises(dns.LookupFailed) as failure:
                    dns.save_checked('192.168.0.3\n[2620:fe::fe]:9953')
                self.assertEqual(failure.exception.server,'[2620:fe::fe]:9953')
            self.assertEqual(dns.read(),(('192.168.0.1',53),))
            with patch.object(dns,'lookup',side_effect=AssertionError('empty restore must stay local')):
                self.assertEqual(dns.save_checked(''),'')
            self.assertFalse(dns.read())

    def test_storage_rebuild_keeps_shared_and_unrelated_files(self):
        import hashlib
        from tools import storage_panel as pane
        from tools import device_preserve as store
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            base=root/'device-archive'
            blobs={hashlib.sha256(s).hexdigest():s for s in (b'mine',b'shared',b'other')}
            mine,shared,other=blobs
            data=dict(devices={'0011':dict(model='0011',name='Test',packages=[mine,shared]),
                               '0012':dict(model='0011',name='Cable',packages=[]),
                               '0013':dict(model='0013',name='Other',packages=[other,shared])},
                      files={h:dict(bytes=len(v),products=['0012'] if h==mine else [],urls=[],sources=[],names=['sample.exe']) for h,v in blobs.items()})
            batch=base/store.key_for(blobs)
            batch.mkdir(parents=True)
            for h,v in blobs.items():(batch/h).write_bytes(v)
            (root/'maintenance_status.json').write_text('{"state":"idle"}')
            (root/'.acquisition.lock').touch()
            records=root/'records';objects=root/'objects'
            records.mkdir();objects.mkdir()
            def save(pid,filename,body):
                source=f'https://apps.razer.com/synapse/products/{pid}/mw/{filename}'
                sha=hashlib.sha256(body).hexdigest()
                rec=pane.recovery.record_path(root,source)
                rec.write_text(json.dumps(dict(sha256=sha,bytes=len(body),source=source,status=200)))
                (objects/sha).write_bytes(body)
                return rec
            one=save(17,'manifest.json',b'once')
            two=save(17,'common.json',b'common')
            three=save(19,'common.json',b'common')
            with patch.object(store,'BASE',base),patch.dict(os.environ,MIRROR_CONTROL_DIR=temp), \
                    patch.object(pane.recovery,'ROOT',root),patch.object(pane.acquisition,'ROOT',root), \
                    patch.object(pane.device_resources,'server_activity',return_value=({'0012':{}},set())), \
                    patch.object(pane.device_inventory,'reference_bytes',return_value=json.dumps(data)), \
                    patch.object(pane.device_inventory,'snapshot',return_value=data),patch.object(pane.guides,'STORE',root/'empty.db'):
                view=pane.inspect()
                a,b=view['groups']
                self.assertEqual([g['shared'] for g in (a,b)],[1,1])
                self.assertEqual(a['size'],4)
                self.assertEqual(b['size'],4)
                disk=next(v for v in view['volumes'] if 'Resources' in v['labels'])
                self.assertEqual(set(disk['labels']) & {'Resources','Recovery','Guides & drivers'},{'Resources','Recovery','Guides & drivers'})
                self.assertEqual(disk['total'],disk['reserved']+disk['used']+disk['available'])
                pane.remove(a['token'])
                self.assertEqual(set(store.inventory(base,data['files'],True)),{shared,other})
                with self.assertRaises(BlockingIOError):pane.remove(a['token'])
                pane.remove(b['token'])
                self.assertEqual(pane.recovery.on_demand(root),{one.stem})
                self.assertFalse(one.exists())
                self.assertTrue(two.exists() and three.exists())
                self.assertEqual(len(list(objects.iterdir())),1)

    def test_idle_cleanup_grace_history_and_later_return(self):
        import hashlib, time, usage, recovery
        from tools import storage_panel as panel, device_resources as dr, device_preserve as archive
        from contextlib import closing
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ,MIRROR_CONTROL_DIR=temp,MIRROR_RECOVERY_MODE='automatic'):
            root=Path(temp)
            store=root/'recovery'
            (store/'records').mkdir(parents=True)
            (store/'objects').mkdir()
            (root/'data-farm').mkdir()
            (root/'maintenance_status.json').write_text('{"state":"idle"}')
            (root/'.acquisition.lock').touch()
            (root/'discovery').mkdir()
            now=int(time.time())
            last=now-21*86400
            resume=now-9*86400
            url='https://apps.razer.com/synapse/products/170/mw/manifest.json'
            sha=hashlib.sha256(b'{}').hexdigest()
            rec=dict(source=url,bytes=2,status=200,sha256=sha)
            path=recovery.record_path(store,url)
            path.write_text(json.dumps(rec))
            obj=store/'objects'/sha
            obj.write_bytes(b'{}')
            self.assertTrue(usage.record(rec,today=dr.datetime.fromtimestamp(last,dr.timezone.utc).date().isoformat()))
            with closing(usage.connection(root)) as db, db:
                db.execute('INSERT INTO model_activity VALUES(?,?)',('170',last))
            reports=root/'data-farm'
            (reports/'traffic.json').write_text(json.dumps(dict(updated=last)))
            usage.resume_devices(reports,resume)
            (reports/'traffic.json').write_text(json.dumps(dict(updated=resume+60)))
            usage.resume_devices(reports,resume+90)
            with patch.object(panel.acquisition,'ROOT',root),patch.object(recovery,'ROOT',store),patch.object(archive,'BASE',root/'discovery'/'device-archive'), \
                    patch.object(panel.guides,'STORE',root/'empty.db'),patch.object(dr,'_now') as clock:
                clock.return_value=dr.datetime.fromtimestamp(resume+usage.WEEK,dr.timezone.utc)
                self.assertIn('00AA',dr.server_activity()[0])
                self.assertEqual(panel.expire_devices(),0)
                self.assertTrue(obj.exists())
                clock.return_value=dr.datetime.fromtimestamp(resume+usage.WEEK+1,dr.timezone.utc)
                self.assertNotIn('00AA',dr.server_activity()[0])
                with patch.object(panel.time,'time',return_value=resume+usage.WEEK+1):
                    self.assertEqual(panel.expire_devices(),1)
                self.assertFalse(obj.exists() or path.exists())
                self.assertEqual(panel.expire_devices(),0)
                history=next(g['history'] for g in panel.inspect()['groups'] if g.get('history'))
                self.assertEqual((history[0]['sha'],history[0]['size'],history[0]['names']),(sha,2,['manifest.json']))
                self.assertEqual(usage.requested_models(),{'170'})
                self.assertEqual(recovery.on_demand(store),{path.stem})
                with closing(usage.connection(root)) as db, db:
                    db.execute('UPDATE model_activity SET seen=?',(resume+usage.WEEK+2,))
                self.assertEqual(recovery.on_demand(store),{path.stem})
                self.assertEqual(history[0]['sources'],[url])
                calls=[]
                def transport(source,expected,tmp,*_):
                    self.assertEqual(source,url)
                    calls.append(source)
                    tmp.write_bytes(b'{}')
                    return 'recovered',rec
                worker=recovery.Recovery(store,root,transport)
                worker.last=time.monotonic()
                worker.catalog.add(url,2,sha)
                with patch('tools.device_links.pins',return_value={}),patch.object(recovery,'MIN_FREE',0):
                    self.assertIsNone(recovery.maintenance_candidate(worker,scope='requested'))
                    self.assertFalse(calls)
                    self.assertTrue(usage.record(rec))
                    self.assertEqual(recovery.on_demand(store),set())
                    self.assertEqual(recovery.maintenance_candidate(worker,scope='requested'),'recovered')
                    self.assertEqual(worker.get(url),'available')
                    self.assertEqual(calls,[url])
                    self.assertEqual(obj.read_bytes(),b'{}')
                usage.requested_scope.cache_clear()

    def test_dns_exact_records_and_upstream_isolation(self):
        import dns_lists,server,contextlib,macvlan as lan,deployment as d
        site,obj=self.lan_fixture()
        ip=site[lan.IP]
        records=dns_lists.client_records(ip).splitlines()
        self.assertEqual(records[0],ip+' razer.home.arpa')
        self.assertEqual(records[1:],[ip+' '+host for host in sorted(set(server.HOSTS)|{"dl.razerzone.com","dl.razer.com"})])
        self.assertEqual(dns_lists.client_records(ip,'home').splitlines(),records[:1])
        self.assertFalse(any('amazonaws.com' in row or 'id.razer.com' in row for row in records))
        for dns in ('127.0.0.53',ip,'0.0.0.0','1.2.3.4\nUNSAFE'):
            with self.assertRaises((ValueError,RuntimeError)):d.network_settings(site,dns=dns)
        self.assertEqual(d.network_settings(d.network_settings(site,dns='192.168.40.11'),dns='auto'),site)
        with patch('socket.getaddrinfo') as lookup,contextlib.redirect_stdout(io.StringIO()):
            lookup.return_value=[(0,0,0,None,('1.1.1.1',443))]
            self.assertEqual(dns_lists.check_upstream(),0)
            lookup.return_value.append((0,0,0,None,(ip,443)))
            self.assertEqual(dns_lists.check_upstream(),1)
            lookup.side_effect=socket.gaierror()
            self.assertEqual(dns_lists.check_upstream(),1)

    def test_fresh_macvlan_and_cli_preview(self):
        import contextlib,management,macvlan as lan,deployment as d
        site,obj=self.lan_fixture()
        args=['--macvlan',site[lan.NETWORK],'--ip',site[lan.IP],'--upstream-dns','192.168.40.20']
        with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
            root=Path(folder)
            for target in (m,management):
                stack.enter_context(patch.object(target,'CFG',root/'.env'))
                stack.enter_context(patch.object(target,'STATE',root/'State'))
            stack.enter_context(patch.object(management,'EVIDENCE',root/'Evidence'))
            stack.enter_context(patch.object(m,'inspect',return_value=None))
            stack.enter_context(patch.object(m,'volume_exists',return_value=False))
            stack.enter_context(patch.object(lan,'network_names',return_value=[obj['Name']]))
            stack.enter_context(patch.object(lan,'inspect',return_value=obj))
            stack.enter_context(patch.object(management,'verify_sources'))
            stack.enter_context(patch.object(d,'host_zone',return_value='UTC'))
            ensure=stack.enter_context(patch.object(lan,'ensure'))
            with contextlib.redirect_stdout(io.StringIO()) as out,patch.object(m,'call') as call:
                management.main(['network',*args,'--check'])
                self.assertTrue(ensure.call_args.kwargs['preview'])
                self.assertEqual(list(root.iterdir()),[])
                management.main(['configure','--bypass','--docker-run',*args])
                self.assertNotIn('route.exe',out.getvalue())
                self.assertEqual(d.settings(management.config()),{**site,lan.UPSTREAM:'192.168.40.20'})
                self.assertEqual(management.config()['MIRROR_LAUNCH'],'run')
                call.assert_not_called()

    def test_lan_command_output(self):
        import console,contextlib,macvlan as lan
        site,_=self.lan_fixture()
        with patch.dict(os.environ,{lan.IP:site[lan.IP]}), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(console.public_urls(),0)
            self.assertIn('Macvlan LAN IPv4: '+site[lan.IP],out.getvalue())
            self.assertIn(site[lan.IP]+' razer.home.arpa',out.getvalue())
            self.assertNotIn('Routed Docker IPv4',out.getvalue())

    def test_maintenance_wait_and_log_check(self):
        from types import SimpleNamespace
        with patch.object(m,'out',side_effect=[json.dumps({'maintenance':{'state':k},'queued':False}) for k in ('running','idle')]),patch.object(m.time,'sleep') as sleep:
            m.idle(m.NAME,wait=90)
            sleep.assert_called_once()
        with patch.object(m,'call',return_value=SimpleNamespace(returncode=0,stdout=b'2026-12-21 12:28:25 UTC | INFO\n')):
            self.assertEqual(m.log_check('100'),0)
        with patch.object(m,'call',return_value=SimpleNamespace(returncode=0,stdout=b'\x01\x01\n21 12:28:25 UTC\n')):
            self.assertEqual(m.log_check('100'),1)

    def test_review_requires_untouched_stage(self):
        import deployment
        with tempfile.TemporaryDirectory() as root:
            stage=Path(root)/'Razer_Docked_Stage.abc123'
            stage.mkdir(mode=0o700)
            self.assertEqual(deployment.stage_digest(stage,set()),'empty')
            with self.assertRaises(RuntimeError):deployment.stage_digest(stage,{stage/'mounted'})
            (stage/'.env').write_text('private')
            with self.assertRaises(RuntimeError):deployment.stage_digest(stage,set())
            for name in ('Razer-Docked-Private-Backup','dns-stack','containerd','Razer_Docker_v020_TLS.abcdef'):
                self.assertIsNone(deployment.STAGE.fullmatch(name))

    def test_invalid_prefix(self):
        c=self.conf();c['MIRROR_VOLUME_PREFIX']='../../etc'
        with self.assertRaises(RuntimeError):m.validate(c)
    def test_configuration_keys(self):
        extra=self.conf();extra['UNRECOGNIZED_SETTING']='x'
        missing=self.conf();del missing['MIRROR_VOLUME_PREFIX']
        for config in (extra,missing):
            with self.subTest(keys=sorted(config)),self.assertRaisesRegex(RuntimeError,'unexpected or missing config key'):
                m.validate(config)
    def test_optional_port(self):
        c=self.conf();self.assertEqual(m.validate({**c,'MIRROR_PORTAL_PORT':'19444'})['MIRROR_PORTAL_PORT'],'19444')
        for bad in ('80','65536','1:2','0','abcd'):
            with self.assertRaises(RuntimeError):m.validate({**c,'MIRROR_PORTAL_PORT':bad})
    def test_delay(self):
        c=self.conf();c['MIRROR_MAINTENANCE_DELAY']='0'
        with self.assertRaises(RuntimeError):m.validate(c)
    def test_duplicate_config(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'.env';p.write_text('X=1\nX=2\n')
            with self.assertRaises(RuntimeError):m.read_config(p)
    def test_compose_external(self):
        c=self.conf();c['MIRROR_VOLUME_PREFIX']='foreign-test'
        with patch.object(m,'call') as call:
            m.compose(c,'config','-q');self.assertIn(m.ROOT/'compose.yaml',call.call_args.args);self.assertEqual(call.call_args.args.count('-f'),1);self.assertEqual(call.call_args.kwargs['env']['MIRROR_VOLUME_PREFIX'],c['MIRROR_VOLUME_PREFIX'])
    def test_compose_fresh(self):
        with patch.object(m,'call') as call,patch.object(m,'STATE',Path('/nonexistent')):
            m.compose(self.conf(),'config','-q');self.assertIn(m.ROOT/'compose.yaml',call.call_args.args)
    def test_no_other_volume_users(self):
        with patch.object(m,'users',return_value={'other'}):
            with self.assertRaises(RuntimeError):m.quiet(self.conf())
    def test_snapshot_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a';b=Path(d)/'b';a.mkdir();b.mkdir()
            (a/'Resources.sha256').write_text('a');(b/'Resources.sha256').write_text('b')
            with self.assertRaises(RuntimeError):m.compare(a,b)

class ArchiveSafety(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a';b=Path(d)/'b';a.mkdir();b.mkdir();(a/'sub').mkdir();(a/'sub'/'data').write_bytes(b'abc');(a/'.private').write_bytes(b'def');buf=io.BytesIO();v.backup(a,buf);buf.seek(0);v.restore(b,buf);self.assertEqual((b/'sub'/'data').read_bytes(),b'abc');self.assertEqual((b/'.private').read_bytes(),b'def');self.assertEqual((b/'.private').stat().st_mode&0o777,0o600)
    def test_verified_volume_tree_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a';b=Path(d)/'b';a.mkdir();b.mkdir();(a/'empty').mkdir();(a/'sub').mkdir();(a/'sub'/'data').write_bytes(b'abc');(a/'.private').write_bytes(b'def');(a/'zero').touch()
            buf=io.BytesIO();v.backup(a,buf);buf.seek(0);v.restore(b,buf);buf.seek(0)
            self.assertEqual(v.verify(b,buf),{'files':3,'directories':2,'bytes':6})
    def test_verified_volume_rejects_same_size_corruption(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a';b=Path(d)/'b';a.mkdir();b.mkdir();(a/'x').write_bytes(b'abc');buf=io.BytesIO();v.backup(a,buf);buf.seek(0);v.restore(b,buf);(b/'x').write_bytes(b'xyz');buf.seek(0)
            with self.assertRaisesRegex(ValueError,'digest differs'):v.verify(b,buf)
    def test_verified_volume_rejects_missing_extra_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a';b=Path(d)/'b';a.mkdir();b.mkdir();(a/'x').write_bytes(b'abc');buf=io.BytesIO();v.backup(a,buf);buf.seek(0);v.restore(b,buf)
            (b/'extra').touch();buf.seek(0)
            with self.assertRaisesRegex(ValueError,'unexpected restored volume entries'):v.verify(b,buf)
            (b/'extra').unlink();(b/'x').unlink();buf.seek(0)
            with self.assertRaisesRegex(ValueError,'missing'):v.verify(b,buf)
            (b/'x').symlink_to(a/'x');buf.seek(0)
            with self.assertRaisesRegex(ValueError,'entry type'):v.verify(b,buf)
    def test_socket_skipped(self):
        with tempfile.TemporaryDirectory() as d, socket.socket(socket.AF_UNIX) as s:
            s.bind(str(Path(d)/'sock'));buf=io.BytesIO();v.backup(Path(d),buf);buf.seek(0)
            with tarfile.open(fileobj=buf) as tar:self.assertEqual(tar.getnames(),[])
    def test_symlink_backup_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'link').symlink_to('/etc/passwd')
            with self.assertRaises(ValueError):v.backup(p,io.BytesIO())
    def bad(self,name,typ=tarfile.REGTYPE):
        with tempfile.TemporaryDirectory() as d:
            buf=io.BytesIO()
            with tarfile.open(fileobj=buf,mode='w') as tar:
                info=tarfile.TarInfo(name);info.type=typ;info.linkname='/etc/passwd';tar.addfile(info)
            buf.seek(0)
            with self.assertRaises(ValueError):v.restore(Path(d),buf)
    def test_traversal(self):self.bad('../escape')
    def test_absolute(self):self.bad('/etc/passwd')
    def test_link(self):self.bad('link',tarfile.SYMTYPE)
    def test_nonempty(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'existing').touch()
            with self.assertRaises(ValueError):v.restore(p,io.BytesIO())


import contextlib, hashlib, io, json, os, socket, subprocess, tarfile, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import console as cli, storage as ctl, volume_archive as arc
from tools import verify_tls as client

class Console(unittest.TestCase):
    def test_coverage(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'coverage.json';p.write_text(json.dumps(dict(sweep=1,universe_count=1727,remaining=959,batch_attempts=128)))
            result=cli.coverage(p);self.assertEqual((result['attempted'],result['attempted_percent'],result['remaining_percent']),(768,44.47,55.53))
    def test_no_coverage(self):self.assertEqual(cli.coverage(Path('/nonexistent'))['state'],'not_started')
    def test_bad_coverage(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'coverage.json';p.write_text(json.dumps(dict(sweep=1,universe_count=3,remaining=4,batch_attempts=1)))
            with self.assertRaises(ValueError):cli.coverage(p)
    def test_settings_and_scope(self):
        with patch.object(cli.usage,'configure') as configure,contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(['firmware','scope','full']),2)
            self.assertIn('razer recovery scope full',err.getvalue())
            configure.assert_not_called()
            self.assertEqual(cli.main(['recovery','scope','full']),0)
            configure.assert_called_once_with(scope='full')
            self.assertEqual(cli.main(['settings']),0)
            self.assertIn('Data Farm > Settings',out.getvalue())
            for service in ('pihole','adguard'):
                for mode in ('allow','block'):
                    self.assertEqual(cli.main(['settings',service,mode]),0)
    def test_help(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(cli.main(['help','--all']),0)
        self.assertIn('razer settings',out.getvalue());self.assertNotIn('coverage-list',out.getvalue())
    def test_config_allowlist(self):
        with patch.dict(os.environ,{'SECRET_TOKEN':'never','MIRROR_RECOVERY_MODE':'offline','UNSUPPORTED_SETTING':'synthetic'}),contextlib.redirect_stdout(io.StringIO()) as out:cli.main(['config'])
        self.assertNotIn('SECRET_TOKEN',out.getvalue());self.assertNotIn('UNSUPPORTED_SETTING',out.getvalue());self.assertIn('offline',out.getvalue().lower())
    def test_maintenance_queues(self):
        with patch.object(cli.service,'request_maintenance',return_value=0) as fn:
            self.assertEqual(cli.main(['maintenance']),0);fn.assert_called_once()
    def test_retired_commands_rejected(self):
        with patch.object(cli.service,'request_maintenance') as queue,patch.object(cli.service,'audit') as audit,contextlib.redirect_stderr(io.StringIO()):
            for name in ('download','audit'):
                with self.subTest(command=name),self.assertRaises(SystemExit) as error:cli.main([name])
                self.assertEqual(error.exception.code,2)
            queue.assert_not_called();audit.assert_not_called()
    def test_removed_console_commands_rejected(self):
        for action in ('health','coverage','domains','domains-scan','domains-dns'):
            with self.subTest(action=action),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                cli.main([action])

class ArchiveEstimation(unittest.TestCase):
    def test_exact_estimate_and_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'input';root.mkdir();(root/'long').mkdir();(root/'long'/('a'*130)).write_bytes(b'x'*513);(root/'ü').write_bytes(b'y'*1000);(root/'empty').touch();os.link(root/'ü',root/'hardlink')
            data=io.BytesIO();arc.backup(root,data);self.assertEqual(arc.estimate(root),len(data.getvalue()));data.seek(0);target=Path(d)/'out';target.mkdir();arc.restore(target,data);self.assertEqual((target/'hardlink').read_bytes(),b'y'*1000);self.assertEqual((target/'long'/('a'*130)).read_bytes(),b'x'*513)
    def test_empty(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);data=io.BytesIO();arc.backup(p,data);self.assertEqual(arc.estimate(p),len(data.getvalue()))
    def test_socket(self):
        with tempfile.TemporaryDirectory() as d,socket.socket(socket.AF_UNIX) as s:
            s.bind(str(Path(d)/'s'));data=io.BytesIO();arc.backup(Path(d),data);self.assertEqual(arc.estimate(Path(d)),len(data.getvalue()));data.seek(0)
            with tarfile.open(fileobj=data) as t:self.assertEqual(t.getnames(),[])
    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'link').symlink_to('/etc/passwd')
            with self.assertRaises(ValueError):arc.estimate(p)
            with self.assertRaises(ValueError):arc.backup(p,io.BytesIO())

class Backup(unittest.TestCase):
    def test_preflight_space(self):
        with tempfile.TemporaryDirectory() as d,patch.object(ctl,'archive_helper',return_value=SimpleNamespace(stdout='10240')),patch.object(ctl,'free_parent',return_value=1):
            with self.assertRaisesRegex(RuntimeError,'insufficient'):ctl.preflight({},Path(d)/'target',False)
            self.assertFalse((Path(d)/'target').exists())
    def test_preflight_pass(self):
        with tempfile.TemporaryDirectory() as d,patch.object(ctl,'archive_helper',return_value=SimpleNamespace(stdout='10240')),patch.object(ctl,'free_parent',return_value=ctl.RESERVE+9*10240):
            self.assertEqual(ctl.preflight({},Path(d)/'target',False)['archive_bytes'],9*10240)
    def test_preflight_refuse_existing(self):
        with tempfile.TemporaryDirectory() as d,patch.object(ctl,'archive_helper') as helper:
            with self.assertRaises(RuntimeError):ctl.preflight({},Path(d),False)
            helper.assert_not_called()
    def test_failed_stream_not_published(self):
        def fail(*a,**kw):kw['stdout'].write(b'partial');raise OSError('disk full')
        with tempfile.TemporaryDirectory() as d,patch.object(ctl.m,'quiet'),patch.object(ctl,'archive_helper',side_effect=fail),contextlib.redirect_stderr(io.StringIO()),contextlib.redirect_stdout(io.StringIO()):
            dest=Path(d)/'backup'
            with self.assertRaises(OSError):ctl.export_archives({},dest)
            self.assertFalse(dest.exists());stages=list(Path(d).glob('.backup.incomplete-*'));self.assertEqual(len(stages),1);self.assertFalse((stages[0]/'SHA256.txt').exists())
    def test_publish_manifest(self):
        def write(*a,**kw):kw['stdout'].write(b'stream')
        with tempfile.TemporaryDirectory() as d,patch.object(ctl.m,'quiet'),patch.object(ctl,'archive_helper',side_effect=write),contextlib.redirect_stdout(io.StringIO()):
            dest=Path(d)/'backup';ctl.export_archives({},dest);self.assertEqual(len((dest/'SHA256.txt').read_text().splitlines()),9);self.assertEqual(dest.stat().st_mode&0o777,0o700)
    def test_targeted_helper_cleanup(self):
        with patch.object(ctl.uuid,'uuid4',return_value=SimpleNamespace(hex='abc')),patch.object(ctl.m,'helper',side_effect=OSError('write failed')),patch.object(ctl.m,'inspect',return_value={'Id':'id','Config':{'Labels':{'org.razer.mirror.backup':'abc'}}}),patch.object(ctl.m,'call') as call:
            with self.assertRaises(OSError):ctl.archive_helper({},'resources','backup')
            call.assert_called_once_with('rm','-f','id')
    def test_no_cleanup_unrelated(self):
        with patch.object(ctl.uuid,'uuid4',return_value=SimpleNamespace(hex='abc')),patch.object(ctl.m,'helper'),patch.object(ctl.m,'inspect',return_value={'Id':'id','Config':{'Labels':{'org.razer.mirror.backup':'different'}}}),patch.object(ctl.m,'call') as call:ctl.archive_helper({},'resources','estimate');call.assert_not_called()
    def test_failed_preflight_no_stop(self):
        with patch.object(ctl.m,'assert_prepared'),patch.object(ctl.m,'inspect',return_value={'Id':'id','State':{'Running':True}}),patch.object(ctl.m,'active'),patch.object(ctl.m,'users',return_value={'id'}),patch.object(ctl.m,'idle'),patch.object(ctl,'preflight',side_effect=RuntimeError('space')),patch.object(ctl.m,'call') as call:
            with self.assertRaises(RuntimeError):ctl.backup({},Path('/unused'))
            call.assert_not_called()
    def test_resume_on_failed_backup(self):
        with patch.object(ctl.m,'assert_prepared'),patch.object(ctl.m,'inspect',return_value={'Id':'id','State':{'Running':True}}),patch.object(ctl.m,'active'),patch.object(ctl.m,'users',return_value={'id'}),patch.object(ctl.m,'idle'),patch.object(ctl.m,'quiet'),patch.object(ctl,'preflight'),patch.object(ctl.m,'snapshot'),patch.object(ctl,'export_archives',side_effect=OSError('full')),patch.object(ctl.m,'call') as call,patch.object(ctl.m,'wait_ready'),contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(OSError):ctl.backup({},Path('/unused'))
            self.assertEqual([x.args for x in call.call_args_list],[('stop','-t','90','id'),('start','id')])

class Client(unittest.TestCase):
    def test_explicit_ca_context(self):
        import argparse, ssl
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'ca';p.write_bytes(b'correct');sha=hashlib.sha256(b'correct').hexdigest();args=SimpleNamespace(server='mirror.example.invalid',ca=p,ca_sha256=sha)
            with patch.object(client.ssl,'SSLContext') as context:
                endpoint,ctx=client.verified_client_args(argparse.ArgumentParser(),args)
                self.assertEqual(endpoint,args.server);context.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT);ctx.load_verify_locations.assert_called_once_with(cafile=str(p));self.assertEqual(ctx.minimum_version,ssl.TLSVersion.TLSv1_2)
    def test_no_trust_without_pin(self):
        import argparse
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'ca';p.write_bytes(b'wrong');args=SimpleNamespace(server='mirror.example.invalid',ca=p,ca_sha256='0'*64)
            with patch.object(client.ssl,'SSLContext') as context,contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):client.verified_client_args(argparse.ArgumentParser(),args)
            context.assert_not_called()
    def test_explicit_missing_no_fallback(self):
        import argparse
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'Razer_CA.crt';p.write_bytes(b'correct');args=SimpleNamespace(server='mirror.example.invalid',ca=p.with_name('missing'),ca_sha256=hashlib.sha256(b'correct').hexdigest())
            with patch.object(client.ssl,'SSLContext') as context,contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):client.verified_client_args(argparse.ArgumentParser(),args)
            context.assert_not_called()

class BypassIsolation(unittest.TestCase):
    def test_fresh_bypass_and_foreign_prefix_refused(self):
        import management
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d,patch.object(management,'CFG',Path(d)/'.env'),patch.object(m,'inspect',return_value=None),patch.object(m,'volume_exists',return_value=False):
            for prefix in ('foreign-test','unrelated-test'):
                with self.assertRaises(RuntimeError):management.configure(SimpleNamespace(prefix=prefix,portal_port=None,bypass=True))
            management.configure(SimpleNamespace(prefix=m.PROJECT,portal_port=None,bypass=True))
            c=management.config();self.assertEqual(c['MIRROR_RECOVERY_MODE'],'bypass');self.assertEqual(c['MIRROR_VOLUME_PREFIX'],'razer-synapse4-docked');self.assertEqual(m.IMAGE,'razer-synapse4-docked:0.20')
