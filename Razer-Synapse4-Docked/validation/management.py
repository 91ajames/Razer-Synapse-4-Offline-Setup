"""Management functionality validation."""
from validation import APPLICATION_DIR


import contextlib, hashlib, io, json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch, Mock
import management as m
import console
import service

class Management(unittest.TestCase):
    def test_validation_package_layout(self):
        """Check the files copied into the image against the registered suites."""
        from source_layout import CURRENT_REQUIRED
        folder = Path(__file__).resolve().parent
        registered = {'__init__.py'}
        for suite in m.SUITES:
            for target in suite:
                package, module, _ = target.split('.', 2)
                self.assertEqual(package, 'validation', target)
                registered.add(module + '.py')
        required = {Path(p).name for p in CURRENT_REQUIRED if p.startswith('validation/')}
        self.assertSetEqual(required, registered)
        self.assertSetEqual({p.name for p in folder.glob('*.py')}, registered)
        for name in sorted(registered):
            path = folder / name
            self.assertTrue(path.is_file() and not path.is_symlink() and os.access(path, os.R_OK), str(path))

    def test_device_reference_boundaries(self):
        import copy,re
        from tools import device_inventory as inv, device_catalogue as cat
        from tools import device_references as ref, device_firmware as fw, device_guides as g
        view=copy.deepcopy(inv.snapshot())
        cat.attach(view)
        d=view['devices']
        self.assertEqual((len(d),view['meta']['models']),(674,516))
        self.assertEqual({k:d[k]['model'] for k in ['0014','0056','0049','0206']},
                         {'0014':'0013','0056':'0048','0049':'0049','0206':'0206'})
        self.assertEqual(set(ref.LOCAL_ONLY),set('052A 0601 0A25 0A26 0A27 0A32 0A34'.split()))
        self.assertEqual((len(ref.OPTIONS),sum(map(len,ref.OPTIONS.values())),len({d[k]['model'] for k in ref.OPTIONS})),(68,152,45))
        self.assertIn('00A4',str(d['00AB']['unconfirmed']))
        self.assertIn('Bluetooth DPI stages',str(d['00AC']['connection_info']))
        self.assertNotIn('00A4',str(d['00AC'].get('unconfirmed')))
        self.assertEqual((len(ref.USB),len(set(p for p,_ in ref.USB.values()))),(8,5))
        for alias,(pid,role) in ref.USB.items():
            self.assertNotIn(alias,d)
            self.assertEqual(d[pid]['usb_search'][alias],role)
        self.assertEqual(len(ref.LAYOUTS),63)
        self.assertEqual([sum(len(re.findall(r'[0-9]+',values[i])) for values in ref.LAYOUTS.values()) for i in (0,1)],[111,82])
        self.assertEqual((len(ref.COOLING),view['comparison']['static_models']),(24,9))
        self.assertEqual((len(ref.MANUALS),len(ref.EDITION_REVIEW)),(49,38))
        pending={url for _,url in ref.EDITION_REVIEW}
        self.assertEqual(len(pending|set(ref.MANUALS.values())|{g.PREFIX+p for p in g.PATHS.values()}),92)
        for ids,url in ref.EDITION_REVIEW:
            self.assertNotIn(g.files.from_url(url),g.GUIDE_IDS)
            for pid in ids.split():
                self.assertIn(('Guide edition',url),d[pid]['unconfirmed'])
        for pid,url in ref.MANUALS.items():
            self.assertEqual(d[pid]['details']['Guide'],url)
            self.assertEqual(g.GUIDE_IDS[g.files.from_url(url)],pid)
        regular,manual=fw.catalog(),fw.catalog(manual=True)
        self.assertEqual(set(manual)-set(regular),{int(pid,16) for pid,row in ref.ARTICLES.items() if row[0]=='Candidate'})
        self.assertEqual(len(manual)-len(regular),33)
        self.assertEqual(len(regular),60)
        self.assertTrue(all(fw.resolve_id(f'{model:04X}')==model for model in set(manual)-set(regular)))
        with patch.object(fw,'local_reader',return_value=lambda url:None), patch.object(fw,'saved',return_value={}), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(fw.main(['02A7']),0)
            self.assertIn(fw.product_path(0x02A7),output.getvalue())
        for pid,(status,*_) in ref.ARTICLES.items():
            if status in ('Hold','Review'):
                self.assertNotIn('article',d[pid])
                self.assertIn('Firmware',str(d[pid]['unconfirmed']))
        self.assertEqual(sum(row[0]=='Hold' for row in ref.ARTICLES.values()),11)
        self.assertEqual(sum(row[0]=='Review' for row in ref.ARTICLES.values()),21)
        self.assertNotIn('usb_search',inv.snapshot()['devices']['0D03'])

    def test_complete_catalog_without_activity(self):
        from tools import device_inventory as inv, device_catalogue as dc
        data=json.loads(inv.INDEX)
        dc.attach(data)
        c=data['discovery']
        self.assertEqual((len(c['hardware_ids']),len(c['directories'])),(243,60))
        self.assertEqual(c['alternate_names'],86)
        self.assertIn('faker edition',inv.search_terms(data['devices']['00C1']))
        self.assertEqual((c['original_manifests'],c['manifest_urls'],c['unique_manifests']),(301,300,295))
        self.assertEqual((len(c['binary_urls']),c['preserved_binaries'],c['sha256_matched'],c['md5_matched']),(205,198,181,11))
        self.assertEqual((len(data['devices']),c['models_with_records']),(674,61))
        self.assertTrue(set(c['directories'])<=set(c['hardware_ids'])<=data['devices'].keys())
        self.assertEqual(sum(r['directory'] for r in data['devices'].values()),60)
        self.assertEqual(len({r['model'] for r in data['devices'].values()}),516)
        self.assertNotIn('model_records',inv.snapshot()['devices']['0083'])
        for k,r in data['devices'].items():
            self.assertTrue(all(data['devices'][p]['model']==r['model'] for p in r['connections']))
            self.assertTrue(set(r['packages'])<=set(r['direct_records'])<=set(r['model_records']))
            self.assertFalse(set(r['references'])&set(r['model_records']))
        self.assertTrue(data['devices']['0083']['directory'])
        self.assertFalse(data['devices']['0082']['directory'])
        self.assertLess(len(data['devices']['0082']['direct_records']),len(data['devices']['0082']['model_records']))
        self.assertEqual(data['devices']['0082']['model_records'],data['devices']['0083']['model_records'])
        self.assertNotEqual(data['devices']['00AA']['features'],data['devices']['00AC']['features'])
        self.assertTrue(any('PID0266Drv_v0.1.5.0.exe' in data['files'][h]['names'] for h in data['devices']['02A6']['references']))
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(m.main(['devices','--discovery','--json']),0)
        self.assertEqual(json.loads(out.getvalue())['discovery'],c)

    def test_manifest_declarations_round_trip(self):
        from tools import device_inventory as inv, device_catalogue as dc
        data=json.loads(inv.INDEX)
        dc.attach(data)
        files=data['files']
        self.assertEqual(sum(len(f.get('declarations',())) for f in files.values()),458)
        for source,f in files.items():
            for i,h,j,path,v in f.get('declarations',()):
                target=files[h]
                self.assertEqual(f['kind'],'manifest')
                self.assertIn(f['urls'][i],target['sources'])
                self.assertIn(h,data['discovery']['binary_urls'][target['urls'][j]])
                self.assertIn(v,target['declared'])
                self.assertIn([source,i,j,path,v],target['declared_in'])

    def test_separate_retry_schedule(self):
        import management_display as display
        state=dict(supervisor={'mode':'bypass'},maintenance={'state':'idle','next_retry_epoch':86400})
        text=display.render('status',state)
        self.assertIn('Next recovery retry',text)
        self.assertIn('1970-01-02 00:00:00 UTC',text)
        self.assertIn('Next maintenance',text)
        state['maintenance'].update(state='running',current={'trigger':'retry'})
        self.assertIn('Recovery retry',display.render('status',state))
        state['supervisor']['mode']='offline'
        self.assertNotIn('recovery retry',display.render('status',state).lower())

    def test_client_routes(self):
        from tools import device_checks as checks
        import log_display
        self.assertEqual(set(checks.BLOCKED),log_display.OFFLINE_HOSTS)
        with patch.object(checks.verify_tls,'DirectHTTPS') as connect, \
             patch.object(checks.verify_tls,'address_set',return_value={'127.0.0.1'}) as dns:
            with self.assertRaises(ValueError):
                checks.network('192.0.2.1')
            connect.assert_not_called()
            conn=connect.return_value
            self.assertTrue(checks.network('127.0.0.1')['pass'])
            conn.request.assert_not_called()
            dns.assert_not_called()
            response=conn.getresponse.return_value
            response.status=403
            response.read.return_value=b''
            results=checks.network('127.0.0.1',True,True)
            self.assertTrue(results['pass'])
            self.assertEqual(len(results['rows']),27)
            self.assertTrue(log_display.DOWNLOAD_HOSTS <= {r['host'] for r in results['rows']})
            self.assertEqual(conn.request.call_count,17)
            response.read.return_value=b'a'
            self.assertFalse(checks.network('127.0.0.1',False,True)['pass'])
            dns.return_value={'127.0.0.1','192.0.2.1'}
            self.assertFalse(checks.network('127.0.0.1',True)['pass'])
            conn.connect.side_effect=OSError()
            self.assertFalse(checks.network('127.0.0.1')['pass'])

    def test_publisher_scope(self):
        from tools import device_checks as checks
        with tempfile.TemporaryDirectory() as base:
            root=Path(base)
            files={}
            for kind in ('manufacturer','historical','quarantine','manifest'):
                file=root/(kind+' [1].exe')
                file.write_bytes(kind.encode())
                files[hashlib.sha256(file.read_bytes()).hexdigest()]=dict(kind=kind,bytes=len(kind),names=[file.name])
            original=root/'manufacturer [1].exe'
            with patch.object(checks,'signature',return_value=('Valid','Publisher')) as signature:
                result=checks.publishers(root,files)
                signature.assert_called_once_with(original)
                self.assertEqual(result['checked'],1)
                self.assertTrue(result['pass'])
                signature.return_value=('NotSigned','')
                self.assertFalse(checks.publishers(root,files)['pass'])
                def change(path):
                    path.write_bytes(b'changed')
                    return ('Valid','Publisher')
                signature.side_effect=change
                with self.assertRaises(ValueError):
                    checks.publishers(root,files)
                self.assertFalse(checks.publishers(root,files)['pass'])

    def test_directory_companions(self):
        from tools import device_inventory
        data=device_inventory.snapshot()
        refs={}
        for r in data['devices'].values():
            for entry in r['matches']:
                key=(entry['package'],entry['member'])
                self.assertEqual(refs.setdefault(key,entry['companions']),entry['companions'])
        self.assertEqual(len(refs),823)
        for (h,path),entries in refs.items():
            self.assertIn('directory',data['files'][h])
            for kind in ('cat','sys'):
                self.assertTrue(any(row['kind']==kind and row['listed'] and
                                    Path(row['path']).parent==Path(path).parent for row in entries))
        self.assertEqual(sum(any(s['listed']>1 for s in v) for v in refs.values()),250)
        self.assertEqual(sum(any(not s['listed'] for s in v) for v in refs.values()),85)
        self.assertEqual(sum(bool(x.get('nested')) for x in data['files'].values()),3)

    def test_review_only_comparison(self):
        from tools import device_archive as archive, device_inventory
        import copy
        refs=device_inventory.snapshot()['files']
        rows={h:dict(r,matching_stores=[],index=[{'url':u,'entries':[]} for u in r['urls']])
              for h,r in refs.items()}
        source={h:['archive'] for h in rows}
        live={'schema':1,'records':rows,'counts':{'total':len(rows)}}
        original=copy.deepcopy(live)
        result=archive.compare(refs,live,source)
        self.assertEqual(result,archive.compare(refs,live,source))
        self.assertEqual(live,original)
        self.assertEqual(result['total'],sum(result['counts'].values()))
        for key,n in [('quarantine',3),('historical',3),('unresolved',4),('role_review',1)]:
            self.assertEqual(result['counts'][key],n)
        normal=[h for h,v in result['records'].items() if v['decision']=='review_only']
        a,b,c,d,e=normal[:5]
        rows[a]['matching_stores']=['recovery']
        rows[b]['index'][0]['declaration_mismatch']=True
        rows[c]['index'][0]['state']='suspended'
        rows[d]['index']=[]
        del source[e]
        result=archive.compare(refs,live,source)
        self.assertEqual([result['records'][h]['decision'] for h in (a,b,c,d,e)],
            ['already_present','check_revision','suspended','incomplete_index','source_absent'])
        rows[b]['bytes']+=1
        with self.assertRaises(ValueError):
            archive.compare(refs,live,source)

    def test_private_archive_two_phase_receive(self):
        from tools import device_preserve as dp, device_archive as da
        import orchestrator, usage, operation
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            private=root/'discovery'/'device-archive'
            private.parent.mkdir()
            src=root/'folder'
            src.mkdir()
            items={}
            for i,body in enumerate((b'first public example',b'other revision')):
                digest=hashlib.sha256(body).hexdigest()
                (src/str(i)).write_bytes(body)
                items[digest]=dict(bytes=len(body),kind='manifest',names=['manifest.json'],collision=True,products=[],
                    urls=[f'https://apps.razer.com/synapse/products/{i+1}/mw/manifest.json'])
            data={'files':items}
            where={}
            keys=sorted(da.scan(items,{'archive':src},locations=where)[0])
            self.assertEqual(len(keys),2)
            rows={h:dict(r,matching_stores=[],index=[dict(url=r['urls'][0],entries=[])]) for h,r in items.items()}
            live=dict(schema=1,counts=dict(total=2),records=rows)
            review=da.compare(items,live,where)
            self.assertFalse(dp.choose(data,review))
            self.assertEqual(dp.choose(data,review,True),keys)
            for k,value in (('declaration_mismatch',True),('state','suspended'),('scope','declaration conflict')):
                rows[keys[0]]['index'][0][k]=value
                self.assertEqual(dp.choose(data,da.compare(items,live,where),True),keys[1:])
                del rows[keys[0]]['index'][0][k]
            raw=json.dumps(data).encode()
            def audit(*args):
                self.assertFalse(da.scan(items,{'discovery':private.parent})[0])
                return live
            with patch.multiple(dp,BASE=private,INDEX=raw),patch.object(usage,'control',return_value=root), \
                  patch.object(orchestrator,'freeze_acquisition',contextlib.nullcontext), \
                  patch.object(da,'audit',side_effect=audit),patch.object(da,'idle',return_value=b'idle'), \
                  patch.object(operation,'reserve'),patch('socket.create_connection',side_effect=AssertionError('network')):
                with self.assertRaises(ValueError):
                    dp.request(data,[keys[0]]*2,None,True)
                header=dp.request(data,keys,None,True)
                wire=io.BytesIO()
                dp.transmit(wire,header,where,items)
                stream=wire.getvalue()
                self.assertNotIn(str(src).encode(),stream)
                for failed in (stream[:-9],stream[:-1],stream+b'x',stream.replace(b'first public',b'false public'),
                               stream.replace(b'"revisions":true',b'"revisions":false')):
                    with self.assertRaises(ValueError):
                        dp.receive(io.BytesIO(failed))
                    self.assertFalse(dp.inventory(private,items,True))
                self.assertEqual(dp.receive(io.BytesIO(stream))['added'],2)
                self.assertEqual(dp.check()['verified'],2)
                self.assertEqual(len(da.scan(items,{'discovery':private.parent})[0]),2)
                with self.assertRaises(ValueError):
                    dp.receive(io.BytesIO(stream))
                path=dp.inventory(private,items)[keys[0]]
                self.assertFalse(path.stat().st_mode & 0o111)
                path.chmod(0o600)
                path.write_bytes(bytes(items[keys[0]]['bytes']))
                with self.assertRaises(ValueError):
                    dp.check()
                path.unlink()
                with self.assertRaises(ValueError):
                    dp.inventory(private,items)
                path.symlink_to(src/'0')
                with self.assertRaises(ValueError):
                    dp.inventory(private,items)
                (src/'0').write_bytes(b'false public example')
                with self.assertRaises(ValueError):
                    dp.transmit(io.BytesIO(),header,where,items)

    def test_private_archive_holds_and_aliases(self):
        from tools import device_preserve as dp, device_archive as da, device_inventory as inv
        data=json.loads(inv.INDEX)
        refs=data['files']
        rows={h:dict(r,matching_stores=[],index=[dict(url=u,entries=[]) for u in r['urls']]) for h,r in refs.items()}
        live=dict(schema=1,counts=dict(total=len(refs)),records=rows)
        result=da.compare(refs,live,dict.fromkeys(refs,True))
        accepted=set(dp.choose(data,result,True))
        self.assertTrue(accepted)
        self.assertFalse(any(refs[h].get('role_review') or refs[h]['kind'] not in ('manufacturer','manifest') for h in accepted))
        self.assertTrue(set(dp.choose(data,result))<accepted)
        h,i=sorted(accepted)[:2]
        refs[h]['urls'].append(refs[i]['urls'][0])
        self.assertFalse(accepted.intersection({h,i}).intersection(dp.choose(data,result,True)))

    def test_reopen_eligible_svg_once(self):
        from tools import recovery_review as review
        import retry_state as rs
        with tempfile.TemporaryDirectory() as base:
            root=Path(base)
            url='https://apps.razer.com/synapse/products/153/ui/static/media/a.svg'
            alt=url.replace('a.svg','b.svg')
            declared={'bytes':None,'sha256':None}
            key=rs.identity(url,declared)
            for i in range(3):
                rs.failure(root,url,key,100+i,'recovery_failed','svg_css_function')
                rs.failure(root,alt,'other',100+i,'upstream_403','none')
            row=dict(source=url,state='suspended',outcome='recovery_failed',detail='svg_css_function')
            snapshot=dict(scoped=[url],failed=[row])
            cat=Mock(indexed=set(),conflicts=set())
            cat.eligible.return_value=declared
            candidate=dict(verdict='accepted',relation='filename only')
            report=dict(rows=[dict(url=url,skipped=0,candidates=[candidate])])
            ok=review.retry_candidates(snapshot,cat,report)
            self.assertIn(url,ok)
            candidate['verdict']='svg_animation'
            self.assertFalse(review.retry_candidates(snapshot,cat,report))
            candidate['verdict']='accepted'
            candidate['relation']='declared size or SHA-256 differs'
            self.assertFalse(review.retry_candidates(snapshot,cat,report))
            self.assertFalse(rs.reopen_svg(root,{url:('changed','svg_css_function')}))
            self.assertEqual(rs.reopen_svg(root,ok),[url])
            self.assertEqual(rs.rows(root)[url][1],0)
            self.assertEqual(rs.rows(root)[alt][1],3)
            self.assertEqual(rs.failure(root,url,key,500,'recovery_failed','svg_css_function')[0],3)
            self.assertFalse(rs.reopen_svg(root,ok))
            self.assertFalse(rs.eligible(rs.rows(root)[url],key,1000000))
            rs.clear(root,url)
            self.assertNotIn(url,rs.rows(root))

    def test_reconcile_maintenance_day(self):
        import sqlite3, farm_maintenance as fm
        from tools import recovery_review as review
        with contextlib.closing(sqlite3.connect(':memory:')) as db:
            db.executescript(fm.SCHEMA)
            stamp=1704110400
            date=fm.local_date(stamp).isoformat()
            for i,(kind,n) in enumerate((('retry',3),('recovery',1),('manual',0))):
                db.execute("INSERT INTO farm_runs(stamp,began,trigger,result,recovered) VALUES(?,?,?,'pass_finished',?)",
                           (str(i),stamp,kind,n))
            view={'last':{'began':stamp},'days':{date:dict(retry=1,recovery=1,manual=1)},'recovered_files':{date:4}}
            result=review.reconcile_day(db,view)
            self.assertTrue(result['match'])
            self.assertEqual((result['retry'],result['recovered']),(1,4))
            view['recovered_files'][date]=1
            self.assertFalse(review.reconcile_day(db,view)['match'])
            db.execute('UPDATE farm_runs SET recovered=NULL')
            self.assertIsNone(review.reconcile_day(db,view)['recovered'])

    def test_reconcile_report_pair(self):
        import sqlite3,time,data_farm as farm,farm_maintenance as fm
        with tempfile.TemporaryDirectory() as base, patch.object(farm,'BASE',Path(base)), \
             patch.object(farm,'suspension_summary',return_value=(0,[])),contextlib.redirect_stdout(io.StringIO()):
            root=Path(base)
            stamp=int(time.time())-5
            with contextlib.closing(sqlite3.connect(root/'activity.sqlite3')) as db,db:
                db.executescript(fm.SCHEMA)
                db.execute("INSERT INTO farm_runs(stamp,began,trigger,result,recovered) VALUES('a',?,'retry','pass_finished',2)",(stamp,))
                traffic=dict(updated=stamp,maintenance=fm.report(db,root,stamp))
            (root/'traffic.json').write_text(json.dumps(traffic))
            def compare(time_value,count):
                (root/'resources.json').write_text(json.dumps(dict(updated=time_value,suspended=count,suspension_reasons=[])))
                return console.main(['recovery','reconcile'])
            self.assertEqual(compare(stamp,0),0)
            self.assertEqual(compare(stamp,1),1)
            self.assertEqual(compare(stamp-1,0),2)

    def test_recovery_local_review(self):
        from tools import recovery_review as review
        raw=b'<svg><animate attributeName="fill" from="red" to="blue" dur="2s"/></svg>'
        valid=b'<svg><animate attributeName="opacity" from="0" to="1" dur="2s"/></svg>'
        self.assertEqual(review.explain(valid)[0],'accepted')
        self.assertEqual(review.explain(raw)[0],'svg_animation')
        self.assertEqual(review.explain(b'<svg><path fill="var(--ink)"/></svg>'),('svg_css_function',['var()']))
        kind,hints=review.explain(b'<svg><use href="https://example.invalid/secret"/></svg>')
        self.assertEqual(kind,'svg_external_content')
        self.assertNotIn('secret',str(hints))
        self.assertNotEqual(review.explain(b'<!DOCTYPE svg><svg/>')[0],'accepted')
        u='https://apps.razer.com/synapse/products/153/ui/static/media/x.1234.svg'
        other='https://apps.razer.com/synapse/dashboard/static/media/x.1234.svg'
        hidden='https://apps.razer.com/synapse/products/153/ui/static/media/x.1234.svg?private'
        row=dict(source=u,state='suspended',detail='svg_animation',outcome='recovery_failed')
        view=dict(scope='requested',scoped=[u,hidden],missing=[u,hidden,other],
                  failed=[row,dict(row,source=other),dict(row,source=hidden,detail='unknown input')])
        self.assertEqual(review.summary(view)['outside'],1)
        self.assertNotIn('unknown input',str(review.summary(view)))
        cat=Mock()
        cat.eligible.return_value={'bytes':None,'sha256':None}
        digest=hashlib.sha256(raw).hexdigest()
        inv=Mock(index={other:dict(source=other,bytes=len(raw),sha256=digest)})
        inv.body.return_value=('verified',raw)
        inv.stable.return_value=True
        with patch('socket.create_connection',side_effect=AssertionError('network')):
            result=review.inspect_local(view,cat,inv)
        self.assertEqual(result['targets'],1)
        item=result['rows'][0]['candidates'][0]
        self.assertEqual(item['relation'],'filename only')
        self.assertTrue(item['same_reason'])
        inv.index[other]['sha256']='0'*64
        self.assertFalse(review.inspect_local(view,cat,inv)['rows'][0]['candidates'])
        inv.stable.return_value=False
        with self.assertRaises(ValueError):
            review.inspect_local(view,cat,inv)

    def test_archive_distinguishes_hashes_from_names_and_index_rows(self):
        from tools import device_archive as archive
        import zipfile
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            one=root/'package.zip'
            with zipfile.ZipFile(one,'w') as z:
                z.writestr('Driver/x64/model.inf',b'test')
                z.writestr('test.sys',b'xyz')
                z.writestr('../outside.dll',b'never write a member')
            raw=one.read_bytes()
            h=hashlib.sha256(raw).hexdigest()
            row={'bytes':len(raw),'kind':'manufacturer','urls':['https://apps.razer.com/example.zip']}
            found,review=archive.scan({h:row},{'data':root},True)
            self.assertEqual(found,{h:['data']})
            self.assertEqual(review[h]['entry_types']['.inf'],1)
            self.assertNotIn('../outside.dll',review[h]['selected_members'])
            self.assertEqual(list(root.iterdir()),[one])
            original={'source':row['urls'][0],'sha256':'0'*64,'bytes':len(raw)}
            recovery=dict(original,sha256=h)
            status=archive.evidence(row,h,{original['source']:original},{original['source']:recovery},{})
            self.assertEqual([x['match'] for x in status[0]['entries']],[False,True])
            one.write_bytes(bytes(len(raw)))
            self.assertFalse(archive.scan({h:row},{'data':root})[0])
            (root/'link').symlink_to(one)
            with self.assertRaises(ValueError):archive.scan({h:row},{'data':root})

    def test_device_live_command_uses_only_request_history(self):
        from tools import device_inventory as inv, device_resources
        from unittest.mock import patch
        day='2026-01-02'
        with patch.object(device_resources,'server_activity',return_value=({'02A6':{'served':day}},set())), \
                patch.object(inv,'reference_bytes',return_value=inv.INDEX), patch.object(inv.device_archive,'attach'):
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(console.main(['devices','--observed','--json']),0)
            result=json.loads(out.getvalue())
            self.assertEqual(set(result['devices']),{'02A6'})
            self.assertEqual(result['server_models']['02A6'],{'served':day})
            self.assertNotIn('observations',result['devices']['02A6'])
        with patch.object(m,'config',return_value={}), patch.object(m.core,'active'), patch.object(m.core,'call') as launch:
            launch.return_value.returncode=0
            self.assertEqual(m.main(['devices','--observed']),0)
            launch.assert_called_once_with('exec',m.NAME,'razer','devices','--observed',check=False)

    def test_connection_evidence_and_archive_isolation(self):
        from tools import device_inventory as inv, device_archive as archive
        data=inv.snapshot()
        self.assertEqual(sum('Synapse 2' in r['catalogs'] for r in data['devices'].values()),109)
        self.assertEqual(sum('Synapse 4' in r['catalogs'] for r in data['devices'].values()),336)
        self.assertEqual({h for h,r in data['files'].items() if r['kind']=='historical' and r['family']=='firmware'},
                         {h for h,r in data['files'].items() if r['kind']=='historical'})
        self.assertTrue(all(r['association'].startswith('Filename') for r in data['files'].values() if r['kind']=='historical'))
        self.assertTrue(all(m['architecture']=='x64' for r in data['devices'].values() for m in r['matches']))
        self.assertTrue(all('PID0266Drv_v0.1.5.0.exe' not in r['names'] for r in archive.select(data,'02A6').values()))


    def test_device_archive_delivery(self):
        import http.client, threading
        from http.server import HTTPServer
        import recovery, host_policy, server
        from tools import device_delivery as delivery, device_preserve as store
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            url='https://apps.razer.com/synapse/products/170/mw/manifest.json'
            binary='https://app-assets.razer.com/files/synapse/devices/170/1.0.0.0/driver.exe'
            original=b'{"version":"1.0.0.0"}'
            body=b'fixture data'
            h,b=[hashlib.sha256(buf).hexdigest() for buf in (original,body)]
            items={h:dict(kind='manifest',urls=[url],bytes=len(original)),
                   b:dict(kind='manufacturer',urls=[binary],bytes=len(body))}
            table=delivery.routes(items)
            self.assertEqual(table,{url:h,binary:b})
            for flag in ({'kind':'historical'},{'role_review':True},{'kind':'quarantine'},
                         {'kind':'unresolved'},{'urls':[binary+'?test']},{'expected':'a'*64}):
                self.assertNotIn(b,delivery.routes({b:{**items[b],**flag}}).values())
            self.assertFalse(delivery.routes({h:items[h],b:items[h]}))
            base=root/'device-archive'
            batch=base/store.key_for(items)
            batch.mkdir(parents=True)
            (batch/h).write_bytes(original)
            (batch/b).write_bytes(body)
            catalog=recovery.Catalog(root,root/'recovery',root/'graph.json')
            catalog.rows={url:dict(sha256=h,bytes=len(original)),binary:dict(sha256=b,bytes=len(body))}
            with patch.object(store,'BASE',base),patch.object(delivery,'reference',return_value=(items,table)), \
                    patch.object(delivery,'declarations',return_value=catalog), \
                    patch.object(host_policy,'BASE_RESOURCE_RESOLVER',return_value=None) as prior, \
                    patch.object(server,'resolve',host_policy.typed_resolve), \
                    HTTPServer(('127.0.0.1',0),server.Handler) as listener:
                self.assertEqual(delivery.summary()['urls'],2)
                self.assertFalse(recovery.missing_candidates(catalog))
                catalog.conflicts.add(url)
                self.assertNotIn(url,delivery.ready())
                catalog.conflicts.clear()
                catalog.rows[url]['sha256']=b
                self.assertNotIn(url,delivery.ready())
                catalog.rows[url]['sha256']=h
                self.assertFalse(delivery.admitted(url,h,catalog,{url:('x',3)}))
                catalog.indexed.add(url)
                self.assertNotIn(url,delivery.ready())
                catalog.indexed.clear()
                other=(root,{},'newer')
                prior.return_value=other
                self.assertIs(server.resolve('apps.razer.com',url.split('.com')[1]),other)
                prior.return_value=None
                def request(u,method='GET',**headers):
                    host,_,path=u[8:].partition('/')
                    client=http.client.HTTPConnection('127.0.0.1',listener.server_port,timeout=5)
                    try:
                        client.request(method,'/'+path,headers=dict(Host=host,**headers))
                        r=client.getresponse()
                        return r.status,r.read()
                    finally:
                        client.close()
                runner=threading.Thread(target=listener.serve_forever,kwargs={'poll_interval':0.02},daemon=True)
                runner.start()
                try:
                    self.assertEqual(request(url),(200,original))
                    self.assertEqual(request(binary),(200,body))
                    self.assertEqual(request(binary,'HEAD'),(200,b''))
                    self.assertEqual(request(binary,Range='bytes=1-4'),(206,body[1:5]))
                    self.assertEqual(request(binary+'?other=1')[0],404)
                    self.assertEqual(request(url.replace('170','171'))[0],404)
                    (batch/b).write_bytes(b'X'*len(body))
                    self.assertEqual(request(binary)[0],503)
                    self.assertIn(binary,recovery.missing_candidates(catalog))
                    (batch/b).unlink()
                    (batch/b).symlink_to(batch/h)
                    self.assertIn(request(binary)[0],(404,503))
                finally:
                    listener.shutdown()
                    runner.join(5)

    def test_device_details(self):
        from tools import device_inventory as inv,device_catalogue,device_delivery
        data=json.loads(inv.INDEX)
        device_catalogue.attach(data)
        d=data['devices']
        self.assertEqual(d['057F']['name'],'Sanrio Characters Limited Edition Wireless Headset')
        self.assertEqual(d['0042']['details']['Max DPI'],'3,500')
        self.assertEqual(d['0042']['matches'],[])
        self.assertEqual(data['meta']['feature_counts'],dict(lighting=322,polling=171,power=195))
        self.assertEqual(data['meta']['details'],666)
        self.assertEqual(data['meta']['supplemented'],110)
        self.assertEqual(len(device_delivery.reference()[1]),487)
        self.assertEqual(len(data['files']),497)
        self.assertEqual(data['discovery']['models_with_records'],61)


    def test_legacy_bluetooth_connections(self):
        from tools import device_catalogue, device_firmware, device_inventory as inv
        source = json.loads(inv.INDEX)
        view = json.loads(inv.INDEX)
        device_catalogue.attach(view)
        devices = view['devices']
        self.assertEqual(view['meta']['models'], len({r['model'] for r in devices.values()}))
        self.assertEqual(set(source['devices']), set(devices))
        self.assertEqual(devices['004A']['role'], 'Shared receiver')
        self.assertEqual(devices['004A']['related'], ['0049', '0206'])
        self.assertEqual(devices['0056']['name'], 'Orochi RGB Dock')
        self.assertEqual(devices['0056']['details']['External name'], 'Orochi (Bluetooth)')
        self.assertEqual(devices['0014']['details']['External name'], 'Orochi 2011')
        self.assertIn('orochi (bluetooth)', inv.search_terms(devices['0056']))
        for pid, model, role, kind in (
                ('0014', '0013', 'Bluetooth', 'Mouse'), ('0056', '0048', 'BLE', 'Mouse'),
                ('0049', '0049', 'BLE', 'Mouse'), ('0206', '0206', 'BLE', 'Keyboard')):
            with self.subTest(pid=pid):
                raw, item = source['devices'][pid], devices[pid]
                self.assertEqual(item['name'], raw['name'])
                self.assertEqual(item['catalogs'], raw['catalogs'])
                self.assertEqual((item['model'], item['role'], item['details']['Type']), (model, role, kind))
                self.assertEqual(device_firmware.resolve_id(pid), int(model, 16))
                self.assertIn('Bluetooth', item['details']['Connection'])
                self.assertFalse(item['matches'] or item['packages'] or item['model_records'])
                self.assertFalse(any(item['features'].values()))
                self.assertNotIn('USB inputs', item['details'])
                if pid != model:
                    self.assertEqual(devices[model]['role'], 'Wired')
                    self.assertEqual(item['connections'], [model, pid])
                else:
                    self.assertEqual(item['related'], ['004A'])
                    self.assertEqual(item['connections'], [pid])
        self.assertEqual(source, inv.snapshot())

    def test_extracted_connection_has_priority(self):
        from tools import device_details, device_inventory as inv
        data = json.loads(inv.INDEX)
        row = data['devices']['0056']
        row.update(role='Specific role', related=['0049'], details={'Type': 'Recorded type'})
        device_details.attach(data)
        self.assertEqual(row['role'], 'Specific role')
        self.assertEqual(device_details.model_id('0056',row), '0056')
        self.assertEqual(row['related'], ['0049'])
        self.assertEqual(row['details']['Type'], 'Recorded type')
        self.assertNotIn('Connection', row['details'])
        self.assertIn('External name', row['details'])

    def test_device_reference_bindings(self):
        from tools import device_inventory as inv
        x=inv.snapshot()
        rows=x['devices']
        self.assertEqual(len(rows),674)
        self.assertEqual(sum(bool(r['features']['lighting']) for r in rows.values()),263)
        self.assertEqual(sum(bool(r['features']['polling']) for r in rows.values()),159)
        self.assertEqual(sum(bool(r['features']['power']) for r in rows.values()),127)
        self.assertFalse(any('observations' in r for r in rows.values()))
        self.assertTrue(all(r['model'] in rows and set(r['related'])<=rows.keys() for r in rows.values()))
        self.assertEqual(rows['0A62']['model'],'0A61')
        self.assertEqual(rows['0A26']['model'],'0A25')
        self.assertEqual(rows['0F19']['role'],'Chroma interface')
        self.assertEqual(rows['0904']['related'],['0075','023E'])
        self.assertEqual(rows['00AA']['related'],['00AB','00AC'])
        self.assertEqual(len(x['files']),497)
        self.assertEqual(sum(r['kind']=='manifest' for r in x['files'].values()),295)
        self.assertEqual(sum(r['kind']=='unresolved' for r in x['files'].values()),4)
        self.assertEqual(sum(bool(r['matches']) for r in rows.values()),119)
        ids=[m for r in rows.values() for m in r['matches']]
        self.assertEqual(len(ids),1132)
        self.assertEqual(len({m['id'] for m in ids}),598)
        self.assertEqual(len({m['package'] for m in ids}),136)
        self.assertEqual(len({(m['package'],m['member']) for m in ids}),823)
        self.assertTrue(all(x['files'][m['package']]['kind']=='manufacturer' for m in ids))
        self.assertTrue(all(r['role']=='BLE' for r in rows.values() if any(m['bus']=='BTHLEDEVICE' for m in r['matches'])))
        self.assertEqual({m['vid'] for m in ids},{'02068E','021532','1532'})
        self.assertEqual(len({m['package'] for m in ids if m['bus']=='BTHLEDEVICE'}),46)
        self.assertEqual(sum(any(m['bus']=='BTHLEDEVICE' for m in r['matches']) for r in rows.values()),33)
        self.assertEqual(rows['00AB']['model'],'00AA')
        self.assertEqual(len(rows['00AB']['matches']),7)
        self.assertEqual(rows['00AB']['packages'],rows['00AA']['packages'])
        self.assertEqual(rows['00B5']['model'],'00B4')
        for p in ('00AC','00B5'):
            self.assertIn('BTHLEDEVICE',[r['bus'] for r in rows[p]['matches']])
            self.assertEqual(rows[p]['role'],'BLE')
        self.assertFalse(set(rows['0266']['packages']) & set(rows['02A6']['packages']))
        for h in rows['0266']['packages']+rows['02A6']['packages']:
            self.assertNotIn('PID0266Drv_v0.1.5.0.exe',x['files'][h]['names'])

    def test_device_commands(self):
        from tools import device_inventory as inv
        self.assertEqual(inv.normalize('170'),'00AA')
        self.assertEqual(inv.normalize('0266'),'0266')
        for command,expected in ((['devices','0x00AB'],'PID00aaDrv_v0.1.1.0.exe'),
                                 (['devices','00B5'],'BTHLEDEVICE'),
                                 (['devices','--feature','polling','00AB'],'Wireless setting'),
                                 (['devices','--feature','power','00AA'],'Low-battery warning threshold'),
                                 (['devices','--feature','lighting','dec:678'],'6 × 22'),
                                 (['devices','--drivers'],'119 IDs'),
                                 (['devices','--bluetooth'],'33 IDs'),
                                 (['devices','--family','firmware'],'5 archive records'),
                                 (['devices','PID0266Drv_v0.1.5.0.exe'],'unresolved')):
            for run in (console.main,m.main):
                out=io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(run(command),0)
                self.assertIn(expected,out.getvalue())

    def test_connection_features_are_not_inherited(self):
        from tools import device_inventory as inv
        items=inv.snapshot()['devices']
        self.assertNotEqual(items['00AA']['features']['polling'],items['00AB']['features']['polling'])
        self.assertFalse(any(items['00AC']['features'].values()))
        self.assertTrue(items['00B4']['non_chroma'])
        self.assertFalse(items['00B5']['features']['polling'])
        self.assertIn('1,000 Hz',items['02A6']['features']['polling'])
        self.assertIn('8,000 Hz',items['02CF']['features']['polling'][0])
        self.assertIn('Lighting grid · 1 × 13',items['00AA']['features']['lighting'])
        self.assertEqual(inv.normalize('dec:1234'),'04D2')
        self.assertEqual(inv.normalize('1234'),'1234')
        self.assertEqual(inv.normalize('dec:65536'),None)
        for k,row in items.items():
            for f in row['matches']:
                self.assertTrue('PID_'+k in f['id'] or 'PID&'+k in f['id'])
            if row['non_chroma']:
                self.assertNotIn('Chroma RGB',row['features']['lighting'])

    def test_observed_fills_verified_recovered_grid_only(self):
        import hashlib, recovery, graph_discovery, usage
        from tools import device_resources as dr, device_links as dl
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ,MIRROR_CONTROL_DIR=temp), \
                patch.object(recovery,'ROOT',Path(temp)),patch.object(graph_discovery,'fetch',side_effect=AssertionError):
            root=Path(temp)
            (root/'records').mkdir()
            (root/'objects').mkdir()
            url='https://apps.razer.com/synapse/lighting-engine/manifest/DeviceManifest_678_0.json'
            def save(pid):
                raw=json.dumps(dict(productId=pid,vendorId=5426,editionId=0,ledConfig={'a':dict(MatrixMaxRow=6,MatrixMaxCol=22)})).encode()
                sha=hashlib.sha256(raw).hexdigest()
                (root/'objects'/sha).write_bytes(raw)
                rec=dict(source=url,status=200,bytes=len(raw),sha256=sha)
                recovery.record_path(root,url).write_text(json.dumps(rec))
                return rec
            rec=save(678)
            self.assertFalse(dl.observed_pins(recovery.Catalog()))
            self.assertTrue(usage.record(rec))
            pins=dl.observed_pins(recovery.Catalog())
            self.assertTrue(pins)
            self.assertTrue(all(usage.model_id(u) in (None,'678') for u in pins))
            self.assertEqual(dr._dashboard()[0]['local_manifests'][url]['sha256'],rec['sha256'])
            (root/'objects'/rec['sha256']).write_bytes(b'wrong')
            self.assertNotIn(url,dr._dashboard()[0].get('local_manifests',{}))
            save(170)
            self.assertNotIn(url,dr._dashboard()[0].get('local_manifests',{}))

    def test_lighting_index_requires_matching_local_evidence(self):
        import graph_discovery as g
        from tools import device_inventory as inv
        url='https://apps.razer.com/synapse/products/678/mw/lighting-manifests/DeviceManifest_678_0.json'
        engine='https://apps.razer.com/synapse/lighting-engine/manifest/DeviceManifest_678_0.json'
        body=dict(productId=678,vendorId=5426,editionId=0,isChromaStudioSupported=True,
                  productName='ignored-untrusted',ledConfig={'k':dict(VID=5426,PID=678,EID=0,MatrixMaxRow=6,MatrixMaxCol=22)})
        with tempfile.TemporaryDirectory() as temp, patch.object(inv,'_cache',None), patch.object(g,'fetch',side_effect=AssertionError):
            root=Path(temp)
            (root/g.a.APP_HOST).mkdir()
            idx=root/'package_integrity.json'
            def put(url,data):
                raw=json.dumps(data).encode()
                f=root/g.a.APP_HOST/(hashlib.sha256(url.encode()).hexdigest()+'.resource')
                f.write_bytes(raw)
                return dict(source=url,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
            with patch.object(g.a,'PACKAGE_INDEX',idx),patch.object(g.a,'RESOURCE_ROOT',root):
                self.assertIs(inv.reference_bytes(),inv.INDEX)
                idx.write_bytes(b'{')
                self.assertIs(inv.reference_bytes(),inv.INDEX)
                idx.write_text(json.dumps({u:put(u,body) for u in (url,engine)}))
                view=inv.reference_bytes()
                self.assertNotIn(b'ignored-untrusted',view)
                info=json.loads(view)['devices']['02A6']['lighting_manifests']
                self.assertEqual({i['url'] for i in info},{url,engine})
                self.assertIn('6 × 22',info[0]['summary'])
                self.assertIn('Chroma Studio',info[0]['summary'])
                self.assertNotIn('lighting_manifests',inv.snapshot()['devices']['02A6'])
                for obj in (dict(body,vendorId=1),dict(body,productId=170),dict(body,editionId=2),
                            dict(body,ledConfig={'k':{'MatrixMaxRow':False,'MatrixMaxCol':1}}),
                            dict(body,ledConfig={'k':{'PID':170,'MatrixMaxRow':1,'MatrixMaxCol':1}})):
                    idx.write_text(json.dumps({url:put(url,obj)}))
                    self.assertIs(inv._supplement(g.Inventory()),inv.INDEX)
                good=put(url,body)
                for changed in (dict(good,sha256='0'*64),dict(good,source=engine),dict(good,bytes=10**8)):
                    idx.write_text(json.dumps({url:changed}))
                    self.assertIs(inv._supplement(g.Inventory()),inv.INDEX)
                idx.write_text(json.dumps({url:good}))
                with patch.object(g.Inventory,'stable',return_value=False):
                    self.assertIs(inv._supplement(g.Inventory()),inv.INDEX)

    def test_recovered_files_are_not_recovery_triggers(self):
        import sqlite3,farm_maintenance as fm
        with contextlib.closing(sqlite3.connect(':memory:')) as db,tempfile.TemporaryDirectory() as td:
            db.executescript(fm.SCHEMA)
            base=Path(td)/'farm'
            def put(n,trigger,recovered):
                db.execute('INSERT INTO farm_runs VALUES(?,?,?,?,?,?,?,?,?)',
                   (str(n),100000+n,trigger,'pass_finished',100010+n,14,0,0,recovered))
                return fm.report(db,base,100099)
            day=fm.local_date(100001).isoformat()
            r=put(1,'retry',1)
            self.assertEqual(r['days'][day],{'retry':1})
            self.assertEqual(r['recovered_files'][day],1)
            put(2,'manual',3)
            r=put(3,'recovery',0)
            self.assertEqual(r['recovered_files'][day],4)
            self.assertEqual(r['days'][day],{'retry':1,'manual':1,'recovery':1})
            self.assertIsNone(put(4,'retry',None)['recovered_files'][day])
            self.assertIsNone(put(5,'scheduled',1)['recovered_files'][day])

    def conf(self):return {'MIRROR_VOLUME_PREFIX':m.core.PROJECT,**m.core.DEFAULTS}
    def test_redundant_commands_rejected(self):
        with patch.object(service,'request_maintenance') as queue,patch.object(service,'audit') as audit,contextlib.redirect_stderr(io.StringIO()):
            for name in ('download','audit'):
                with self.assertRaises(SystemExit):console.main([name])
                with self.assertRaises(SystemExit):m.main([name])
            queue.assert_not_called();audit.assert_not_called()

    def test_public_ca_console(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            cert=Path(d)/'ca.crt';key=Path(d)/'ca.key'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=Synthetic CA','-addext','basicConstraints=critical,CA:TRUE','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(console.public_ca(cert),0)
            self.assertIn(cert.read_text(),out.getvalue());self.assertIn(hashlib.sha256(cert.read_bytes()).hexdigest(),out.getvalue());self.assertIn('Razer_CA.crt',out.getvalue());self.assertNotIn('PRIVATE KEY',out.getvalue())
            self.assertIn('Run razer url',out.getvalue())
            self.assertNotIn('HOSTS entries:',out.getvalue())
            for body in (key.read_bytes(),cert.read_bytes()+key.read_bytes(),b'bad'):
                cert.write_bytes(body)
                with contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()):self.assertEqual(console.public_ca(cert),1)
                self.assertEqual(out.getvalue(),'')
        with patch.object(console,'public_ca',return_value=0) as ca:self.assertEqual(console.main(['ca']),0);ca.assert_called_once_with()
    def test_public_urls_console(self):
        import dns_lists as d
        from optional_domains import DOMAINS
        from external_tls import OBSERVATION_HOSTS
        from server import HOSTS
        from bypass import TUNNEL_HOSTS
        for argv, ip in ((['url'],None),(['url','10.0.0.96'],'10.0.0.96')):
            with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(console.main(argv),0)
            rendered=out.getvalue()
            self.assertIn(d.redirect_template(ip),rendered)
            self.assertLess(rendered.index('WINDOWS HOSTS'),rendered.index('OPTIONAL DNS LISTS'))
            self.assertLess(rendered.index('OPTIONAL DNS LISTS'),rendered.index('DATA FARM'))
            self.assertIn('  https://razer.home.arpa/\n',rendered)
            self.assertIn('  http://razer.home.arpa/\n',rendered)
            if ip:self.assertIn('  http://'+ip+'/\n',rendered)
            self.assertNotIn('<docker-ipv4>',rendered)
            self.assertNotIn('http://<',rendered)
            self.assertEqual(rendered.count('ipconfig /flushdns'),1)
            self.assertIn('DNS filtering does not perform hostname redirection.',rendered)
            self.assertIn('not a DNS server',rendered)
            self.assertIn('public DNS',rendered)
            self.assertIn('use this hostname for HTTPS',rendered)
            self.assertNotIn('FEEDBACK PORTAL',rendered)
            self.assertNotIn('/feedback/',rendered)
            self.assertNotIn('BEGIN CERTIFICATE',rendered)
            for path in d.LINKS:
                self.assertEqual(rendered.count('  '+d.BASE+path),1)
                if ip:
                    self.assertEqual(rendered.count('  http://'+ip+path),1)
            # Hostname links precede explicit IPv4 variants with a blank line.
            groups=(
                ('Pi-hole (v6+):',('/blocklist/razer-pihole.txt','/whitelist/razer-pihole.txt')),
                ('AdGuard Home:',('/blocklist/razer-adguard.txt','/whitelist/razer-adguard.txt')),
                ('Quick-copy Windows HOSTS template (hostnames only):',(d.REDIRECT_PATH,)),
            )
            for heading,paths in groups:
                bases=[d.BASE]+(['http://'+ip] if ip else [])
                expected=heading+'\n'+'\n\n'.join('\n'.join('  '+base+path for path in paths) for base in bases)
                self.assertIn(expected+'\n\n',rendered)
            expected_hosts=HOSTS|{d.LOCAL_HOST}|d.DOWNLOAD_HOSTS|OBSERVATION_HOSTS|d.OFFLINE_HOSTS|TUNNEL_HOSTS
            rows=rendered.split('WINDOWS HOSTS',1)[1].split('Refresh Windows DNS',1)[0].splitlines()[1:]
            self.assertEqual(len(rows),len(expected_hosts))
            self.assertEqual(set(rows),{(ip+' ' if ip else '')+h for h in expected_hosts})
            self.assertNotIn('silverapi.gold.razer.com',rendered)
            self.assertLess(rendered.index('Quick-copy Windows HOSTS template'),rendered.index('OPTIONAL DNS LISTS'))
        for invalid in ('razer.home.arpa','http://10.0.0.96','10.0.0.96:443','10.0.0.96\n# injected','999.1.2.3','::1','<docker-ipv4>'):
            with contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(console.main(['url',invalid]),2)
                self.assertEqual(out.getvalue(),'')
                self.assertIn('literal IPv4',err.getvalue())

    def test_ca_reset_password_and_confirmation(self):
        import external_tls, vault
        with tempfile.TemporaryDirectory() as folder,patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':folder}),patch.object(console,'ca_reset_ready',return_value=True),patch.object(console.sys.stdin,'isatty',return_value=True),patch.object(external_tls,'reset_ca') as rotate,contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
            with patch.object(console.getpass,'getpass') as prompt,patch('builtins.input',return_value='reset'):
                self.assertEqual(console.main(['ca','reset']),1);prompt.assert_not_called();rotate.assert_not_called()
                self.assertIn('CA reset canceled. Confirmation requires uppercase RESET.',out.getvalue())
            with patch.object(console.getpass,'getpass') as prompt,patch('builtins.input',return_value='RESET'):
                self.assertEqual(console.main(['ca','reset']),0);prompt.assert_not_called();rotate.assert_called_once()
                self.assertIn('Completely close and reopen your browser before reconnecting.',out.getvalue())
            rotate.reset_mock();vault.setup('Synthetic-password-01');settings=Path(folder)/'.vault/settings.json';before=settings.read_bytes()
            with patch.object(console.getpass,'getpass',return_value='incorrect'),patch('builtins.input') as confirm:
                self.assertEqual(console.main(['ca','reset']),1);confirm.assert_not_called();rotate.assert_not_called()
            with patch.object(console.getpass,'getpass',return_value='Synthetic-password-01'),patch('builtins.input',return_value='RESET'):
                self.assertEqual(console.main(['ca','reset']),0);rotate.assert_called_once();self.assertEqual(settings.read_bytes(),before)
            rotate.reset_mock()
            with patch.object(console.sys.stdin,'isatty',return_value=False),patch.object(console.getpass,'getpass') as prompt:
                self.assertEqual(console.main(['ca','reset']),1);prompt.assert_not_called();rotate.assert_not_called()
            with patch.object(console,'ca_reset_ready',return_value=False),patch.object(console.getpass,'getpass') as prompt:
                self.assertEqual(console.main(['ca','reset']),1);prompt.assert_not_called();rotate.assert_not_called()
            settings.write_text('invalid')
            with patch.object(console.getpass,'getpass') as prompt:
                self.assertEqual(console.main(['ca','reset']),1);prompt.assert_not_called();rotate.assert_not_called()
            self.assertNotIn('Synthetic-password-01',out.getvalue()+err.getvalue())
            with self.assertRaises(SystemExit):console.main(['ca','reset','unexpected'])

    def test_public_ca_host_filename(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);dest=root/'Razer_CA.crt'
            def cp(*args,**kwargs):
                self.assertEqual(args,('cp',m.NAME+':/tls/ca.crt',dest));dest.write_bytes(b'synthetic public certificate');return Mock(returncode=0)
            with patch.object(m,'ROOT',root),patch.object(m,'STATE',root/'State'),patch.object(m,'EVIDENCE',root/'Evidence'),patch.object(m,'config',return_value={}),patch.object(m,'active'),patch.object(m.core,'call',side_effect=cp) as call,contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(m.main(['ca']),0);self.assertIn('Razer_CA.crt',out.getvalue());self.assertIn(hashlib.sha256(dest.read_bytes()).hexdigest(),out.getvalue())
                with self.assertRaisesRegex(RuntimeError,'public CA export exists'):m.main(['ca'])
                self.assertEqual(call.call_count,1)

    def test_retained_listener_and_logger(self):
        import acquisition, hosting, host_policy
        self.assertEqual(acquisition.logger.name,'razer-synapse-4-buymecoffeee.com/HeyRed')
        self.assertTrue(issubclass(hosting.Handler,host_policy.TypedHandler))
        self.assertTrue(issubclass(hosting.TLS,host_policy.CookieTLS))
        with hosting.HTTP(('127.0.0.1',0)) as listener:
            self.assertGreater(listener.server_address[1],0)
    def test_retired_standalone_listeners_fail_closed(self):
        import subprocess, sys, external_tls, diagnostics
        self.assertFalse(hasattr(external_tls, 'serve'))
        self.assertFalse(hasattr(diagnostics, 'main'))
        for name, args in (
            ('server.py', []), ('https_server.py', []),
            ('diagnostics.py', []), ('external_tls.py', ['serve']),
        ):
            result = subprocess.run(
                [sys.executable, '-B', str(APPLICATION_DIR/name), *args],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(result.returncode, 0, name)
            self.assertIn('supervised hosting worker', result.stderr, name)

    def test_retired_certificate_and_scheduler_entrypoints(self):
        import scheduler, subprocess, sys
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            env={**os.environ,'MIRROR_CA_DIR':str(root/'ca'),'MIRROR_TLS_DIR':str(root/'tls'),'RAZER_DATA_DIR':str(root/'data')}
            for name,args in (('certificates.py',[]),('scheduler.py',['certificates']),('scheduler.py',['acquisition'])):
                result=subprocess.run([sys.executable,'-B',str(APPLICATION_DIR/name),*args],capture_output=True,text=True,timeout=10,env=env)
                self.assertNotEqual(result.returncode,0)
                self.assertIn('supervised',result.stderr)
            with self.assertRaises(ValueError): scheduler.schedule('control',root/'control',1,1)
            self.assertEqual(list(root.iterdir()),[])

    def test_compose_canonical(self):
        with patch.object(m.core,'call') as call:
            m.compose(self.conf(),'config','-q');a=call.call_args
            self.assertIn(m.ROOT/'compose.yaml',a.args);self.assertEqual(a.kwargs['env']['MIRROR_IMAGE'],m.IMAGE)
            self.assertEqual(a.args.count('-f'),1)
    def test_compose_ignores_environment_image_override(self):
        with patch.object(m.core,'call') as call,patch.dict(os.environ,{'MIRROR_IMAGE':'untrusted'}):
            m.compose(self.conf(),'up','-d');self.assertEqual(call.call_args.kwargs['env']['MIRROR_IMAGE'],m.IMAGE)
    def test_console_help(self):
        b=io.StringIO()
        with contextlib.redirect_stdout(b):self.assertEqual(console.main(['help']),0)
        self.assertIn('razer status',b.getvalue());self.assertIn('Docker v0.20',b.getvalue())
        self.assertRegex(b.getvalue(),r'(?m)^  razer ca +Retrieve public CA certificate\n  razer ca reset +Replace CA and TLS certificates\n  razer url +Show HOSTS entries, DNS lists and service URLs$')
        self.assertNotIn('razer domains-scan',b.getvalue())
        self.assertNotIn('razer download ',b.getvalue())
        for argv in ([],['-h'],['--help']):
            with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(console.main(argv),0)
            self.assertEqual(out.getvalue(),b.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(console.main(['help','--all']),0)
        self.assertEqual(out.getvalue(),b.getvalue())
        self.assertEqual(len([line for line in b.getvalue().splitlines() if line.startswith('  ')]),13)
        for name in ('health','coverage','domains','download','audit'):
            self.assertNotRegex(b.getvalue(),r'(?m)^  razer '+name+r'\s')
        self.assertNotIn('builtin help',b.getvalue())
        self.assertIn('razer dashboard password',b.getvalue())
        self.assertIn('razer axon enable',b.getvalue())
        self.assertIn('razer axon disable',b.getvalue())
        self.assertNotRegex(out.getvalue(),r'(?m)^  razer axon  +')
        for cmd in ('setup','reset-password'):
            self.assertNotIn('razer dashboard '+cmd,out.getvalue())
            self.assertNotIn('razer vault '+cmd,out.getvalue())
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                console.main(['vault',cmd])
        self.assertNotIn('Feedback management:',out.getvalue())
        for label in ('razer vault','razer recovery','razer firmware','razer help --all','Advanced commands'):
            self.assertNotIn(label,b.getvalue())
        for output in (b.getvalue(),out.getvalue()):
            self.assertRegex(output,r'(?m)^  razer url +Show HOSTS entries, DNS lists and service URLs\n    razer url <Docker_IP> +Generate ready-to-copy HOSTS mappings\n    \./razerctl url <Host_IP> +Same command from the Docker host$')
            self.assertEqual(output.count('razer url <Docker_IP>'),1)
            self.assertEqual(output.count('./razerctl url <Host_IP>'),1)
            self.assertNotRegex(output,r'(?m)^\s*exit(?:\s|$)')
            self.assertNotIn('Close the console',output)
        self.assertNotRegex(out.getvalue(),r'(?m)^  razer (download|audit)\s')
        self.assertNotIn('--json',out.getvalue())
        self.assertNotIn('builtin help',out.getvalue())
        for name in ('health','coverage','domains','domains-scan','domains-dns'):
            self.assertNotRegex(out.getvalue(),r'(?m)^  razer '+name+r'\s')
        # Both views and the indented URL examples share the full menu's description column.
        import re
        full_rows=[line for line in out.getvalue().splitlines() if line.startswith('  ')]
        column=full_rows[0].index('View application status')
        self.assertGreaterEqual(column,34)
        for output in (b.getvalue(),out.getvalue()):
            for line in output.splitlines():
                if line.startswith('  '):
                    gap=re.search(r'(?<=\S) {2,}(?=\S)',line)
                    self.assertIsNotNone(gap,line)
                    self.assertEqual(gap.end(),column,line)
        with self.assertRaises(SystemExit):console.main(['help','unexpected'])
    def test_status_combines_readiness_and_coverage_without_audit(self):
        state={'ready':True,'mode':'automatic','workers':{'hosting':42}}
        coverage={'sweep':1,'eligible':10,'attempted':4,'attempted_percent':40.0}
        with patch.object(service,'health',return_value=0),patch.object(service,'read_state',side_effect=[state,{'state':'idle','history':[],'next_delay_seconds':3600}]),patch.object(console,'coverage',return_value=coverage),patch.object(service,'audit') as audit,patch.dict(os.environ,{'MIRROR_FEEDBACK_ENABLED':'0'}),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(console.main(['status']),0)
            self.assertIn('Healthy',out.getvalue());self.assertIn('4/10 (40.00%)',out.getvalue());self.assertNotIn('PID 42',out.getvalue());audit.assert_not_called()
    def test_status_bad_coverage_preserves_health(self):
        with patch.object(service,'health',return_value=1),patch.object(service,'read_state',return_value={}),patch.object(console,'coverage',side_effect=ValueError('bad')),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(console.main(['status']),1)
            self.assertIn('Not ready',out.getvalue());self.assertRegex(out.getvalue(),r'Upstream verification\s+: Not available')
    def test_dashboard_password_requires_terminal_and_no_arguments(self):
        import vault
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':d}),patch.object(console.sys.stdin,'isatty',return_value=False),patch.object(vault.getpass,'getpass') as prompt,contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(console.main(['dashboard','password']),1)
            for args in (['password','secret'],['setup'],['reset-password']):
                with self.assertRaises(SystemExit):console.main(['dashboard',*args])
            prompt.assert_not_called()
            self.assertFalse(vault.configured())

    def test_unified_password_changes_existing_sign_in(self):
        import vault
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':d}),patch.object(console.sys.stdin,'isatty',return_value=True),contextlib.redirect_stdout(io.StringIO()):
            vault.setup('Original-123')
            with patch.object(vault.getpass,'getpass',return_value='Changed-456'):
                self.assertEqual(console.main(['dashboard','password']),0)
            self.assertFalse(vault.authenticate('Original-123',vault.settings()))
            self.assertTrue(vault.authenticate('Changed-456',vault.settings()))
    def test_vault_setup_persists_verifier_not_password_and_preserves_intake(self):
        import vault
        password='Synthetic-Setup-Password-01'
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':d,'MIRROR_FEEDBACK_ENABLED':'0'}),patch.object(console.sys.stdin,'isatty',return_value=True),contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()):
            with patch.object(vault.getpass,'getpass',side_effect=[password,'different']):
                self.assertEqual(console.main(['dashboard','password']),1);self.assertFalse(vault.configured())
            with patch.object(vault.getpass,'getpass',side_effect=[password,password]):
                self.assertEqual(console.main(['dashboard','password']),0)
            p=Path(d)/'.vault'/'settings.json';original=p.read_bytes()
            self.assertNotIn(password.encode(),original);self.assertNotIn(password,out.getvalue());self.assertEqual(p.stat().st_mode&0o777,0o600)
            self.assertTrue(vault.authenticate(password,vault.settings()));self.assertEqual(os.environ['MIRROR_FEEDBACK_ENABLED'],'0')
            with patch.object(vault.getpass,'getpass') as prompt:
                self.assertEqual(vault.prompt_password(first_start=True),0);prompt.assert_not_called()
            self.assertEqual(p.read_bytes(),original)
    def test_vault_contextual_help(self):
        import vault
        for configured in (False,True):
            with self.subTest(configured=configured),patch.object(vault,'configured',return_value=configured),patch.object(vault,'inspect_reports',return_value=[]),contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(console.main(['dashboard']),0)
                self.assertIn('razer dashboard password',out.getvalue())
                self.assertNotIn('/feedback/',out.getvalue())
                self.assertNotIn('./razerctl feedback-on',out.getvalue());self.assertNotIn('./razerctl feedback-off',out.getvalue());self.assertEqual('razer vault enable' in out.getvalue(),configured)
                self.assertEqual(console.report('dashboard'),(0,{'configured':configured,'encrypted':[]}))
    def test_persistent_intake_and_fixed_address(self):
        import vault
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':d,'MIRROR_FEEDBACK_ENABLED':'0','MIRROR_PORTAL_PORT':'19444'}),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(console.main(['vault','enable']),1);self.assertIn('razer dashboard password',err.getvalue());self.assertFalse((Path(d)/'.vault').exists())
            vault.setup('Synthetic-Portal-Password');original=(Path(d)/'.vault'/'settings.json').read_bytes()
            self.assertEqual(console.main(['vault','enable']),0);self.assertTrue(vault.intake_enabled())
            self.assertFalse(hasattr(vault,'portal_urls'))
            with self.assertRaises(SystemExit):console.main(['vault','address','10.0.0.96'])
            self.assertEqual(console.main(['vault','disable']),0)
            with patch.dict(os.environ,{'MIRROR_FEEDBACK_ENABLED':'1'}):self.assertFalse(vault.intake_enabled())
            self.assertEqual((Path(d)/'.vault'/'settings.json').read_bytes(),original)
            self.assertEqual((Path(d)/'.vault'/'preferences.json').stat().st_mode&0o777,0o600)
            self.assertEqual(vault.preferences(),{'schema':1,'intake':False})
    def test_legacy_intake_and_invalid_preferences_fail_closed(self):
        import vault
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':d,'MIRROR_FEEDBACK_ENABLED':'1'}):
            self.assertFalse(vault.intake_enabled());vault.setup('Synthetic-Portal-Password');self.assertTrue(vault.intake_enabled())
            p=Path(d)/'.vault'/'preferences.json';p.write_text('invalid');self.assertFalse(vault.intake_enabled())
    def test_read_only_missing_settings_does_not_create_directory(self):
        import vault
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{'MIRROR_FEEDBACK_DIR':d}):
            with self.assertRaisesRegex(OSError,'razer dashboard password'):vault.settings()
            self.assertFalse((Path(d)/'.vault').exists())
    def test_console_rejects_removed_report_option(self):
        for action in ('status','config','verify','dashboard'):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):console.main([action,'--json'])
    def test_service_entrypoint(self):
        import subprocess,sys
        p=subprocess.run([sys.executable,'-B',str(APPLICATION_DIR/'service.py'),'--help'],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr);self.assertIn('serve,audit,health,schedule,status,maintenance',p.stdout)
    def test_current_console_entrypoints(self):
        import volume_archive
        self.assertIs(console.service,service)
        for name in ('backup','restore','estimate'):
            self.assertTrue(callable(getattr(volume_archive,name)))
        with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(console.main(['help']),0)
        self.assertIn('razer verify',out.getvalue());self.assertNotIn('razer coverage ',out.getvalue())
    def test_canonical_maintenance_runs_optional_scan_once(self):
        with patch.object(service,'maintenance_core',return_value=0) as core,patch.object(service,'execute',return_value=0) as execute,patch.object(service.STOP,'is_set',return_value=False),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(service.maintenance(),0);core.assert_called_once_with();execute.assert_called_once_with('optional_domains.py','scan-quiet')
    def test_lock_exclusive(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'lock'
            with m.lock(p):
                self.assertTrue(p.exists())
                with self.assertRaises(FileExistsError):
                    with m.lock(p):pass
            self.assertFalse(p.exists())
    def test_lock_exception_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'lock'
            with self.assertRaises(ValueError):
                with m.lock(p):raise ValueError('simulated')
            self.assertFalse(p.exists())
    def test_manifest_tamper(self):
        with tempfile.TemporaryDirectory() as d,patch.object(m.core,'ROOT',Path(d)):
            p=Path(d);fixture(p);m.verify_sources();(p/'Dockerfile').write_bytes(b'no')
            with self.assertRaises(RuntimeError):m.verify_sources()
    def test_host_manifest_empty_refused(self):
        with tempfile.TemporaryDirectory() as d,patch.object(m.core,'ROOT',Path(d)):
            (Path(d)/'SOURCE_SHA256.txt').write_text('')
            with self.assertRaises(RuntimeError):m.verify_sources()
    def test_host_manifest_duplicate_refused(self):
        with tempfile.TemporaryDirectory() as d,patch.object(m.core,'ROOT',Path(d)):
            p=Path(d);fixture(p);f=p/'SOURCE_SHA256.txt';f.write_text(f.read_text()+f.read_text().splitlines()[0]+'\n')
            with self.assertRaises(RuntimeError):m.verify_sources()
    def test_host_manifest_unmanaged_path_refused(self):
        with tempfile.TemporaryDirectory() as d,patch.object(m.core,'ROOT',Path(d)):
            p=Path(d);fixture(p);(p/'.env').write_text('private');f=p/'SOURCE_SHA256.txt';f.write_text(f.read_text()+m.core.digest(p/'.env')+'  .env\n')
            with self.assertRaises(RuntimeError):m.verify_sources()
    def test_host_manifest_symlink_parent_refused(self):
        with tempfile.TemporaryDirectory() as d,patch.object(m.core,'ROOT',Path(d)):
            p=Path(d);fixture(p);(p/'application').rename(p/'other');(p/'application').symlink_to(p/'other',target_is_directory=True)
            with self.assertRaises(RuntimeError):m.verify_sources()
    def test_backup_verify(self):
        with tempfile.TemporaryDirectory() as d,contextlib.redirect_stdout(io.StringIO()):
            p=Path(d);rows=[]
            for r in m.core.ROLES:
                q=p/(r+'.tar');q.write_bytes(r.encode());rows.append(m.core.digest(q)+'  '+q.name+'\n')
            (p/'SHA256.txt').write_text(''.join(rows));m.backup_verify(p)
            (p/'resources.tar').write_bytes(b'corrupt')
            with self.assertRaises(RuntimeError):m.backup_verify(p)
    def test_backup_incomplete(self):
        with tempfile.TemporaryDirectory(prefix='x.incomplete-') as d:
            with self.assertRaises(RuntimeError):m.backup_verify(Path(d))
    def test_backup_manifest_unsafe_entries_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            for line in ('not-a-hash  resources.tar','0'*64+'  ../resources.tar','0'*64+'  unexpected.tar','invalid'):
                with self.subTest(line=line):
                    (p/'SHA256.txt').write_text(line+'\n')
                    with self.assertRaises(RuntimeError):m.backup_verify(p)
    def test_backup_manifest_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'other').write_text('');(p/'SHA256.txt').symlink_to(p/'other')
            with self.assertRaises(RuntimeError):m.backup_verify(p)
    def test_restore_unsafe_archive_refused_before_create(self):
        import storage
        h=m.core
        with tempfile.TemporaryDirectory() as d,contextlib.redirect_stdout(io.StringIO()):
            p=Path(d);rows=[]
            for role in h.ROLES:
                q=p/(role+'.tar');q.write_bytes(role.encode());rows.append(h.digest(q)+'  '+q.name+'\n')
            (p/'SHA256.txt').write_text(''.join(rows));(p/'resources.tar').rename(p/'other');(p/'resources.tar').symlink_to(p/'other')
            with patch.object(h,'assert_prepared'),patch.object(h,'inspect',return_value=None),patch.object(h,'volume_exists',return_value=False),patch.object(h,'call') as call:
                with self.assertRaises(RuntimeError):storage.restore(self.conf(),p)
                call.assert_not_called()
    def test_manual_verifiers_explicit_inputs_and_bad_ca(self):
        import subprocess,sys
        for name in ('verify_compatibility','verify_client','verify_tls','verify_concurrent','verify_feedback'):
            script='tools.'+name
            root=APPLICATION_DIR.parent if (APPLICATION_DIR.parent/'tools').is_dir() else APPLICATION_DIR
            help_result=subprocess.run([sys.executable,'-B','-m',script,'--help'],cwd=root,capture_output=True,text=True)
            self.assertEqual(help_result.returncode,0,help_result.stderr)
            self.assertIn('--ca-sha256',help_result.stdout)
            self.assertIn('--server',help_result.stdout)
            with tempfile.TemporaryDirectory() as d:
                ca=Path(d)/'ca.crt';ca.write_bytes(b'not a certificate')
                args=['--server','192.168.1.10','--ca',str(ca),'--ca-sha256','0'*64]
                if name!='verify_feedback':args+=['--baseline',str(Path(d)/'missing.json')]
                result=subprocess.run([sys.executable,'-B','-m',script,*args],cwd=root,capture_output=True,text=True)
                self.assertEqual(result.returncode,2,result.stderr);self.assertIn('CA file SHA-256 mismatch',result.stderr)
    def test_current_inventory_replaces_historical_payload_expectations(self):
        from tools import evidence,verify_tls,verify_concurrent
        u='https://apps.razer.com/api/release-notes?app=synapse&os=windows'
        body=b'current revision, not historical size';sha=hashlib.sha256(body).hexdigest()
        rec={'status':'verified','url':u,'bytes':len(body),'sha256':sha}
        data={'schema':1,'index_records':[rec]}
        records=evidence.records(data);sample=verify_tls.samples(records)[0]
        self.assertEqual(sample,{'url':u,'bytes':len(body),'sha256':sha})
        with patch.object(verify_tls,'request',return_value=({'status':200,'bytes':len(body),'sha256':sha},body[:64])):
            self.assertTrue(verify_concurrent.probe('mirror.example.invalid',None,sample)['pass'])
        with patch.object(verify_tls,'request',return_value=({'status':200,'bytes':len(body),'sha256':'0'*64},body[:64])):
            self.assertFalse(verify_concurrent.probe('mirror.example.invalid',None,sample)['pass'])
        with self.assertRaisesRegex(ValueError,'conflicting'):
            evidence.records({'schema':1,'index_records':[rec,{**rec,'sha256':'0'*64}]})
        with self.assertRaisesRegex(ValueError,'no independently'):
            evidence.records({'schema':1,'index_records':[{**rec,'status':'missing_file'}]})
        self.assertEqual(evidence.counts([{'pass':True},{'pass':False},{'pass':None},{'skipped':'absent'}]),{'passed':1,'failed':1,'observations':1,'skipped':1})
    def test_shared_payload_and_grouped_report(self):
        from tools import evidence, verify_client, verify_concurrent, verify_tls
        expected={'url':'https://apps.razer.com/synthetic.bin','bytes':64,'sha256':'a'*64}
        actual={'status':200,'bytes':64,'sha256':'a'*64}
        self.assertTrue(evidence.payload_matches(actual,expected))
        for key,value in (('status',206),('bytes',63),('sha256','b'*64)):
            self.assertFalse(evidence.payload_matches({**actual,key:value},expected))
        with patch.object(verify_tls,'request',return_value=({**actual,'sha256':'b'*64,'length':'64','content_range':'bytes 0-63/64'},b'x'*64)):
            self.assertFalse(verify_concurrent.probe('mirror.example.invalid',None,expected)['pass'])
            self.assertFalse(verify_client.recovery_delivery('mirror.example.invalid',None,{expected['url']:expected})[0]['pass'])
        cases=(([{'pass':True}],0),([{'pass':None}],0),([{'skipped':'absent'}],2),([{'pass':False},{'skipped':'absent'}],1))
        for rows,status in cases:
            groups={'sample':rows}
            result,code=evidence.grouped_report(groups)
            self.assertEqual(result,{'groups':groups,'counts':evidence.counts(rows)})
            self.assertEqual(code,status)

    def test_shared_client_context(self):
        from tools import verify_tls
        import ssl
        with patch.object(verify_tls.ssl,'SSLContext') as constructor:
            ctx=verify_tls._trusted_context(Path('synthetic-ca.crt'))
            constructor.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
            self.assertEqual(ctx.minimum_version,ssl.TLSVersion.TLSv1_2)
            ctx.load_verify_locations.assert_called_once_with(cafile='synthetic-ca.crt')
            self.assertIs(ctx,constructor.return_value)
        import lifecycle
        self.assertEqual(lifecycle.CANONICAL,m.core.IMAGE)

    def test_tools_source_layout_validation(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder);fixture(path)
            manifest=path/'SOURCE_SHA256.txt'
            def add(name):
                q=path/name;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(b'synthetic');manifest.write_text(manifest.read_text()+hashlib.sha256(b'synthetic').hexdigest()+'  '+name+'\n')
            add('tools/__init__.py')
            with self.assertRaisesRegex(RuntimeError,'incomplete tools layout'):l.manifest(path)
            for name in ('verify_tls','verify_client','verify_compatibility','verify_concurrent','verify_feedback','verify_discovery','evidence'):add('tools/'+name+'.py')
            self.assertIn('tools/verify_tls.py',l.manifest(path))
            add('tools/private/data.py')
            with self.assertRaisesRegex(RuntimeError,'non-source tools path'):l.manifest(path)
    def test_synthetic_feedback_identity_only_when_enabled(self):
        from tools import verify_feedback
        import vault
        for enabled,expected in ((False,(None,None)),(True,('synthetic.test@example.invalid',{'method':'email'}))):
            raw,archive=verify_feedback.synthetic_submission(enabled)
            self.assertEqual(vault.select(raw,'application/json',archive),expected)
    def test_partial_volumes_no_create(self):
        with patch.object(m.core,'assert_prepared'),patch.object(m.core,'inspect',return_value=None),patch.object(m.core,'users',return_value=set()),patch.object(m.core,'volume_exists',side_effect=[True]+[False]*8),patch.object(m.core,'call') as call,patch.object(m,'STATE',Path('/nonexistent')):
            with self.assertRaises(RuntimeError):m.up(self.conf())
            call.assert_not_called()
    def test_fresh_explicit_volume_creation(self):
        with patch.object(m.core,'assert_prepared'),patch.object(m.core,'inspect',return_value=None),patch.object(m.core,'users',return_value=set()),patch.object(m.core,'volume_exists',return_value=False),patch.object(m.core,'call') as call,patch.object(m,'compose') as compose,patch.object(m,'STATE',Path('/nonexistent')),contextlib.redirect_stdout(io.StringIO()):
            m.up(self.conf())
            self.assertEqual([x.args[:2] for x in call.call_args_list],[('volume','create')]*9+[('run','--rm')])
            self.assertIn('first_start=True',call.call_args.args[-1])
            compose.assert_called_once_with(self.conf(),'up','-d','--no-build')
    def test_offline_empty_refused(self):
        c=self.conf();c['MIRROR_RECOVERY_MODE']='offline'
        with patch.object(m.core,'assert_prepared'),patch.object(m.core,'inspect',return_value=None),patch.object(m.core,'users',return_value=set()),patch.object(m.core,'volume_exists',return_value=False),patch.object(m.core,'call') as call,patch.object(m,'STATE',Path('/nonexistent')):
            with self.assertRaises(RuntimeError):m.up(c)
            call.assert_not_called()
    def test_active_wrong_image(self):
        with patch.object(m.core,'inspect',return_value={'State':{'Running':True},'Config':{'Image':'other'}}):
            with self.assertRaises(RuntimeError):m.active(self.conf())
    def test_prepare_refuses_existing_even_stopped(self):
        with patch.object(m.core,'inspect',return_value={'State':{'Running':False}}),patch.object(m.core,'call') as call:
            with self.assertRaises(RuntimeError):m.prepare(self.conf())
            call.assert_not_called()
    def test_public_help_no_historical_migration(self):
        b=io.StringIO()
        with contextlib.redirect_stdout(b),self.assertRaises(SystemExit):m.main(['--help'])
        self.assertNotIn('adopt',b.getvalue());self.assertNotIn('promote',b.getvalue());self.assertIn('dashboard-password',b.getvalue());self.assertNotIn('feedback-password',b.getvalue())
    def test_upgrade_requires_source(self):
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):m.main(['upgrade'])
class HumanPresentation(unittest.TestCase):
    def test_vault_display_encrypted_only(self):
        from management_display import render
        row={'configured':True,'encrypted':[]}
        self.assertNotIn('Unencrypted',render('dashboard',row))
    def test_vault_display_archive_outcomes(self):
        from management_display import render
        row={'configured':True,'encrypted':[{'archive':'Feedback_synthetic.zip','bytes':10,'sha256':'0'*64,'verified':True,'encryption':'AES-256','attachment_present':True,'sent_to_razer':False}]}
        out=render('dashboard',row)
        self.assertRegex(out,r'Diagnostic ZIP included\s+: Yes')
        self.assertRegex(out,r'Sent to Razer\s+: No')
    def test_integrity_summary_reports_failures(self):
        from management_display import render
        r={'original':{'files':7,'logical_bytes':123,'invalid':1,'historical_revision_counts':{'not_verified':2}},'recovery':{'verified':1,'failed':2,'invalid_metadata':1,'orphan_objects':3}}
        out=render('verify',r)
        self.assertRegex(out,r'Invalid resources\s+: 1');self.assertRegex(out,r'Recovery / failed\s+: 2');self.assertRegex(out,r'Recovery / invalid metadata\s+: 1');self.assertRegex(out,r'Recovery / orphan objects\s+: 3')
    def test_bypass_routes_mode_display(self):
        from management_display import render
        row={'supervisor':{'ready':True,'mode':'bypass'},'maintenance':{'state':'idle'}}
        self.assertIn('Secure (account + Cortex + Alexa + Downloads + Avatar + Deals)',render('status',row))
        self.assertIn('Secure (account + Cortex + Alexa + Downloads + Avatar + Deals)',render('config',{'MIRROR_RECOVERY_MODE':'bypass'}))
        self.assertNotIn('Online (Avatar + Deals)',render('config',{'MIRROR_RECOVERY_MODE':'automatic'}))
        self.assertIn('Secure (account + Cortex + Alexa + Downloads + Axon + Avatar + Deals)',render('status',dict(row,axon_online=True)))
    def test_config_flags_and_default_display(self):
        from management_display import render
        for value,expected in (('0','Disabled'),('1','Enabled')):
            self.assertRegex(render('config',{'MIRROR_DIAGNOSTICS_ENABLED':value}),r'Optional diagnostic file logging\s+: '+expected)
        with tempfile.TemporaryDirectory() as folder,patch.object(m,'STATE',Path(folder)/'State'),patch.object(m,'EVIDENCE',Path(folder)/'Evidence'),patch.object(m,'config',return_value={}),patch.object(m,'active'),patch.object(m.core,'call',return_value=Mock(returncode=0)) as call:
            self.assertEqual(m.main(['config']),0);call.assert_called_once_with('exec',m.NAME,'razer','config',check=False)
            call.reset_mock()
            for flag in ('--json','--human'):
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):m.main(['config',flag])
            call.assert_not_called()
    def test_default_status_preserves_exit_and_logs_export(self):
        row={'supervisor':{'ready':False,'mode':'automatic','workers':{}},'maintenance':{'state':'idle'},'queued':False}
        with patch.object(console,'report',return_value=(1,row)),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(console.main(['status']),1);self.assertIn('No',out.getvalue())
        with tempfile.TemporaryDirectory() as folder,patch.object(m,'STATE',Path(folder)/'State'),patch.object(m,'EVIDENCE',Path(folder)/'Evidence'),patch.object(m,'config',return_value={}),patch.object(m,'active'),patch.object(m.core,'call',side_effect=[Mock(returncode=1),Mock(returncode=0)]) as call,contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(m.main(['status']),1)
            self.assertEqual(m.main(['logs','--tail','all']),0);call.assert_called_with('logs','--tail','all',m.NAME)
            for flag in ('--compact','--jsonl'):
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):m.main(['logs',flag])
    def test_console_readable_config(self):
        with patch.dict(os.environ,{'MIRROR_DIAGNOSTICS_ENABLED':'0'}),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(console.main(['config']),0);self.assertIn('Optional diagnostic file logging',out.getvalue());self.assertIn('Disabled',out.getvalue());self.assertNotIn('MIRROR_DIAGNOSTICS_ENABLED',out.getvalue())
    def test_console_bad_report_private_and_failure(self):
        with patch.object(console,'report',return_value=(0,'unexpected output')),contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(console.main(['verify']),1);self.assertNotIn('unexpected output',out.getvalue()+err.getvalue());self.assertIn('unable to format',err.getvalue())
    def test_removed_host_commands_rejected(self):
        for action in ('coverage','domains','domains-scan','domains-dns','mark','collect','feedback-on','feedback-off'):
            with self.subTest(action=action),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                m.main([action])
    def test_host_url_passes_display_ipv4(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(m,'STATE',Path(folder)),patch.object(m,'EVIDENCE',Path(folder)),patch.object(m,'config',return_value={}),patch.object(m,'active'),patch.object(m.core,'call',return_value=Mock(returncode=0)) as call:
            self.assertEqual(m.main(['url']),0)
            call.assert_called_once_with('exec',m.NAME,'razer','url',check=False)
            call.reset_mock()
            self.assertEqual(m.main(['url','10.0.0.96']),0)
            call.assert_called_once_with('exec',m.NAME,'razer','url','10.0.0.96',check=False)

    def test_host_health_uses_internal_service(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(m,'STATE',Path(folder)),patch.object(m,'EVIDENCE',Path(folder)),patch.object(m,'config',return_value={}),patch.object(m,'active'),patch.object(m.core,'call',return_value=Mock(returncode=0)) as call,contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(m.main(['health']),0)
            call.assert_called_once_with('exec',m.NAME,'python','-B','service.py','health',check=False)
            self.assertIn('Healthy',out.getvalue())

class CanonicalHost(unittest.TestCase):
    def config(self):
        return {**m.core.DEFAULTS,'MIRROR_VOLUME_PREFIX':'fresh-test'}
    def test_import_isolation_and_no_runtime_rebinding(self):
        import subprocess,sys
        code="""import sys, management, host, storage, lifecycle
assert management.core is lifecycle.core is storage.m is host
assert management.active is host.active and management.compose is host.compose
assert not hasattr(management,'wire')
from pathlib import Path
"""
        result=subprocess.run([sys.executable,'-B','-c',code],cwd=APPLICATION_DIR,capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
    def test_host_ownership_and_mapping_guards(self):
        import copy
        h=m.core;c=self.config();ident='sha256:'+'1'*64
        d={'Id':'expected','Image':ident,'State':{'Running':True},'Config':{'Image':h.IMAGE,'Env':[f'{k}={v}' for k,v in c.items()],'Labels':{'com.docker.compose.project':h.PROJECT,'com.docker.compose.service':'mirror'}},'Mounts':[{'Type':'volume','Name':h.vol(c,k),'Destination':v} for k,v in h.ROLES.items()]}
        with patch.object(h,'inspect',return_value=d),patch.object(h,'image_id',return_value=ident),patch.object(h,'users',return_value={'expected'}):self.assertIs(h.active(c),d)
        for field,mutate in [('volume mapping',lambda x:x['Mounts'][0].update(Name='old_resources')),('running configuration',lambda x:x['Config'].update(Env=[])),('Compose ownership',lambda x:x['Config'].update(Labels={})),('non-volume mount',lambda x:x['Mounts'].append({'Type':'bind','Destination':'/app'})),('image tag',lambda x:x.update(Image='wrong'))]:
            with self.subTest(field=field):
                altered=copy.deepcopy(d);mutate(altered)
                with patch.object(h,'inspect',return_value=altered),patch.object(h,'image_id',return_value=ident),patch.object(h,'users',return_value={'expected'}):
                    with self.assertRaisesRegex(RuntimeError,field):h.active(c)
        with patch.object(h,'inspect',return_value=d),patch.object(h,'image_id',return_value=ident),patch.object(h,'users',return_value={'expected','other'}):
            with self.assertRaisesRegex(RuntimeError,'volume users'):h.active(c)
    def test_snapshot_preserves_exact_cross_image_contract(self):
        h=m.core
        with tempfile.TemporaryDirectory() as folder,patch.object(h,'EVIDENCE',Path(folder)),patch.object(h,'helper') as helper:
            dest=h.snapshot(self.config(),'Before');self.assertEqual(set(p.name for p in dest.iterdir()),{'Resources.sha256','Certificates.sha256','Recovery.json','Integrity.json','Certificate_Identity.json'})
            self.assertEqual([x.args[-1] for x in helper.call_args_list],['set -euo pipefail; find /data/Resources -type f -exec sha256sum {} + | sort','set -euo pipefail; sha256sum /tls/ca.crt /tls/server.crt','set -euo pipefail; python -B integrity.py recovery','set -euo pipefail; python -B service.py audit','set -euo pipefail; python -B -c "import host,json; print(json.dumps(host.certificate_identity(),sort_keys=True))"'])
    def test_protected_snapshots_reject_any_change(self):
        h=m.core
        with tempfile.TemporaryDirectory() as folder:
            before=Path(folder)/'before';after=Path(folder)/'after'
            before.mkdir();after.mkdir()
            names=('Resources.sha256','Certificates.sha256','Recovery.json','Integrity.json')
            for path in (before,after):
                for name in names:(path/name).write_text('unchanged')
            self.assertFalse(h.compare(before,after))
            for name in names:
                (after/name).write_text('changed')
                with self.assertRaisesRegex(RuntimeError,'integrity snapshot changed'):h.compare(before,after)
                (after/name).write_text('unchanged')
    def test_helper_uses_exact_canonical_image_and_readonly_mount(self):
        h=m.core;c=self.config()
        with patch.object(h,'volume_exists',return_value=True),patch.object(h,'call') as call:
            h.helper(c,['resources'],['--entrypoint','python'],'-B','volume_archive.py','estimate')
            self.assertEqual(call.call_args.args,('run','--rm','--log-driver=none','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','-v','fresh-test_resources:/data:ro','--entrypoint','python',h.IMAGE,'-B','volume_archive.py','estimate'))

    def test_archive_helpers_disable_daemon_logging(self):
        h=m.core;c=self.config()
        for action,ro,kwargs in [('backup',True,{'stdout':io.BytesIO()}),('restore',False,{'stdin':io.BytesIO()}),('verify',True,{'stdin':io.BytesIO(),'capture':True})]:
            with self.subTest(action=action),patch.object(h,'volume_exists',return_value=True),patch.object(h,'call') as call:
                h.helper(c,['resources'],['--entrypoint','python'],'-B','volume_archive.py',action,ro=ro,**kwargs)
                args=call.call_args.args
                self.assertEqual(args.count('--log-driver=none'),1)
                self.assertLess(args.index('--log-driver=none'),args.index(h.IMAGE))
                self.assertIn('fresh-test_resources:/data'+(':ro' if ro else ''),args)
                self.assertEqual(call.call_args.kwargs,kwargs)

    def test_restore_real_archive_streams_and_marker(self):
        import storage,volume_archive
        h=m.core;c=self.config()
        with tempfile.TemporaryDirectory() as folder,contextlib.redirect_stdout(io.StringIO()):
            root=Path(folder);backup=root/'backup';backup.mkdir();state=root/'State';state.mkdir();target=root/'target';target.mkdir();rows=[]
            for role in h.ROLES:
                payload=root/role;payload.mkdir();(payload/'file').write_bytes(role.encode())
                archive=backup/(role+'.tar')
                with archive.open('wb') as f:volume_archive.backup(payload,f)
                rows.append(h.digest(archive)+'  '+archive.name+'\n')
            (backup/'SHA256.txt').write_text(''.join(rows));storage.backup_verify(backup)
            def helper(cfg,roles,command,*args,**kw):
                if args[1]=='-c':
                    self.assertEqual(tuple(roles),('control','discovery'));self.assertTrue(kw['ro']);from operation import require_current_state;require_current_state(target/'control',target/'discovery');return Mock()
                role=roles[0];out=target/role
                if args[2]=='restore':
                    self.assertFalse(kw['ro']);out.mkdir();volume_archive.restore(out,kw['stdin'])
                else:
                    self.assertEqual(args[2],'verify');self.assertTrue(kw.get('ro',True));self.assertTrue(kw['capture']);return Mock(stdout=json.dumps(volume_archive.verify(out,kw['stdin'])))
            with patch.object(h,'assert_prepared'),patch.object(h,'inspect',return_value=None),patch.object(h,'volume_exists',return_value=False),patch.object(h,'quiet'),patch.object(h,'call') as call,patch.object(h,'helper',side_effect=helper),patch.object(h,'snapshot') as snap,patch.object(h,'STATE',state):
                storage.restore(c,backup);snap.assert_called_once_with(c,'Restored')
                self.assertEqual([x.args for x in call.call_args_list],[('volume','create',h.vol(c,r)) for r in h.ROLES])
            self.assertEqual((state/'restored').read_text(),'verified\n')
            for role in h.ROLES:self.assertEqual((target/role/'file').read_bytes(),role.encode())
    def test_restore_verification_failure_no_success_marker(self):
        import storage,volume_archive
        h=m.core;c=self.config()
        with tempfile.TemporaryDirectory() as folder,contextlib.redirect_stdout(io.StringIO()):
            root=Path(folder);backup=root/'backup';backup.mkdir();target=root/'target';target.mkdir();rows=[]
            for role in h.ROLES:
                payload=root/role;payload.mkdir();(payload/'file').write_bytes(role.encode());archive=backup/(role+'.tar')
                with archive.open('wb') as f:volume_archive.backup(payload,f)
                rows.append(h.digest(archive)+'  '+archive.name+'\n')
            (backup/'SHA256.txt').write_text(''.join(rows))
            def helper(cfg,roles,command,*args,**kw):
                role=roles[0];out=target/role
                if args[2]=='restore':out.mkdir();volume_archive.restore(out,kw['stdin']);return
                self.assertTrue(kw.get('ro',True));(out/'file').write_bytes(b'x'*len(role));return Mock(stdout=json.dumps(volume_archive.verify(out,kw['stdin'])))
            with patch.object(h,'assert_prepared'),patch.object(h,'inspect',return_value=None),patch.object(h,'volume_exists',return_value=False),patch.object(h,'quiet'),patch.object(h,'call') as call,patch.object(h,'helper',side_effect=helper),patch.object(h,'snapshot') as snap,patch.object(h,'STATE',root):
                with self.assertRaisesRegex(ValueError,'digest differs'):storage.restore(c,backup)
                self.assertEqual([x.args for x in call.call_args_list],[('volume','create',h.vol(c,r)) for r in h.ROLES]+[('volume','rm',h.vol(c,r)) for r in h.ROLES]);snap.assert_not_called()
            self.assertFalse((root/'restored').exists())
    def test_restore_failure_only_removes_created_target_volumes(self):
        import storage
        h=m.core;c=self.config()
        with tempfile.TemporaryDirectory() as folder:
            backup=Path(folder);rows=[]
            for role in h.ROLES:
                p=backup/(role+'.tar');p.write_bytes(role.encode());rows.append(h.digest(p)+'  '+p.name+'\n')
            (backup/'SHA256.txt').write_text(''.join(rows))
            with patch.object(h,'assert_prepared'),patch.object(h,'inspect',return_value=None),patch.object(h,'volume_exists',return_value=False),patch.object(h,'call') as call,patch.object(h,'helper',side_effect=[None,OSError('simulated restore failure')]),patch.object(h,'snapshot') as snap,patch.object(h,'STATE',backup):
                with self.assertRaises(OSError):storage.restore(c,backup)
                roles=list(h.ROLES)[:2];self.assertEqual([x.args for x in call.call_args_list],[('volume','create',h.vol(c,r)) for r in roles]+[('volume','rm',h.vol(c,r)) for r in roles]);snap.assert_not_called()
            self.assertFalse((backup/'restored').exists())


import contextlib,hashlib,io,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock,patch
import lifecycle as l
import management as m

OLD='sha256:'+'1'*64
NEW='sha256:'+'2'*64

def fixture(root,revision='old',extra=False):
    root.mkdir(parents=True,exist_ok=True)
    names=['Dockerfile','compose.yaml','.dockerignore','razerctl','razerctl.py',*l.CANONICAL_REQUIRED,*l.VALIDATION_REQUIRED]
    if extra:names+=['application/new.py']
    for n in names:
        p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('contract' if n=='compose.yaml' else revision+' '+n)
    (root/'SOURCE_SHA256.txt').write_text(''.join(hashlib.sha256((root/n).read_bytes()).hexdigest()+'  '+n+'\n' for n in sorted(names)))

class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.parent=Path(self.temp.name);self.root=self.parent/'running';self.stage=self.parent/'release';fixture(self.root);fixture(self.stage,'new',True);self.state=self.root/'State';self.state.mkdir();self.cfg=self.root/'.env';self.c={**m.core.DEFAULTS,'MIRROR_VOLUME_PREFIX':'fixture'};self.cfg.write_text(''.join(f'{k}={self.c[k]}\n' for k in m.core.KEYS));self.d={'Id':'old-container','Image':OLD,'State':{'Running':True},'Config':{'Image':l.CANONICAL,'Labels':{'com.docker.compose.project':m.core.PROJECT,'com.docker.compose.service':'mirror'}},'Mounts':[{'Type':'volume','Name':m.core.vol(self.c,k),'Destination':v} for k,v in m.core.ROLES.items()]};self.d['Config']['Env']=[f'{k}={v}' for k,v in self.c.items()];self.m=Mock();self.m.ROOT=self.root;self.m.STATE=self.state;self.m.CFG=self.cfg;self.m.active.return_value=self.d;self.m.stamp.return_value='fixture'
    def test_incompatible_state_refused_without_writes(self):
        from operation import require_current_state
        control=self.parent/'control';discovery=self.parent/'discovery';control.mkdir();discovery.mkdir()
        current=control/'maintenance_status.json';current.write_bytes(b'current');require_current_state(control,discovery)
        obsolete=discovery/'phase99-foreign_state.json';obsolete.write_bytes(b'older')
        with self.assertRaisesRegex(RuntimeError,'incompatible state layout'):require_current_state(control,discovery)
        self.assertEqual(current.read_bytes(),b'current');self.assertEqual(obsolete.read_bytes(),b'older')
        obsolete.unlink();current.unlink();current.symlink_to('/etc/passwd')
        with self.assertRaisesRegex(RuntimeError,'unsafe state file'):require_current_state(control,discovery)
    def test_incompatible_transaction_refused(self):
        p=self.state/'Lifecycle';p.mkdir();(p/'current.json').write_text(json.dumps({'schema':1,'obsolete':True}))
        with patch.object(l.core,'call') as call:
            with self.assertRaisesRegex(RuntimeError,'invalid rollback record'):l.rollback(self.m,self.c)
            call.assert_not_called()
    def test_noncanonical_source_refused(self):
        n='obsolete/entry.py';p=self.stage/n;p.parent.mkdir();p.write_text('synthetic')
        mf=self.stage/'SOURCE_SHA256.txt';mf.write_text(mf.read_text()+l.core.digest(p)+'  '+n+'\n')
        with self.assertRaisesRegex(RuntimeError,'non-source path'):l.manifest(self.stage)
    def test_source_rejects_escape(self):
        p=self.stage/'SOURCE_SHA256.txt';p.write_text(p.read_text()+'0'*64+'  ../anything\n')
        with self.assertRaises(RuntimeError):l.manifest(self.stage)
    def test_source_rejects_runtime_path(self):
        p=self.stage/'SOURCE_SHA256.txt';p.write_text(p.read_text()+'0'*64+'  .env\n')
        with self.assertRaises(RuntimeError):l.manifest(self.stage)
    def test_copy_excludes_runtime_data(self):
        (self.stage/'.env').write_text('private');(self.stage/'unlisted').write_text('private');dest=self.parent/'copy';l.copy_source(self.stage,dest);self.assertFalse((dest/'.env').exists());self.assertFalse((dest/'unlisted').exists());self.assertEqual(l.manifest(dest),l.manifest(self.stage))
    def test_copy_source_refreshes_file_metadata(self):
        source=self.stage/'application/host.py';os.utime(source,(946684800,946684800))
        dest=self.parent/'fresh-copy';l.copy_source(self.stage,dest);copied=dest/'application/host.py'
        self.assertEqual(copied.read_bytes(),source.read_bytes())
        self.assertEqual(copied.stat().st_mode,source.stat().st_mode)
        self.assertNotEqual(copied.stat().st_mtime_ns,source.stat().st_mtime_ns)
        self.assertEqual(l.manifest(dest),l.manifest(self.stage))
    def test_source_roundtrip(self):
        prev=self.parent/'prev';l.copy_source(self.root,prev);before=l.manifest(self.root);l.install_source(self.stage,self.root);self.assertTrue((self.root/'application/new.py').exists());l.install_source(prev,self.root,{'application/new.py'},restoring=True);self.assertEqual(l.manifest(self.root),before);self.assertFalse((self.root/'application/new.py').exists());self.assertTrue(self.cfg.exists())
    def test_build_refuses_canonical(self):
        with patch.object(l.core,'call') as call:
            with self.assertRaises(RuntimeError):l.build(self.stage,l.CANONICAL,(),self.parent/'log')
            call.assert_not_called()
    def test_changed_compose_refused(self):
        p=self.stage/'compose.yaml';p.write_text('different');mf=self.stage/'SOURCE_SHA256.txt';mf.write_text('\n'.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  compose.yaml' if x.endswith('  compose.yaml') else x for x in mf.read_text().splitlines())+'\n')
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l,'build') as build:
            with self.assertRaises(RuntimeError):l.upgrade(self.m,self.c,self.stage,())
            build.assert_not_called()
    def test_rollback_refuses_changed_compose_before_docker_actions(self):
        record={'state':'active'}
        with patch.object(l,'read_record',return_value=(record,self.state)),patch.object(l,'manifest',side_effect=[{'compose.yaml':'old'},{'compose.yaml':'new'}]),patch.object(l.core,'call') as call:
            with self.assertRaisesRegex(RuntimeError,'incompatible Compose transaction'):l.rollback(self.m,self.c)
            call.assert_not_called()
    def test_failed_build_does_not_stop_or_tag(self):
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l,'build',side_effect=RuntimeError('failed')),patch.object(l.core,'call') as call:
            with self.assertRaises(RuntimeError):l.upgrade(self.m,self.c,self.stage,())
            call.assert_not_called();self.assertFalse((self.state/'Lifecycle/current.json').exists())
    def test_launch_forces_recreation_and_checks_active_identity(self):
        with patch.object(l.core,'wait_ready') as ready:
            self.assertIs(l.launch(self.m,self.c),self.d)
            self.assertEqual([x.args for x in self.m.compose.call_args_list],[(self.c,'config','-q'),(self.c,'up','-d','--no-build','--force-recreate')])
            ready.assert_called_once_with();self.m.active.assert_called_once_with(self.c)
    def test_launch_does_not_accept_stale_container_identity(self):
        self.m.active.side_effect=RuntimeError('running image tag changed')
        with patch.object(l.core,'wait_ready'):
            with self.assertRaisesRegex(RuntimeError,'running image tag changed'):l.launch(self.m,self.c)
    def test_same_image_with_runtime_changes_refused(self):
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l,'build',return_value=OLD),patch.object(l.core,'call') as call:
            with self.assertRaisesRegex(RuntimeError,'candidate equals current image'):l.upgrade(self.m,self.c,self.stage,())
            call.assert_not_called();self.assertFalse((self.state/'Lifecycle/current.json').exists())
    def test_documentation_only_same_image_upgrade_and_rollback(self):
        import shutil
        shutil.rmtree(self.stage);shutil.copytree(self.root,self.stage,ignore=shutil.ignore_patterns('State','.env'))
        for root in (self.root,self.stage):
            p=root/'README.md';p.write_text('old' if root==self.root else 'new')
            mf=root/'SOURCE_SHA256.txt';mf.write_text(mf.read_text()+hashlib.sha256(p.read_bytes()).hexdigest()+'  README.md\n')
        before=l.manifest(self.root);after=l.manifest(self.stage)
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l.core,'quiet'),patch.object(l,'build',return_value=OLD),patch.object(l,'image',return_value=OLD),patch.object(l,'launch'),patch.object(l.core,'snapshot'),patch.object(l.core,'compare'),patch.object(l.core,'call'),contextlib.redirect_stdout(io.StringIO()):
            l.upgrade(self.m,self.c,self.stage,())
        rec,_=l.read_record(self.m);self.assertEqual((rec['previous'],rec['candidate'],rec['state']),(OLD,OLD,'active'));self.assertEqual(l.manifest(self.root),after)
        with patch.object(l,'image',return_value=OLD),patch.object(l.core,'inspect',return_value=self.d),patch.object(l.core,'users',return_value={self.d['Id']}),patch.object(l.core,'quiet'),patch.object(l.core,'idle'),patch.object(l,'launch'),patch.object(l.core,'call'),contextlib.redirect_stdout(io.StringIO()):
            l.rollback(self.m,self.c)
        self.assertEqual(l.manifest(self.root),before);self.assertEqual(l.read_record(self.m)[0]['state'],'rolled_back')
    def test_upgrade_and_recorded_rollback(self):
        before=l.manifest(self.root)
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l.core,'quiet'),patch.object(l,'build',return_value=NEW),patch.object(l,'image',return_value=NEW),patch.object(l,'launch'),patch.object(l.core,'snapshot'),patch.object(l.core,'compare'),patch.object(l.core,'call') as call,contextlib.redirect_stdout(io.StringIO()):l.upgrade(self.m,self.c,self.stage,())
        rec,txn=l.read_record(self.m);self.assertEqual(rec['previous'],OLD);self.assertEqual(rec['candidate'],NEW);self.assertEqual(rec['state'],'active');self.assertEqual(l.manifest(self.root),l.manifest(self.stage));self.assertEqual((self.state/'prepared').read_text().strip(),NEW);self.assertTrue(any(x.args==('tag',OLD,l.previous_tag(rec['transaction'])) for x in call.call_args_list))
        current={**self.d,'Image':NEW,'Id':'new-container'}
        with patch.object(l,'image',return_value=OLD),patch.object(l.core,'inspect',return_value=current),patch.object(l.core,'users',return_value={'new-container'}),patch.object(l.core,'quiet'),patch.object(l.core,'idle'),patch.object(l,'launch'),patch.object(l.core,'call') as call,contextlib.redirect_stdout(io.StringIO()):l.rollback(self.m,self.c)
        self.assertEqual(l.manifest(self.root),before);self.assertEqual(l.read_record(self.m)[0]['state'],'rolled_back');self.assertFalse((self.root/'application/new.py').exists());self.assertEqual((self.state/'prepared').read_text().strip(),OLD)
    def test_failed_cutover_restores_previous(self):
        before=l.manifest(self.root)
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l.core,'quiet'),patch.object(l,'build',return_value=NEW),patch.object(l,'image',side_effect=[NEW,OLD]),patch.object(l,'launch',side_effect=[RuntimeError('candidate failed'),None]),patch.object(l.core,'inspect',return_value=None),patch.object(l.core,'snapshot'),patch.object(l.core,'call'),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(RuntimeError):l.upgrade(self.m,self.c,self.stage,())
        self.assertEqual(l.manifest(self.root),before);self.assertEqual(l.read_record(self.m)[0]['state'],'rolled_back');self.assertEqual((self.state/'prepared').read_text().strip(),OLD)
    def test_rollback_refuses_config_drift_before_docker_changes(self):
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l.core,'quiet'),patch.object(l,'build',return_value=NEW),patch.object(l,'image',return_value=NEW),patch.object(l,'launch'),patch.object(l.core,'snapshot'),patch.object(l.core,'compare'),patch.object(l.core,'call'),contextlib.redirect_stdout(io.StringIO()):l.upgrade(self.m,self.c,self.stage,())
        self.cfg.write_text('changed')
        with patch.object(l.core,'call') as call:
            with self.assertRaises(RuntimeError):l.rollback(self.m,self.c)
            call.assert_not_called()
    def test_upgrade_changed_config_refused_after_build(self):
        def mutate(*args):self.cfg.write_text('changed');return NEW
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l,'build',side_effect=mutate),patch.object(l.core,'call') as call:
            with self.assertRaises(RuntimeError):l.upgrade(self.m,self.c,self.stage,())
            call.assert_not_called()
    def test_exact_compose_transition_only(self):
        old,new=({'compose.yaml':x} for x in l.SHARED_HTTPS)
        self.assertTrue(l.compatible_compose(old,new))
        self.assertTrue(l.compatible_compose(new,new))
        self.assertFalse(l.compatible_compose(new,old))
        self.assertFalse(l.compatible_compose(old,{'compose.yaml':'other'}))
        self.assertFalse(l.compatible_compose({'compose.yaml':'other'},new))
    def test_separate_port_options_rejected_without_config_change(self):
        original=self.cfg.read_bytes()
        for args in (['portal-port','19444'],['configure','--portal-port','19444']):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as exc:
                m.main(args)
            self.assertEqual(exc.exception.code,2)
        self.assertEqual(self.cfg.read_bytes(),original)
    def test_legacy_port_setting_does_not_change_shared_origin(self):
        import vault
        with patch.dict(os.environ,{'MIRROR_PORTAL_PORT':'19444'}):
            self.assertEqual(vault.published_port(),443)
            self.assertFalse(hasattr(vault,'portal_urls'))
    def test_shared_password_commands(self):
        with patch.object(m,'STATE',self.root),patch.object(m,'EVIDENCE',self.root),patch.object(m,'config',return_value=self.c),patch.object(l,'password') as change:
            m.main(['dashboard-password'])
            change.assert_called_once_with(m,self.c)
    def test_password_command_no_secret_argument(self):
        with patch.object(l.core,'call') as call:
            l.password(self.m,self.c)
        call.assert_called_once_with('exec','-it',m.core.NAME,'razer','dashboard','password')
    def test_password_before_start_and_cancelled_retry(self):
        import subprocess
        actions=[]
        def run(*args,**kw):
            actions.append(args)
            if args[0]=='run' and len(actions)==1:raise subprocess.CalledProcessError(1,'docker')
        with patch.object(m.core,'assert_prepared'),patch.object(m.core,'inspect',return_value=None),patch.object(m.core,'users',return_value=set()),patch.object(m.core,'volume_exists',return_value=True),patch.object(m.core,'call',side_effect=run),patch.object(m,'compose') as start,patch('sys.stdin.isatty',return_value=True),patch('sys.stdout.isatty',return_value=True):
            with self.assertRaises(subprocess.CalledProcessError):m.up(self.c)
            start.assert_not_called()
            m.up(self.c)
            start.assert_called_once_with(self.c,'up','-d','--no-build')
        self.assertEqual(len(actions),2)
        for args in actions:
            self.assertIn('-it',args)
            self.assertIn('none',args)
            self.assertIn('first_start=True',args[-1])
            self.assertIn(m.core.vol(self.c,'feedback')+':/feedback',args)
    def test_upgrade_refuses_managed_path_removal(self):
        n='docs/user.md';p=self.root/n;p.parent.mkdir();p.write_text('keep')
        rows=l.manifest(self.root);rows[n]=l.core.digest(p)
        (self.root/'SOURCE_SHA256.txt').write_text(''.join(f'{h}  {name}\n' for name,h in sorted(rows.items())))
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l,'build') as build:
            with self.assertRaisesRegex(RuntimeError,'cannot remove managed source paths'):l.upgrade(self.m,self.c,self.stage,())
            build.assert_not_called()
        self.assertEqual(p.read_text(),'keep')
    def test_install_refuses_removal_outside_rollback(self):
        rows=l.manifest(self.root);n='docs/user.md';p=self.root/n;p.parent.mkdir();p.write_text('keep');rows[n]=l.core.digest(p)
        (self.root/'SOURCE_SHA256.txt').write_text(''.join(f'{h}  {name}\n' for name,h in sorted(rows.items())))
        with self.assertRaisesRegex(RuntimeError,'cannot remove managed source paths'):l.install_source(self.stage,self.root,{n})
        self.assertEqual(p.read_text(),'keep')
    def test_verified_source_removal_and_rollback(self):
        n='docs/obsolete.md';p=self.root/n;p.parent.mkdir();p.write_text('managed')
        unmanaged=p.parent/'user.md';unmanaged.write_text('untouched')
        old=l.manifest(self.root);old[n]=l.core.digest(p)
        (self.root/'SOURCE_SHA256.txt').write_text(''.join(f'{h}  {name}\n' for name,h in sorted(old.items())))
        with self.assertRaisesRegex(RuntimeError,'cannot remove managed source paths'):
            l.source_delta(self.root,self.stage,approved_removals={n,'docs/user.md'})
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l.core,'quiet'),patch.object(l,'build',return_value=NEW),patch.object(l,'image',return_value=NEW),patch.object(l,'launch'),patch.object(l.core,'snapshot'),patch.object(l.core,'compare'),patch.object(l.core,'call'),contextlib.redirect_stdout(io.StringIO()):
            l.upgrade(self.m,self.c,self.stage,(),approved_removals={n})
        self.assertFalse(p.exists());self.assertEqual(unmanaged.read_text(),'untouched')
        with patch.object(l,'image',return_value=OLD),patch.object(l.core,'inspect',return_value=None),patch.object(l.core,'quiet'),patch.object(l,'launch'),patch.object(l.core,'call'),contextlib.redirect_stdout(io.StringIO()):
            l.rollback(self.m,self.c)
        self.assertEqual(l.manifest(self.root),old);self.assertEqual(p.read_text(),'managed');self.assertEqual(unmanaged.read_text(),'untouched')

    def test_failed_cutover_restores_removed_source(self):
        n='docs/obsolete.md';p=self.root/n;p.parent.mkdir();p.write_text('managed')
        old=l.manifest(self.root);old[n]=l.core.digest(p)
        (self.root/'SOURCE_SHA256.txt').write_text(''.join(f'{h}  {name}\n' for name,h in sorted(old.items())))
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l.core,'quiet'),patch.object(l,'build',return_value=NEW),patch.object(l,'image',side_effect=[NEW,OLD]),patch.object(l,'launch',side_effect=[RuntimeError('candidate failed'),None]),patch.object(l.core,'inspect',return_value=None),patch.object(l.core,'snapshot'),patch.object(l.core,'call'),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError,'candidate failed'):
                l.upgrade(self.m,self.c,self.stage,(),approved_removals={n})
        self.assertEqual(l.manifest(self.root),old);self.assertEqual(p.read_text(),'managed')

    def test_obsolete_host_commands_unavailable(self):
        for cmd in ('source-retirement','retirement-plan'):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as result:m.main([cmd])
            self.assertEqual(result.exception.code,2)


    def test_two_predecessor_retention(self):
        base=self.state/'Lifecycle';base.mkdir()
        ids=['a'*32,'b'*32,'c'*32]
        images=['sha256:'+c*64 for c in '1234']
        records=[]
        for i,tid in enumerate(ids):
            folder=base/tid;folder.mkdir()
            rec={'schema':1,'transaction':tid,'previous':images[i],'candidate':images[i+1],
                 'config_sha256':'0'*64,'old_manifest':str(i)*64,'new_manifest':str(i+1)*64,'state':'active'}
            records.append(rec)
            if i:(folder/'prior.json').write_text(json.dumps(records[i-1]))
        with patch.object(l,'recorded_tag',return_value=l.previous_tag(ids[0])),patch.object(l,'manifest'),patch.object(l.core,'digest',return_value='0'*64),patch.object(l,'image',return_value=images[0]),patch.object(l.core,'call',return_value=Mock(returncode=0)) as call:
            l.retain_two(self.m,records[2])
            call.assert_called_once_with('image','rm',l.previous_tag(ids[0]),check=False,capture=True)
        self.assertEqual(l.prior_record(self.m,records[2]),records[1])
        self.assertIsNone(l.prior_record(self.m,records[1]))
        self.assertTrue((base/ids[0]).is_dir())
        (base/ids[1]/'prior.json').write_text(json.dumps(records[0]))
        with patch.object(l,'recorded_tag',return_value=l.previous_tag(ids[0])),patch.object(l,'manifest'),patch.object(l.core,'digest',return_value='0'*64),patch.object(l,'image',return_value=images[0]),patch.object(l.core,'call',return_value=Mock(returncode=1)):
            l.retain_two(self.m,records[2])
        self.assertEqual(l.prior_record(self.m,records[1]),records[0])
        with patch.object(l,'recorded_tag',return_value=l.previous_tag(ids[0])),patch.object(l,'manifest'),patch.object(l.core,'digest',return_value='0'*64),patch.object(l,'image',return_value=images[1]),patch.object(l.core,'call') as call:
            with self.assertRaisesRegex(RuntimeError,'missing or changed'):l.retain_two(self.m,records[2])
            call.assert_not_called()
        self.assertEqual(l.prior_record(self.m,records[1]),records[0])



    def test_two_sequential_source_rollbacks(self):
        middle=self.parent/'middle';latest=self.parent/'latest'
        l.copy_source(self.stage,middle)
        l.copy_source(self.stage,latest)
        target=latest/'application/new.py';target.write_text('newest source')
        mf=latest/'SOURCE_SHA256.txt'
        mf.write_text(''.join(l.core.digest(latest/n)+'  '+n+'\n' for n in sorted(x.split('  ',1)[1] for x in mf.read_text().splitlines())))
        before=l.manifest(self.root);mid=l.manifest(middle)
        newest='sha256:'+'9'*64
        tags={}
        def call(*args,**kwargs):
            if args[0]=='tag':tags[args[2]]=args[1]
            return Mock(returncode=0)
        def image(tag,missing=False):
            return tags.get(tag)
        def build(source,tag,*args):
            tags[tag]=NEW if l.manifest(source)==mid else newest
            return tags[tag]
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l.core,'quiet'),patch.object(l,'build',side_effect=build),patch.object(l,'image',side_effect=image),patch.object(l,'launch'),patch.object(l.core,'snapshot'),patch.object(l.core,'compare',return_value=False),patch.object(l.core,'call',side_effect=call),patch.object(l.core,'inspect',return_value=None),contextlib.redirect_stdout(io.StringIO()):
            l.upgrade(self.m,self.c,middle,())
            self.d['Image']=NEW
            l.upgrade(self.m,self.c,latest,())
            self.assertEqual(l.manifest(self.root),l.manifest(latest))
            l.rollback(self.m,self.c)
            self.assertEqual(l.manifest(self.root),mid)
            self.assertEqual(l.read_record(self.m)[0]['state'],'active')
            l.rollback(self.m,self.c)
            self.assertEqual(l.manifest(self.root),before)
            self.assertEqual(l.read_record(self.m)[0]['state'],'rolled_back')
            with self.assertRaisesRegex(RuntimeError,'no active rollback transaction'):l.rollback(self.m,self.c)


class ApplicationLayout(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/'active';self.stage=Path(self.temp.name)/'stage'
        fixture(self.root);fixture(self.stage,'new')
    def add(self,name,body=b'new source'):
        path=self.stage/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(body)
        mf=self.stage/'SOURCE_SHA256.txt';mf.write_text(mf.read_text()+hashlib.sha256(body).hexdigest()+'  '+name+'\n')
    def layout(self):
        self.add('application/extra.py')
    def test_complete_application_roundtrip(self):
        self.layout();before=l.manifest(self.root);new=l.manifest(self.stage)
        prev=self.root.parent/'previous';l.copy_source(self.root,prev)
        l.install_source(self.stage,self.root)
        self.assertEqual(l.manifest(self.root),new)
        self.assertEqual((self.root/'application/mirror').stat().st_mode&0o777,0o755)
        self.assertEqual((self.root/'application/service.py').stat().st_mode&0o777,0o644)
        l.install_source(prev,self.root,set(new)-set(before),restoring=True)
        self.assertEqual(l.manifest(self.root),before)
        self.assertFalse((self.root/'application/extra.py').exists())
    def test_partial_application_refused(self):
        mf=self.stage/'SOURCE_SHA256.txt';mf.write_text(''.join(line for line in mf.read_text().splitlines(keepends=True) if not line.rstrip().endswith('  application/service.py')))
        with self.assertRaisesRegex(RuntimeError,'incomplete application layout'):l.manifest(self.stage)
    def test_application_symlink_refused(self):
        self.layout();p=self.stage/'application/service.py';p.unlink();p.symlink_to(self.stage/'application/extra.py')
        with self.assertRaisesRegex(RuntimeError,'unsafe source path'):l.manifest(self.stage)
    def test_application_non_source_refused(self):
        self.layout();self.add('application/State/private.txt')
        with self.assertRaisesRegex(RuntimeError,'non-source application path'):l.manifest(self.stage)
    def test_application_destination_symlink_refused(self):
        self.layout();external=self.root.parent/'outside';external.mkdir();(self.root/'application/extra.py').symlink_to(external/'extra.py')
        before=l.manifest(self.root)
        with self.assertRaisesRegex(RuntimeError,'unsafe destination path'):l.install_source(self.stage,self.root)
        self.assertEqual(l.manifest(self.root),before);self.assertEqual(list(external.iterdir()),[])
    def test_application_hidden_state_refused(self):
        self.layout();self.add('application/.env')
        with self.assertRaisesRegex(RuntimeError,'non-source path'):l.manifest(self.stage)

class ValidationLayout(unittest.TestCase):
    setUp=ApplicationLayout.setUp
    add=ApplicationLayout.add
    layout=ApplicationLayout.layout
    def validation_layout(self):
        import shutil
        shutil.rmtree(self.stage)
        self.stage.mkdir()
        (self.stage/'SOURCE_SHA256.txt').write_text('')
        self.add('validation/extra.py')
        for name in sorted(l.CURRENT_REQUIRED):
            self.add(name,(self.root/name).read_bytes() if name=='compose.yaml' else b'new source')

    def test_source_folders_migrate_and_rollback(self):
        self.validation_layout()
        old=l.manifest(self.root)
        new=l.manifest(self.stage)
        prior=self.root.parent/'snapshot'
        l.copy_source(self.root,prior)
        allowed=l.relocation_set(old,new)
        self.assertIn('application/vault_portal.py',allowed)
        self.assertEqual(allowed,set(old)-set(new))
        delta=l.source_delta(self.root,self.stage,approved_removals=allowed)
        l.install_source(self.stage,self.root,delta['removed'],prior=old,approved_removals=allowed)
        self.assertEqual(l.manifest(self.root),new)
        self.assertFalse((self.root/'application/vault_portal.py').exists())
        l.install_source(prior,self.root,delta['added'],prior=new,restoring=True)
        self.assertEqual(l.manifest(self.root),old)

    def test_incomplete_or_mixed_folders_rejected(self):
        self.validation_layout()
        self.add('application/farm_page.py')
        with self.assertRaisesRegex(RuntimeError,'mixed application'):l.manifest(self.stage)

    def test_image_source_mapping_and_checksum_mismatch(self):
        self.validation_layout();rows=l.manifest(self.stage)
        expected=l.image_sources(rows)
        self.assertEqual(expected['/app/log_display.py'],rows['application/diagnostics/log_display.py'])
        self.assertEqual(expected['/usr/local/bin/razer'],rows['application/mirror'])
        self.assertEqual(expected['/app/runtime_logging/sitecustomize.py'],rows['application/runtime_logging/sitecustomize.py'])
        self.assertEqual(expected['/app/validation/management.py'],rows['validation/management.py'])
        actual={**expected,'/app/log_display.py':'0'*64,'/app/service.py':None}
        with patch.object(l.core,'call',return_value=Mock(stdout=json.dumps(actual))) as call:
            self.assertEqual(l.image_source_mismatches(NEW,expected),['/app/log_display.py','/app/service.py'])
            args=call.call_args.args;self.assertIn(NEW,args);self.assertIn('--read-only',args);self.assertNotIn('-v',args)
        with patch.object(l.core,'call',return_value=Mock(stdout='{}')):
            with self.assertRaisesRegex(RuntimeError,'invalid image source checksum report'):l.image_source_mismatches(NEW,expected)

    def test_current_release_build_requires_complete_layout(self):
        # Older predecessor manifests remain readable but cannot be mistaken for
        # a complete current build candidate.
        self.assertTrue(l.manifest(self.stage))
        with patch.object(l.core,'call') as docker:
            with self.assertRaisesRegex(RuntimeError,'incomplete current release layout'):
                l.build(self.stage,l.CANDIDATE,(),self.root/'log')
            docker.assert_not_called()

    def test_independent_build_context_and_uncached_retry(self):
        self.validation_layout();rows=l.manifest(self.stage)
        (self.stage/'.env').write_text('private')
        (self.stage/'unmanaged').write_text('private')
        contexts=[];calls=[]
        def docker(*args,**kw):
            calls.append(args)
            if args[0]=='build':
                context=kw['cwd'];contexts.append(context)
                self.assertNotIn(self.root,context.parents);self.assertNotIn(self.stage,context.parents)
                self.assertEqual(args[-1],'.');self.assertEqual(l.manifest(context),rows)
                self.assertFalse((context/'.env').exists());self.assertFalse((context/'unmanaged').exists())
            elif args[0]=='run':self.assertIn(NEW,args)
        log=self.root/'State'/'Unit_Tests.log'
        with patch.object(l.core,'ROOT',self.root),patch.object(l.core,'call',side_effect=docker),patch.object(l,'image',return_value=NEW),patch.object(l,'image_source_mismatches',side_effect=[['/app/log_display.py'],[]]) as verify,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(l.build(self.stage,l.CANDIDATE,(('validation.management.Lifecycle',),),log),NEW)
        self.assertEqual(verify.call_count,2);self.assertEqual(contexts[0],contexts[1]);self.assertFalse(contexts[0].exists())
        self.assertEqual(calls[0],('build','-t',l.CANDIDATE,'.'));self.assertEqual(calls[1],('build','--no-cache','-t',l.CANDIDATE,'.'))
        self.assertIn('Image source checksum mismatch: /app/log_display.py',log.read_text())
        self.assertIn('image source checksums verified',log.read_text())

    def test_persistent_image_source_mismatch_blocks_regression(self):
        self.validation_layout();log=self.root/'Unit_Tests.log'
        with patch.object(l.core,'ROOT',self.root),patch.object(l.core,'call') as call,patch.object(l,'image',return_value=NEW),patch.object(l,'image_source_mismatches',return_value=['/app/service.py']),contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError,'candidate image source mismatch after uncached rebuild'):
                l.build(self.stage,l.CANDIDATE,(('validation.management.Lifecycle',),),log)
        self.assertEqual([c.args[0] for c in call.call_args_list],['build','build'])
        self.assertIn('/app/service.py',log.read_text())

    def test_validation_roundtrip(self):
        self.validation_layout(); before=l.manifest(self.root); new=l.manifest(self.stage)
        prev=self.root.parent/'previous'; l.copy_source(self.root,prev)
        allowed=l.relocation_set(before,new)
        l.install_source(self.stage,self.root,allowed,approved_removals=allowed)
        self.assertEqual(l.manifest(self.root),new)
        l.install_source(prev,self.root,set(new)-set(before),restoring=True)
        self.assertEqual(l.manifest(self.root),before)
        self.assertFalse((self.root/'validation/extra.py').exists())
    def test_validation_incomplete_refused(self):
        mf=self.stage/'SOURCE_SHA256.txt';mf.write_text(''.join(line for line in mf.read_text().splitlines(keepends=True) if not line.rstrip().endswith('  validation/__init__.py')))
        with self.assertRaisesRegex(RuntimeError,'incomplete validation layout'):l.manifest(self.stage)
    def test_validation_non_source_refused(self):
        self.validation_layout();self.add('validation/private.txt')
        with self.assertRaisesRegex(RuntimeError,'non-source validation path'):l.manifest(self.stage)
    def test_validation_nested_refused(self):
        self.validation_layout();self.add('validation/private/data.py')
        with self.assertRaisesRegex(RuntimeError,'non-source validation path'):l.manifest(self.stage)
    def test_validation_source_symlink_refused(self):
        self.validation_layout();p=self.stage/'validation/__init__.py';p.unlink();p.symlink_to(self.stage/'application/service.py')
        with self.assertRaisesRegex(RuntimeError,'unsafe source path'):l.manifest(self.stage)
    def test_validation_destination_symlink_refused(self):
        self.validation_layout();outside=self.root.parent/'outside';outside.mkdir();(self.root/'validation/extra.py').symlink_to(outside/'extra.py')
        before=l.manifest(self.root)
        allowed=l.relocation_set(before,l.manifest(self.stage))
        with self.assertRaisesRegex(RuntimeError,'unsafe destination path'):l.install_source(self.stage,self.root,allowed,approved_removals=allowed)
        self.assertEqual(l.manifest(self.root),before);self.assertEqual(list(outside.iterdir()),[])
    def test_validation_unmanaged_file_refused_before_build(self):
        self.validation_layout();q=self.root/'validation/extra.py';q.write_text('unmanaged')
        manager=Mock();manager.ROOT=self.root;manager.active.return_value={}
        with patch.object(l.core,'assert_prepared'),patch.object(l.core,'idle'),patch.object(l,'build') as build:
            with self.assertRaisesRegex(RuntimeError,'unmanaged source destination'):l.upgrade(manager,{},self.stage,())
            build.assert_not_called()
        self.assertEqual(q.read_text(),'unmanaged')
