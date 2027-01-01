"""Static, extended and dynamic compatibility against independent resource evidence."""
import argparse,hashlib,http.client,json,sys
from pathlib import Path
from urllib.parse import urlsplit
from tools import APPLICATION_DIR,verify_tls as tls,evidence
import dynamic_compatibility as dynamic
import compatibility
ORIGIN='https://apps.razer.com'

def static_audit(ip,ctx,audit,records,rules):
    rows=[]
    def check(category,url,expected_status,digest=None,headers=None,location=None):
        
        row={'category':category,'url':url,'expected_status':expected_status}
        try:
            actual,_=tls.request(ip,ctx,url,headers=headers);row.update(actual)
            row['pass']=actual['status']==expected_status and (digest is None or digest==actual['sha256']) and (location is None or actual['location']==location)
        except (OSError,http.client.HTTPException,ValueError) as e:row.update(error=type(e).__name__,**{'pass':False})
        rows.append(row)
    def skip(category,url,reason): rows.append({'category':category,'url':url,'skipped':reason})
    for r in audit['historical_revisions']:
        match=r['matched_url']
        if r['status']=='not_verified': check('unresolved_revision',r['url'],404)
        elif match in records: check('verified_revision',r['url'],200,records[match]['sha256'])
        else: skip('verified_revision',r['url'],'audit record absent')
    for key in ('navigation','launcher'):
        for url,(base,pin) in sorted(rules[key].items()):
            # An exact indexed response takes precedence. Otherwise verify the pinned alias.
            if url in records: check(key,url,200,records[url]['sha256'])
            elif base in records and records[base]['sha256']==pin: check(key,url,200,pin)
            else: skip(key,url,'pinned base unavailable')
    for key in ('d','_','t'):
        for path in rules[key]:
            base='https://apps.razer.com'+path
            if base in records: check('timestamp',base+'?'+key+'=1796600000000',200,records[base]['sha256'])
            else: skip('timestamp',base,'base unavailable')
    for query in ('timestamp=1796600000000','v=0.0.86'):
        base='https://apps.razer.com/synapse/dashboard/manifest.json'
        if base in records: check('timestamp',base+'?'+query,200,records[base]['sha256'])
    for r in audit['index_records']:
        if r['index']=='api_integrity.json' and r['status']=='verified':
            if urlsplit(r['url']).scheme=='https': check('exact_api',r['url'],200,r['sha256'])
            else: skip('exact_api',r['url'],'HTTP-only origin outside this HTTPS test')
    check('redirect','https://apps.razer.com/app-launcher',301,location='/app-launcher/')
    check('unknown_query','https://apps.razer.com/app-launcher/?unrecognized=1',404)
    for header in ('Authorization','Proxy-Authorization'):
        check('privacy','https://apps.razer.com/app-launcher/',403,headers={header:'synthetic-test'})
    if 'https://apps.razer.com/app-launcher/' in records:check('public_cookie','https://apps.razer.com/app-launcher/',200,records['https://apps.razer.com/app-launcher/']['sha256'],headers={'Cookie':'synthetic-test'})
    else:skip('public_cookie','https://apps.razer.com/app-launcher/','verified baseline absent')
    return rows

def extended_audit(ip,ctx,records,rules):
    rows = []

    def check(category, url, status, *, method='GET', headers=None, digest=None,
              size=None, expect_headers=None, absent_headers=(), expected_prefix=None):
        p = urlsplit(url)
        row = {'category': category, 'url': url, 'method': method, 'expected_status': status}
        prefix=b''
        try:
            actual,prefix,_,_,response_headers=tls.request_details(ip,ctx,url,method=method,headers=headers)
            actual_headers={k:response_headers.get(k.lower()) for k in (*tuple((expect_headers or {})),*absent_headers)}
            row.update(actual,headers=actual_headers)
            row['pass']=(actual['status']==status and (digest is None or digest==actual['sha256']) and (size is None or size==actual['bytes']) and (expected_prefix is None or prefix==expected_prefix) and all(actual_headers[k]==v for k,v in (expect_headers or {}).items()) and all(actual_headers[k] is None for k in absent_headers))
        except (OSError,ValueError,http.client.HTTPException) as exc:row.update(error=type(exc).__name__,**{'pass':False})
        rows.append(row)
        return row, prefix

    def missing(category, url):
        rows.append({'category': category, 'url': url, 'skipped': 'verified baseline resource absent'})

    preflight = {'Origin': ORIGIN, 'Access-Control-Request-Method': 'GET',
                 'Access-Control-Request-Headers': 'range, x-customer-header'}
    no_creds = ('Access-Control-Allow-Credentials',)
    for url in rules['modules']:
        rec = records.get(url)
        if not rec:
            missing('module', url); continue
        total = rec['bytes']
        # Authenticate the complete body before using its prefix as range evidence.
        row, prefix = check('segment_full', url + '?pindex=0', 200,
                            digest=rec['sha256'], size=total,
                            headers={'Origin': ORIGIN},
                            expect_headers={'Access-Control-Allow-Origin': ORIGIN},
                            absent_headers=no_creds)
        check('module_preflight', url + '?pindex=1', 200, method='OPTIONS',
              headers=preflight, size=0,
              expect_headers={'Access-Control-Allow-Origin': ORIGIN,
                              'Access-Control-Allow-Methods': 'GET, HEAD',
                              'Access-Control-Allow-Headers': 'range, x-customer-header'},
              absent_headers=no_creds)
        check('segment_head', url + '?pindex=2', 200, method='HEAD', size=0,
              expect_headers={'Content-Length': str(total)})
        if not row['pass'] or total < 16:
            missing('segment_range', url); continue
        for selector, start, end in ((1, 0, 15), (7, 2, 15)):
            body = prefix[start:end + 1]
            check('segment_range', url + '?pindex=' + str(selector), 206,
                  headers={'Origin': ORIGIN, 'Range': f'bytes={start}-{end}'},
                  size=len(body), digest=hashlib.sha256(body).hexdigest(),
                  expect_headers={'Content-Range': f'bytes {start}-{end}/{total}',
                                  'Access-Control-Allow-Origin': ORIGIN}, absent_headers=no_creds)

    for url in rules['retry']:
        if url not in records: missing('metadata_retry', url); continue
        check('metadata_retry', url + '?d=1796600000000&attempt=5', 200,
              digest=records[url]['sha256'], size=records[url]['bytes'])
    for url, pin in rules['release_notes'].items():
        if url not in records or records[url]['sha256']!=pin: missing('release_note_timestamp', url); continue
        check('release_note_timestamp', url + '?d=1796600000000', 200,
              digest=records[url]['sha256'], size=records[url]['bytes'])
    for url in rules['release_api']:
        if url not in records: missing('release_api_order', url); continue
        p=urlsplit(url)
        reordered=p._replace(query='&'.join(reversed(p.query.split('&')))).geturl()
        check('release_api_order', reordered, 200, digest=records[url]['sha256'], size=records[url]['bytes'])

    url = rules['modules'][0]
    for query in ('pindex=-1', 'pindex=01', 'pindex=1000000000', 'pindex=1&unknown=1', 'pindex=1&pindex=2'):
        check('invalid_selector', url+'?'+query, 404)
    for override in ({'Origin':'https://example.invalid'},
                     {'Access-Control-Request-Method':'POST'},
                     {'Access-Control-Request-Headers':'authorization'},
                     {'Cookie':'synthetic-test'}):
        check('preflight_rejection', url+'?pindex=1', 403, method='OPTIONS',
              headers=preflight | override, absent_headers=('Access-Control-Allow-Origin', *no_creds))
    check('preflight_rejection', 'https://app-assets.razer.com/files/unknown-test.dll?pindex=0', 404,
          method='OPTIONS', headers=preflight)
    check('module_privacy', url+'?pindex=0',403,headers={'Authorization':'synthetic-test'})
    check('invalid_range', url+'?pindex=1',416,headers={'Range':'bytes=999999999999-'})
    check('release_api_rejection','https://apps.razer.com/api/release-notes?os=windows&app=synapse&token=synthetic-test',403)
    check('release_api_rejection','https://apps.razer.com/api/release-notes?os=windows&app=unknown',404)
    return rows

def dynamic_audit(ip,ctx,records,aliases):
    rows=[]
    for url,pin in sorted(aliases.items()):
        base,revision=dynamic.split_revision(url); p=urlsplit(url)
        row={'url':url,'base':base,'expected_sha256':pin}
        expected=records.get(base)
        if dynamic.is_bundled(url,compatibility.RULES):
            row.update({'pass':False,'reason':'bundled_override'});rows.append(row);continue
        if not expected or expected.get('sha256')!=pin:
            row.update({'pass':False,'reason':'independent_baseline_mismatch_or_missing'});rows.append(row);continue
        try:
            actual,_=tls.request(ip,ctx,url);row.update(actual)
            row['pass']=actual['status']==200 and actual['sha256']==pin and actual['md5']==revision and actual['bytes']==expected.get('bytes')
        except (OSError,ValueError,http.client.HTTPException) as e:row.update({'pass':False,'error':type(e).__name__})
        rows.append(row)
    # Force a non-bundled revision lookup even when the export is empty.
    target='/synapse/assets/__unknown_dynamic_revision__.js?__WB_REVISION__='+'0'*32
    row={'category':'unknown_dynamic_revision','url':dynamic.HOST+target}
    try:
        actual,_=tls.request(ip,ctx,dynamic.HOST+target,limit=2*1024**2);row.update(actual);row['pass']=actual['status']==404 and not actual['bytes']
    except (OSError,ValueError,http.client.HTTPException) as e:row.update({'pass':False,'error':type(e).__name__})
    rows.append(row)
    return rows

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);tls.add_client_args(p);p.add_argument('--baseline',type=Path,required=True);p.add_argument('--rules',type=Path,default=APPLICATION_DIR/'compatibility_rules.json');p.add_argument('--aliases',type=Path);a=p.parse_args(argv);ip,ctx=tls.verified_client_args(p,a)
    try:audit=evidence.read(a.baseline);records=evidence.records(audit);rules=evidence.read(a.rules);aliases=dynamic.decode(a.aliases.read_bytes()) if a.aliases else {}
    except (OSError,ValueError,KeyError) as exc:p.error(str(exc))
    groups={'static':static_audit(ip,ctx,audit,records,rules),'extended':extended_audit(ip,ctx,records,rules),'dynamic':dynamic_audit(ip,ctx,records,aliases)}
    if not aliases:groups['dynamic'].append({'category':'positive_alias_delivery','skipped':'no verified aliases supplied','pass':None})
    result,status=evidence.grouped_report(groups);print(json.dumps(result,indent=2));return status
if __name__=='__main__':sys.exit(main())
