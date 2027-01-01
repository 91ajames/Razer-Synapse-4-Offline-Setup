"""Unified client audit: TLS, recovery, device pages, navigation, cookies and typed resources."""
import argparse,hashlib,http.client,json,sys
from pathlib import Path
from urllib.parse import urlsplit
from tools import verify_tls as tls,evidence

ORIGIN='https://apps.razer.com'
CORS={'Origin':ORIGIN,'Access-Control-Request-Method':'GET','Access-Control-Request-Headers':'range, x-customer-header'}
def catalog_audit(ip,ctx,records):
    URL="https://app-assets.razer.com/files/synapse/wLauncher_v1.0.5.0.exe"
    if URL not in records:return {"rows":[{"test":"catalog","skipped":"catalog sample absent","pass":None}]}
    sample=records[URL];SIZE=sample["bytes"];SHA=sample["sha256"]
    rows=[]; prefix=None
    def check(name,url=URL,method='GET',headers=None,expected=None,observation=False):
        row={'test':name,'url':url,'method':method}; p=urlsplit(url); 
        try:
            actual,body,_,_,_=tls.request_details(ip,ctx,url,method=method,headers=headers,limit=16*1024**2,timeout=35);row.update(actual)
            row['pass']=all(row.get(k)==v for k,v in (expected or {}).items()) if not observation else None
        except (OSError,ValueError,http.client.HTTPException) as e: row.update(error=type(e).__name__,**{'pass':None if observation else False});body=b''
        rows.append(row);return row,body
    for query in ('','?pindex=0','?pindex=1'):
        check('catalog_preflight',URL+query,'OPTIONS',CORS,{'status':200,'bytes':0,'cors_origin':ORIGIN,'cors_credentials':None})
    full,body=check('original_executable',URL+'?pindex=0',headers={'Origin':ORIGIN},expected={'status':200,'bytes':SIZE,'sha256':SHA,'cors_origin':ORIGIN})
    check('head',URL+'?pindex=1','HEAD',expected={'status':200,'bytes':0,'length':str(SIZE)})
    if full['pass'] and SIZE>=64:check('range',URL+'?pindex=1',headers={'Origin':ORIGIN,'Range':'bytes=0-63'},expected={'status':206,'bytes':64,'content_range':f'bytes 0-63/{SIZE}','sha256':hashlib.sha256(body[:64]).hexdigest(),'cors_origin':ORIGIN})
    else:rows.append({'test':'range','pass':None,'skipped':'verified full payload unavailable or too short'})
    check('invalid_selector',URL+'?pindex=01',expected={'status':404})
    check('unknown_query',URL+'?pindex=0&unknown=1',expected={'status':404})
    check('public_cookie',URL+'?pindex=0',headers={'Cookie':'synthetic'},expected={'status':200,'bytes':SIZE,'sha256':SHA})
    check('private_identifier',URL+'?device_id=synthetic',expected={'status':404,'bytes':0})
    check('wrong_origin',URL+'?pindex=0','OPTIONS',dict(CORS,Origin='https://example.invalid'),{'status':403})
    check('wrong_preflight_header',URL+'?pindex=0','OPTIONS',dict(CORS,**{'Access-Control-Request-Headers':'authorization'}),{'status':403})
    check('undeclared_binary','https://app-assets.razer.com/files/synthetic-unknown.exe',expected={'status':404})
    return {'schema':1,'rows':rows,'counts':{'passed':sum(x['pass'] is True for x in rows),'failed':sum(x['pass'] is False for x in rows),'observations':sum(x['pass'] is None for x in rows)}}

def device_audit(ip,ctx,records):
    rows=[]
    def check(name,url,expected,method='GET',headers=None):
        row={'test':name,'url':url,'expected_status':expected}
        try:
            actual,_=tls.request(ip,ctx,url,method=method,headers=headers);row.update(actual);row['pass']=actual['status']==expected
        except (OSError,ValueError,http.client.HTTPException) as e:row.update(error=type(e).__name__,**{'pass':False})
        rows.append(row);return row
    for pid in ('170','678'):
        url=f'https://apps.razer.com/synapse/products/{pid}/mw/index.html'
        if url not in records:
            rows.append({'test':'device_page','url':url,'skipped':'verified baseline absent','pass':None});continue
        base=check('original_page',url,200);base['pass']=bool(base['pass'] and all(base.get(k)==records[url][k] for k in ('bytes','sha256')))
        for query in ('containerId=synthetic','containerId=00000000-0000-0000-0000-000000000001'):
            row=check('device_page',url+'?'+query,200)
            row['pass']=bool(row['pass'] and base['pass'] and base.get('bytes',0)>0 and all(row.get(k)==base.get(k) for k in ('bytes','sha256')))
        head=check('device_head',url+'?containerId=synthetic',200,'HEAD')
        head['pass']=bool(head['pass'] and base['pass'] and head.get('bytes')==0 and head.get('length')==base.get('length'))
        check('account_retained',url+'?containerId=synthetic&account_id=synthetic',403)
        cookie=check('cookie_delivery',url+'?containerId=synthetic',200,headers={'Cookie':'synthetic'});cookie['pass']=bool(cookie['pass'] and base['pass'] and all(cookie.get(k)==records[url][k] for k in ('bytes','sha256')) and not cookie.get('set_cookie_present'))
        check('unknown_selector',url+'?containerId=synthetic&unrecognized=1',404)
    check('unknown_device_resource','https://apps.razer.com/synthetic-missing-device-resource?device_id=synthetic',404)
    return rows

ROOT='https://apps.razer.com/release-patch-note/'
API='https://apps.razer.com/api/release-notes?'
ASSET_PATHS=('', 'index.html', 'manifest.json', 'service-worker.js', 'sw.html', 'favicon.ico', 'static/js/main.4a38fb5b.js', 'static/css/main.c6a1a3d8.css')
def release_audit(ip,ctx,records):
    if ROOT not in records:return [{"test":"release_navigation","skipped":"release shell absent","pass":None}]
    SHELL=records[ROOT]["sha256"]
    rows=[]
    def check(name,url,status,sha=None,method='GET',headers=None,expected=None):
        row={'test':name,'url':url,'method':method,'expected_status':status}
        if sha:row['expected_sha256']=sha
        prefix=b''
        try:
            a,prefix=tls.request(ip,ctx,url,method=method,headers=headers);row.update(a)
            row['pass']=a['status']==status and (sha is None or a['sha256']==sha and a['bytes']>0) and all(a.get(k)==v for k,v in (expected or {}).items())
        except (OSError,ValueError,http.client.HTTPException) as e:row.update(error=type(e).__name__,**{'pass':False})
        rows.append(row);return row,prefix
    shell,prefix=check('shell_original',ROOT,200,SHELL)
    for suffix in ASSET_PATHS:
        if suffix and ROOT+suffix in records:check('original_asset',ROOT+suffix,200,records[ROOT+suffix]['sha256'],expected={'bytes':records[ROOT+suffix]['bytes']})
        elif suffix:rows.append({'test':'original_asset','url':ROOT+suffix,'skipped':'verified baseline absent','pass':None})
    for value in ('synapse','synapse4','Synapse%204','Razer%20Synapse','Razer+Synapse+4'):
        check('public_navigation',ROOT+'?org_app_name='+value,200,SHELL)
    qualified=ROOT+'?org_app_name=synapse&version=4.0.86.2610281118&app_name=synapse-release-patch-notes'
    check('launcher_fields',qualified,200,SHELL)
    check('index_navigation',ROOT+'index.html?org_app_name=synapse',200,SHELL)
    check('navigation_head',qualified,200,method='HEAD',expected={'bytes':0,'length':shell.get('length')})
    check('navigation_range',qualified,206,headers={'Range':'bytes=0-63'},expected={'bytes':64,'sha256':hashlib.sha256(prefix).hexdigest(),'content_range':f'bytes 0-63/{shell.get("bytes")}'})
    for url,record in sorted(records.items()):
        if url.startswith(API):
            check('exact_release_api',url,200,record['sha256'],expected={'bytes':record['bytes']})
            p=urlsplit(url);ordered=p._replace(query='&'.join(reversed(p.query.split('&')))).geturl()
            check('release_api_order',ordered,200,record['sha256'],expected={'bytes':record['bytes']})
    for query in ('org_app_name=unknown','org_app_name=synapse&unknown=1','org_app_name=synapse&org_app_name=synapse','org_app_name=synapse&version=bad','org_app_name=synapse&app_name=other'):
        check('invalid_navigation',ROOT+'?'+query,404,expected={'bytes':0})
    check('unknown_api_version',API+'version=99.0&app=synapse&os=windows',404,expected={'bytes':0})
    check('account_retained',ROOT+'?org_app_name=synapse&account_id=synthetic',403,expected={'bytes':0})
    check('cookie_delivery',qualified,200,SHELL,headers={'Cookie':'synthetic'},expected={'bytes':records[ROOT]['bytes'],'set_cookie_present':False})
    return rows

HOST='https://apps.razer.com'
COOKIE={'Cookie':'synthetic-cookie=1'}
SHELL_PATHS=('/alisha/', '/natalie/', '/sophie-lite/')
MEDIA='https://app-assets.razer.com/sophie/thx-spatial-audio-demo-video.webm'
def typed_audit(ip,ctx,records):
    rows=[]
    def check(name,url,expect,method='GET',headers=None,observation=False):
        row={'test':name,'url':url,'method':method,'expected':expect};prefix=b'';tail=b''
        try:
            actual,prefix,tail,_,_=tls.request_details(ip,ctx,url,method=method,headers=headers,limit=32*1024**2);row.update(actual)
            row['pass']=None if observation else all(row.get(k)==v for k,v in expect.items())
        except (OSError,ValueError,http.client.HTTPException) as e:row.update(error=type(e).__name__,**{'pass':False})
        rows.append(row);return row,prefix,tail
    for path in SHELL_PATHS:
        if HOST+path not in records:
            rows.append({"test":"original_shell","url":HOST+path,"skipped":"verified baseline absent","pass":None});continue
        sha=records[HOST+path]["sha256"]
        base,_,_=check('original_shell',HOST+path,{'status':200,'sha256':sha,'content_type':'text/html','set_cookie_present':False})
        check('cookie_shell',HOST+path,{'status':200,'sha256':sha,'bytes':base.get('bytes'),'content_type':'text/html','set_cookie_present':False},headers=COOKIE)
    if MEDIA in records:
        MEDIA_SHA=records[MEDIA]['sha256'];MEDIA_SIZE=records[MEDIA]['bytes']
        full,first,last=check('original_media',MEDIA,{'status':200,'sha256':MEDIA_SHA,'bytes':MEDIA_SIZE,'content_type':'video/webm','accept_ranges':'bytes','set_cookie_present':False},headers=COOKIE)
        full['webm_signature']=first[:4]==b'\x1aE\xdf\xa3';full['pass']=bool(full['pass'] and full['webm_signature'])
        check('media_head',MEDIA,{'status':200,'bytes':0,'length':str(MEDIA_SIZE),'content_type':'video/webm','accept_ranges':'bytes'},method='HEAD',headers=COOKIE)
        check('media_start_range',MEDIA,{'status':206,'bytes':64,'sha256':hashlib.sha256(first).hexdigest(),'content_range':f'bytes 0-63/{MEDIA_SIZE}','content_type':'video/webm'},headers={**COOKIE,'Range':'bytes=0-63'})
        check('media_end_range',MEDIA,{'status':206,'bytes':64,'sha256':hashlib.sha256(last).hexdigest(),'content_range':f'bytes {MEDIA_SIZE-64}-{MEDIA_SIZE-1}/{MEDIA_SIZE}','content_type':'video/webm'},headers={**COOKIE,'Range':'bytes=-64'})
        check('media_invalid_range',MEDIA,{'status':416,'content_range':f'bytes */{MEDIA_SIZE}'},headers={**COOKIE,'Range':f'bytes={MEDIA_SIZE}-'})
    else:rows.append({'test':'original_media','url':MEDIA,'skipped':'verified baseline absent','pass':None})
    check('unknown_cookie',HOST+'/synthetic-missing-cookie.js',{'status':403,'bytes':0},headers=COOKIE)
    check('account_cookie',HOST+'/alisha/?account_id=synthetic',{'status':403,'bytes':0},headers=COOKIE)
    check('authorization_cookie',HOST+'/alisha/',{'status':403,'bytes':0},headers={**COOKIE,'Authorization':'synthetic'})
    check('post_cookie',HOST+'/alisha/',{'status':403,'bytes':0},method='POST',headers=COOKIE)
    api=HOST+'/api/release-notes?app=synapse&os=windows'
    if api in records:check('api_cookie',api,{'status':200,'bytes':records[api]['bytes'],'sha256':records[api]['sha256'],'set_cookie_present':False},headers=COOKIE)
    else:rows.append({'test':'api_cookie','url':api,'skipped':'verified baseline absent','pass':None})
    # A genuine upstream miss is acceptable; an HTML response to an asset request is not.
    typed={'/app-launcher/service-worker.js':{'application/javascript','text/javascript','application/x-javascript'},'/app-launcher/manifest.json':{'application/json','application/manifest+json'},'/app-launcher/favicon.ico':{'image/x-icon','image/vnd.microsoft.icon','image/ico'},'/app-launcher/static/js/2.77df43ea.chunk.js':{'application/javascript','text/javascript','application/x-javascript'},'/app-launcher/static/js/main.aefccdf3.chunk.js':{'application/javascript','text/javascript','application/x-javascript'},'/sophie-lite/installer-manifest.json':{'application/json','application/manifest+json'}}
    for path,types in typed.items():
        for headers in ({},COOKIE):
            row,prefix,_=check('typed_asset',HOST+path,{},headers=headers,observation=True)
            row['expected']={'status':'200 with correct type and non-HTML body, or empty 404/503'}
            row['pass']=row.get('status') in (404,503) and row.get('bytes')==0 or row.get('status')==200 and row.get('content_type') in types and row.get('bytes',0)>0 and not prefix.lstrip(b'\xef\xbb\xbf \t\r\n').lower().startswith((b'<!doctype html',b'<html',b'<head',b'<body')) and not row.get('set_cookie_present')
            if HOST+path in records:row['pass']=bool(row.get('pass') and row.get('status')==200 and all(row.get(k)==records[HOST+path][k] for k in ('bytes','sha256')))
            elif row['pass'] and row.get('status')==200:row['pass']=None;row['skipped']='typed response observed without independent digest'
    fb=HOST+'/feedback/'
    if fb in records:check('feedback_navigation',fb+'?path=%2Fsynapse%2Fdashboard%2F&app=synapse',{'status':200,'sha256':records[fb]['sha256'],'content_type':'text/html','set_cookie_present':False},headers=COOKIE)
    else:rows.append({'test':'feedback_navigation','url':fb,'skipped':'verified baseline absent','pass':None})
    check('feedback_private',HOST+'/feedback/?app=synapse&path=/synapse/dashboard/&account_id=synthetic',{'status':403,'bytes':0},headers=COOKIE)
    check('feedback_unknown',HOST+'/feedback/?app=synapse&path=/unknown/',{'status':403,'bytes':0},headers=COOKIE)
    if api in records:check('release_api_order',HOST+'/api/release-notes?os=windows&app=synapse',{'status':200,'sha256':records[api]['sha256'],'bytes':records[api]['bytes']},headers=COOKIE)
    check('release_api_private',HOST+'/api/release-notes?os=windows&app=synapse&account_id=synthetic',{'status':403,'bytes':0},headers=COOKIE)
    for product in ('Sequoia','GameBooster2'):
        url='https://discovery.razerapi.com/user/endpoints?product='+product
        if url in records:check('public_discovery',url,{'status':200,'sha256':records[url]['sha256'],'bytes':records[url]['bytes'],'set_cookie_present':False},headers=COOKIE)
        else:rows.append({'test':'public_discovery','url':url,'skipped':'verified baseline absent','pass':None})
    check('manifest_post_blocked','https://manifest.razerapi.com/api/synthetic-manifest-request',{'status':403,'bytes':0},method='POST',headers={'Content-Type':'application/json','Content-Length':'0'})
    return rows

def recovery_delivery(ip,ctx,records):
    rows=[]
    for url,sample in sorted(records.items()):
        total=sample['bytes'];full=None
        for method,rangeval in [('GET',None),('HEAD',None)]+([('GET','bytes=0-63')] if total>=64 else []):
            row={'test':'recovered_delivery','url':url,'method':method,'range':rangeval,'pass':False}
            try:
                actual,prefix=tls.request(ip,ctx,url,method=method,headers={'Range':rangeval} if rangeval else {},limit=max(total+1,64));row.update(actual)
                if method=='HEAD':row['pass']=actual['status']==200 and not actual['bytes'] and actual['length']==str(total)
                elif rangeval:row['pass']=actual['status']==206 and actual['bytes']==64 and full is not None and prefix==full and actual['content_range']==f'bytes 0-63/{total}'
                else:
                    row['pass']=evidence.payload_matches(actual,sample)
                    if row['pass']:full=prefix
                suffix=Path(urlsplit(url).path).suffix.lower()
                types={'.js':('application/javascript','text/javascript','application/x-javascript'),'.json':('application/json','application/manifest+json')}.get(suffix)
                if types:row['pass']=row['pass'] and row['content_type'] in types
            except (OSError,ValueError,http.client.HTTPException) as exc:row['error']=type(exc).__name__
            rows.append(row)
    return rows

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);tls.add_client_args(p);p.add_argument('--baseline',type=Path,required=True);p.add_argument('--recovery',type=Path,help='Independent recovery integrity JSON');p.add_argument('--skip-large',action='store_true');a=p.parse_args(argv);ip,ctx=tls.verified_client_args(p,a)
    try:
        records=evidence.records(evidence.read(a.baseline));samples=tls.samples(records);recovered=evidence.recovered(a.recovery) if a.recovery else {}
    except (ValueError,OSError,KeyError) as exc:p.error(str(exc))
    if not samples:p.error('no eligible current samples')
    groups={'tls':tls.audit(ip,a.ca,samples,not a.skip_large)['rows'],'catalog':catalog_audit(ip,ctx,records)['rows'],'devices':device_audit(ip,ctx,records),'navigation':release_audit(ip,ctx,records),'typed':typed_audit(ip,ctx,records),'recovery':recovery_delivery(ip,ctx,recovered)}
    groups['diagnostics']=[{'test':'diagnostic_control','pass':row.get('status')==200 and 'error_type' not in row,**row} if row['path']!=tls.PATHS[-1] else {'test':'feature_flags_observation','pass':None,**row} for row in tls.probe(ip,a.ca,a.ca_sha256)['rows']]
    if not recovered:groups['recovery']=[{'test':'recovery_delivery','skipped':'no verified recovery objects supplied','pass':None}]
    result,status=evidence.grouped_report(groups);print(json.dumps(result,indent=2));return status
if __name__=='__main__':sys.exit(main())
