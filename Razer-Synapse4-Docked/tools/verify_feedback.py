"""Synthetic local-only live feedback test. Explicit --enabled creates one report."""
import argparse,base64,hashlib,http.client,io,json,zipfile
from tools import verify_tls as tls

def synthetic_submission(include_identity):
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w') as z: z.writestr('synthetic.txt','Synthetic diagnostic; no personal data.\n')
    archive=b.getvalue()
    raw=json.dumps({'data':{'title':'Synthetic validation','description':'Local test only; no personal data.',**({'email':'Synthetic.Test@Example.invalid'} if include_identity else {}),'zip_log':base64.b64encode(archive).decode()}},indent=2).encode()
    return raw,archive

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); tls.add_client_args(p); p.add_argument('--enabled',action='store_true',help='Intentionally submit one synthetic report to a configured test vault'); args=p.parse_args(argv)
    ip,ctx=tls.verified_client_args(p,args)
    raw,archive=synthetic_submission(args.enabled)
    rows=[]
    def req(name,expected,method='POST',path='/api/feedback/report/submit',body=None,plain=False,**headers):
        c=(http.client.HTTPConnection(ip,80,timeout=15) if plain else tls.DirectHTTPS('apps.razer.com',ip,ctx))
        try:
            c.request(method,path,body=body,headers={'Host':'apps.razer.com','Origin':'https://apps.razer.com','Content-Type':'application/json',**headers}); r=c.getresponse(); data=r.read(); rows.append({'test':name,'expected':expected,'status':r.status,'pass':r.status==expected}); return data
        finally: c.close()
    req('account identifier',403,'GET','/example?account_id=synthetic')
    req('unknown device resource',404,'GET','/example?device_id=synthetic')
    req('unknown POST',405,body=raw,path='/not-feedback')
    report=None
    if args.enabled:
        req('HTTP rejected',404,body=raw,plain=True)
        req('foreign origin',403,body=raw,Origin='https://example.invalid')
        req('credential header',403,body=raw,Cookie='synthetic')
        req('malformed JSON',400,body=b'{invalid')
        req('invalid ZIP',400,body=b'{"title":"test","description":"test","zip_log":"bad"}')
        rejected,_=synthetic_submission(False)
        req('missing archive password',422,body=rejected)
        data=req('local synthetic submission',200,body=raw)
        try: report=json.loads(data); ok=report['local_saved'] is True and report['sent_to_razer'] is False and len(report['local_report_id'])==32
        except (ValueError,KeyError,TypeError): ok=False
        rows.append({'test':'local acknowledgement','pass':ok})
    else: req('disabled feedback',403,body=raw)
    result={'counts':{'passed':sum(x['pass'] for x in rows),'failed':sum(not x['pass'] for x in rows)},'rows':rows,'local_report_id':report.get('local_report_id') if isinstance(report,dict) else None,'expected_files':{'submission.json':{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()},'diagnostics.zip':{'bytes':len(archive),'sha256':hashlib.sha256(archive).hexdigest()}} if args.enabled else {}}
    print(json.dumps(result,indent=2)); return int(bool(result['counts']['failed']))

if __name__=='__main__':raise SystemExit(main())
