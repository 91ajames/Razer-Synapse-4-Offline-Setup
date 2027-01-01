"""Concurrent read-only delivery checks against independent current inventory."""
import argparse,concurrent.futures,datetime,json,sys,time
from pathlib import Path
from tools import verify_tls as tls,evidence
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()

def probe(ip,ctx,sample):
    row={'started':utc(),'url':sample['url'],'pass':False}
    try:
        actual,_=tls.request(ip,ctx,sample['url'],limit=sample['bytes']+1,timeout=10);row.update(actual);row['pass']=evidence.payload_matches(actual,sample)
    except Exception as e:row['error']=type(e).__name__
    finally:row['finished']=utc()
    return row

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);tls.add_client_args(p);p.add_argument('--baseline',type=Path,required=True);p.add_argument('--seconds',type=int,default=180);a=p.parse_args(argv)
    if not 10<=a.seconds<=600:p.error('seconds must be 10–600')
    ip,ctx=tls.verified_client_args(p,a)
    try:
        records=evidence.records(evidence.read(a.baseline));samples=[r for r in tls.samples(records) if 0<r['bytes']<=2*1024**2][:2]
        if len(samples)<2:raise ValueError('two verified small samples required')
    except (ValueError,OSError,KeyError) as exc:p.error(str(exc))
    start=time.monotonic();deadline=start+a.seconds;rows=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        while time.monotonic()<deadline:
            rows.extend(pool.map(lambda s:probe(ip,ctx,s),samples));counts=evidence.counts(rows)
            print(f'{min(a.seconds,int(time.monotonic()-start))}/{a.seconds}s | {counts["passed"]}/{len(rows)} passed',file=sys.stderr,flush=True)
            time.sleep(max(0,min(2,deadline-time.monotonic())))
    counts=evidence.counts(rows);print(json.dumps({'counts':counts,'rows':rows},indent=2));return int(bool(counts['failed'] or not rows))
if __name__=='__main__':sys.exit(main())
