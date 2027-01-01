"""Optional domain evidence: no HTTP forwarding or client traffic capture."""
from log_display import message, TELEMETRY_PURPOSES, AWS_KINESIS_HOSTS, AWS_KINESIS_HOST
import argparse, collections, json, os, re, subprocess, sys, time
from pathlib import Path
from urllib.parse import urlsplit
import graph_discovery as graph
from operation import exclusive, reserve
from scheduler import status, timestamp

# Discovery classifications describe scanner permissions, not native TLS routing.
DOMAINS={
    'axon-api.razer.com': ('Axon API candidate','review_only'),
    'axon-assets-cdn.razerzone.com': ('Axon public media candidate','public_media_review'),
    'id.razer.com': ('Razer ID','no_forwarding'),
    'silverapi.gold.razer.com': ('Possible account/reward service; purpose unconfirmed','no_forwarding'),
    **{host:(purpose,'no_forwarding') for host,purpose in TELEMETRY_PURPOSES.items()},
}
OBSERVATION_LABEL='Observed system-wide DNS cache; not process attribution'
REGIONAL_REFERENCE_LABEL='AWS regional endpoint reference; not observed in Razer client evidence'
REPORT=Path('/discovery/optional_domains.json')
MAX_DOCS=2048
MAX_BYTES=256*1024**2
MAX_SECONDS=90
MAX_CANDIDATES=256
MAX_SOURCES=32
MEDIA_HOST='axon-assets-cdn.razerzone.com'
MEDIA_EXT={'.png','.jpg','.jpeg','.webp','.avif','.gif','.mp4','.webm'}
PRIVATE=re.compile(r'(?i)(?:account|auth|token|session|cookie|password|secret|private|profile|user|device|serial|credential|payment|wallet|billing|login|reward)')
HOST_RE=re.compile(rb'(?<![a-zA-Z0-9_.-])(?:'+b'|'.join(re.escape(h.encode()) for h in DOMAINS)+rb')(?![a-zA-Z0-9_.-])',re.I)
# Exact quoted URL only; do not accept a prefix of a query-bearing or templated string.
MEDIA_RE=re.compile(rb'''(["'])(https://axon-assets-cdn\.razerzone\.com/[^"'\r\n]{1,768})\1''')

def eligible_media(url):
    try:
        p=urlsplit(url)
        return (len(url)<=800 and url.isascii() and p.scheme=='https' and p.netloc==MEDIA_HOST and
                not p.query and not p.fragment and '?' not in url and '#' not in url and
                bool(re.fullmatch(r'/[A-Za-z0-9_./-]+',p.path)) and
                all(x not in ('','.','..') for x in p.path[1:].split('/')) and
                not PRIVATE.search(p.path) and Path(p.path).suffix.lower() in MEDIA_EXT)
    except (ValueError,TypeError):return False

def registry():
    return [{'host':h,'classification':'Optional — Not Necessarily Required','purpose':purpose,
             'policy':policy,'evidence':REGIONAL_REFERENCE_LABEL if h in AWS_KINESIS_HOSTS-{AWS_KINESIS_HOST} else OBSERVATION_LABEL,
             'hosting_enabled':False,'http_acquisition_enabled':False} for h,(purpose,policy) in DOMAINS.items()]

def scan(inv, max_docs=MAX_DOCS, max_bytes=MAX_BYTES, max_seconds=MAX_SECONDS):
    known=set(inv.index)
    universe=sorted(u for u in known if graph.allowed(u,known) and graph.text_url(u))
    # Prioritize Axon/Sequoia documents; other public documents are still scanned.
    universe.sort(key=lambda u:(not any(x in u.lower() for x in ('axon','sequoia')),u))
    hits=collections.Counter();sources={h:[] for h in DOMAINS}; candidates=set(); truncated=False
    counts=collections.Counter(); used=0;attempted=0;deadline=time.monotonic()+max_seconds
    for u in universe:
        if attempted>=max_docs or time.monotonic()>=deadline:break
        r=inv.index[u];size=r.get('bytes') if isinstance(r,dict) else None
        # Inventory.body independently checks size and SHA-256; don't read over budget.
        if type(size)is int and 0<=size<=graph.MAX_BODY and used+size>max_bytes:break
        attempted+=1
        outcome,body=inv.body(u);counts[outcome]+=1
        if outcome!='verified' or body is None:continue
        used+=len(body)
        for h in {x.decode('ascii').lower() for x in HOST_RE.findall(body)}:
            hits[h]+=1
            if len(sources[h])<MAX_SOURCES:sources[h].append(u)
        for match in MEDIA_RE.finditer(body):
            try:target=match[2].decode('ascii')
            except UnicodeDecodeError:continue
            if eligible_media(target) and target not in candidates:
                if len(candidates)<MAX_CANDIDATES:candidates.add(target)
                else:truncated=True
    if not inv.stable():raise RuntimeError('package index changed; retry when maintenance is idle')
    rows=registry()
    for row in rows:
        h=row['host'];row.update(verified_documents_mentioning=hits[h],source_examples=sources[h],source_examples_truncated=hits[h]>len(sources[h]))
    return {'schema':1,'state':'scanned','utc':timestamp(),'domains':rows,'documents_eligible':len(universe),
            'documents_attempted':attempted,'documents_remaining':len(universe)-attempted,
            'outcomes':dict(counts),'verified_bytes_scanned':used,'bounded_scan_complete':attempted==len(universe),
            'public_media_candidates':sorted(candidates),'candidates_truncated':truncated,
            'note':'Literal candidates only, not vendor digest verification or permission to acquire. No HTTP requests, client URLs, query values, credentials, DNS addresses or raw document bodies saved. Missing mentions are not proof of absence.'}

def run_scan(path=REPORT):
    with exclusive(path.parent/'.optional-domains.lock'):
        reserve(path.parent,1024**2)
        report=scan(graph.Inventory());status(path,report);return report

def read_report(path=REPORT):
    if not path.exists():return {'schema':1,'state':'not_scanned','domains':registry()}
    return json.loads(path.read_text())

def dns_check():
    # Explicit operator action only; fixed hostnames, bounded subprocess per name.
    # DNS cannot establish endpoint availability, application ownership or public content.
    code='import socket,sys,ipaddress,json; a={x[4][0] for x in socket.getaddrinfo(sys.argv[1],443,type=socket.SOCK_STREAM)}; print(json.dumps({"address_count":len(a),"global_count":sum(ipaddress.ip_address(x).is_global for x in a)}))'
    rows=[]
    for h in DOMAINS:
        try:
            p=subprocess.run([sys.executable,'-B','-c',code,h],capture_output=True,text=True,timeout=5)
            row={'host':h,'result':'resolved',**json.loads(p.stdout)} if p.returncode==0 else {'host':h,'result':'unresolved'}
        except (subprocess.TimeoutExpired,ValueError,OSError):row={'host':h,'result':'timeout_or_error'}
        rows.append(row)
    return {'schema':1,'utc':timestamp(),'domains':rows,'note':'DNS only; no HTTP/TLS connection, no addresses retained. DNS results do not establish resource eligibility.'}

def main(argv=None):
    p=argparse.ArgumentParser();p.add_argument('action',choices=('status','scan','scan-quiet','dns'));a=p.parse_args(argv)
    if a.action in ('scan','scan-quiet'):result=run_scan()
    elif a.action=='dns':
        if os.getenv('MIRROR_RECOVERY_MODE','automatic')=='offline':raise RuntimeError('offline mode: DNS probe disabled')
        result=dns_check()
    else:result=read_report()
    if a.action=='scan-quiet':
        message('DISCOVERY','Optional domain review | documents='+str(result['documents_attempted'])+' | candidates='+str(len(result['public_media_candidates'])))
    else:print(json.dumps(result,indent=2))
    return 0
if __name__=='__main__':raise SystemExit(main())
