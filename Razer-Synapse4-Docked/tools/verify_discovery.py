"""Reconcile the observation graph, including actual local document bytes."""
import json
from pathlib import Path
from collections import Counter
import graph_discovery as g
import discovery as d

def audit(r,inv):
    rows=[]
    def check(name,ok): rows.append({'test':name,'pass':bool(ok)})
    nodes={x['url']:x for x in r['nodes']}; docs={x['url']:x for x in r['documents']}; known=set(inv.index)
    check('mode_and_preservation',r['schema']==1 and r['mode']=='dependency_graph_observation' and r['resources_written']==0 and r['production_activation'] is False and r['inventory_stable'] is True)
    check('unique_nodes_and_documents',len(nodes)==len(r['nodes']) and len(docs)==len(r['documents']))
    check('bounds',len(nodes)<=g.MAX_NODES and len(docs)<=g.MAX_LOCAL and len(r['edges'])<=g.MAX_EDGES and r['live_attempts']<=g.MAX_LIVE)
    check('counts',r['counts']=={'local':dict(Counter(x['local_status'] for x in r['documents'])),'upstream':dict(Counter(x['upstream_status'] for x in r['documents'])),'nodes':dict(Counter(x['status'] for x in r['nodes'])),'edges':dict(Counter(x['kind'] for x in r['edges']))})
    check('edge_endpoints',all(e['source'] in docs and e['target'] in nodes for e in r['edges']))
    check('edge_uniqueness',len({(e['source'],e['target'],e['kind'],e['revision'],e['declared_bytes'],e['declared_sha256']) for e in r['edges']})==len(r['edges']))
    check('public_scope',all(g.allowed(u,known) for u in nodes) and all(u in nodes for u in docs))
    check('index_membership',all(n['indexed']==(u in known) for u,n in nodes.items()))
    check('only_indexed_upstream',all(u in known or x['upstream_status']=='not_requested' for u,x in docs.items()))
    check('edge_origins',all(set(e['origins']) and set(e['origins'])<={'verified_local','upstream_observed'} and ('verified_local' not in e['origins'] or docs[e['source']]['local_status']=='verified') and ('upstream_observed' not in e['origins'] or 'upstream_sha256' in docs[e['source']]) for e in r['edges']))
    check('request_accounting',r['live_attempts']==sum(x['upstream_status'] not in {'not_requested','not_probed_budget'} for x in docs.values()))
    local_edges={}
    for u,x in docs.items():
        if x['local_status']=='verified':
            state,b=inv.body(u); check('local_digest:'+u,state=='verified' and d.sha(b)==x['local_sha256'] and (x['upstream_status']!='digest_match' or x['upstream_sha256']==x['local_sha256']))
            if state=='verified':
                try:
                    local_edges[u]={(u,target,kind,rev,size,digest) for ref,kind,rev,size,digest in g.extract(u,b) if (target:=g.resolve(u,ref,known)) is not None}
                except (ValueError,TypeError,AttributeError,RecursionError): local_edges[u]=set()
    check('local_edge_provenance',all((e['source'],e['target'],e['kind'],e['revision'],e['declared_bytes'],e['declared_sha256']) in local_edges.get(e['source'],set()) for e in r['edges'] if 'verified_local' in e['origins']))
    check('inventory_stable',inv.stable())
    return {'counts':{'passed':sum(x['pass'] for x in rows),'failed':sum(not x['pass'] for x in rows)},'documents':len(docs),'nodes':len(nodes),'edges':len(r['edges']),'rows':rows}

import argparse,os,hashlib
import acquisition as a
def fingerprint(p):
    if p.is_symlink() or not p.is_file(): raise ValueError('not a regular file')
    h=hashlib.sha256(); n=0
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b); n+=len(b)
    return {'bytes':n,'sha256':h.hexdigest()}
def refresh_audit():
    root=Path(os.environ.get('MIRROR_REFRESH_DIR','/refresh'))
    obs=Path(os.environ.get('MIRROR_DISCOVERY_DIR','/discovery'))
    pointer=json.loads((root/'current.json').read_bytes()); gid=pointer['generation']
    if not d.HEX.fullmatch(gid): raise ValueError('generation identity')
    p=root/'generations'/(gid+'.json'); body=p.read_bytes(); gen=json.loads(body)
    report=json.loads((obs/'latest.json').read_bytes())
    assert hashlib.sha256(body).hexdigest()==gid
    assert gen['mode']=='isolated_staging' and gen['schema']==1
    assert gen['observation']=={k:v for k,v in report.items() if k!='finished_utc'}
    source={x['url']:x for x in report['documents']+report['dependencies']}
    assert len(source)==len(gen['entries'])==len({x['url'] for x in gen['entries']})
    assert set(source)=={x['url'] for x in gen['entries']}
    rows=[]; objects={}; local=0
    for e in gen['entries']:
        u=e['url']; original=source[u]; assert e['status']==original['status']
        if e['kind']=='document':
            assert u==d.CATALOG or a.managed_manifest(u)
            assert e['object']=={'bytes':original['bytes'],'sha256':original['sha256']}
        else:
            assert e['kind']=='package' and d.package_allowed(u)
            if 'object' in e:
                expected=original['sha256'] or original['head_metadata']['x-amz-meta-sha256'].lower()
                assert e['object']=={'bytes':original['bytes'],'sha256':expected}
            else:
                assert e['local_reference']=={'bytes':original['local_bytes'],'sha256':original['local_sha256']}
        for field in ('object','previous_object'):
            if field in e:
                ref=e[field]; assert d.HEX.fullmatch(ref['sha256'])
                if field=='previous_object': assert ref=={'bytes':original['local_bytes'],'sha256':original['local_sha256']}
                if ref['sha256'] not in objects: objects[ref['sha256']]=fingerprint(root/'objects'/ref['sha256'])
                assert objects[ref['sha256']]==ref
        if 'local_reference' in e:
            assert fingerprint(a.api_path(u) if u==d.CATALOG else a.package_path(u))==e['local_reference']; local+=1
        rows.append({'url':u,'kind':e['kind'],'pass':True})
    print(json.dumps({'generation':gid,'counts':{'passed':len(rows),'failed':0},'documents':len(report['documents']),'dependencies':len(report['dependencies']),'unique_referenced_objects':len(objects),'unique_object_bytes':sum(x['bytes'] for x in objects.values()),'local_references_verified':local,'rows':rows},indent=2))

def main(argv=None):
    p=argparse.ArgumentParser(description='Independent graph and staging integrity verification');p.add_argument('scope',choices=('graph','refresh'));args=p.parse_args(argv)
    if args.scope=='refresh':refresh_audit();return 0
    r=json.loads(Path('/graph/latest.json').read_bytes());result=audit(r,g.Inventory());print(json.dumps(result,indent=2));return int(bool(result['counts']['failed']))
if __name__=='__main__':raise SystemExit(main())
