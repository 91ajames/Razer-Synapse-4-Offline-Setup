"""Independently exported integrity records, never learned from a test response."""
import json,re
from urllib.parse import urlsplit

NAMES=('app-assets.razer.com','apps.razer.com','cdn.razersynapse.com','discovery.razerapi.com','discovery3.razerapi.com','manifest-assets.razersynapse.com','manifest.razerapi.com','manifest3.razerapi.com')

def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))

def validate_record(record,url):
    p=urlsplit(url)
    if p.scheme not in ('http','https') or p.netloc not in NAMES or not p.path.startswith('/') or p.fragment:
        raise ValueError('invalid resource URL in inventory')
    if type(record.get('bytes')) is not int or record['bytes']<0 or not re.fullmatch('[a-f0-9]{64}',record.get('sha256','')):
        raise ValueError('invalid resource evidence')
    return {'url':url,'bytes':record['bytes'],'sha256':record['sha256']}

def records(audit):
    if audit.get('schema')!=1 or not isinstance(audit.get('index_records'),list):raise ValueError('invalid resource inventory')
    result={}
    for row in audit['index_records']:
        if row.get('status')!='verified':continue
        url=row['url'];item=validate_record(row,url)
        if url in result and result[url]!=item:raise ValueError('conflicting resource evidence')
        result[url]=item
    if not result:raise ValueError('no independently verified records')
    return result

def recovered(path):
    data=read(path)
    if data.get('schema')!=1 or any(data['counts'].get(k) for k in ('failed','invalid_metadata','orphan_objects')):raise ValueError('invalid recovery inventory')
    result={}
    for r in data['records']:
        if r.get('pass') is not True:raise ValueError('unverified recovery record')
        item=validate_record(r,r['source'])
        if item['url'] in result and result[item['url']]!=item:raise ValueError('conflicting recovery evidence')
        result[item['url']]=item
    return result

def counts(rows):
    return {'passed':sum(r.get('pass') is True for r in rows),'failed':sum(r.get('pass') is False for r in rows),'observations':sum(r.get('pass') is None and 'skipped' not in r for r in rows),'skipped':sum('skipped' in r for r in rows)}


def payload_matches(actual, expected):
    """Verify a complete HTTP 200 payload against independent size and digest evidence."""
    return actual['status']==200 and actual['bytes']==expected['bytes'] and actual['sha256']==expected['sha256']


def grouped_report(groups):
    """Keep group order, evidence counts and CLI status consistent across client audits."""
    summary=counts([row for rows in groups.values() for row in rows])
    return {'groups':groups,'counts':summary}, 1 if summary['failed'] else 2 if summary['skipped'] else 0
