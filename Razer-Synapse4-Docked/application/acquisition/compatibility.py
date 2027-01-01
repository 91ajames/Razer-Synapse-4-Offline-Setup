"""Read-only public aliases derived from verified resource declarations."""
import json, hashlib, re
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl
RULES=json.loads(Path(__file__).with_name('compatibility_rules.json').read_text())
# Exact digest independently verified for all three acquisition URLs.
AUDIT_RELEASE_DIGEST='767aec6735dd1583348aaa0b53f96de2457c7178cffba73b0eb6c04c343ef761'

def candidates(url):
    p=urlsplit(url)
    base=p._replace(query='').geturl()
    if base in RULES.get('modules',[]) and re.fullmatch(r'pindex=(?:0|[1-9][0-9]{0,8})',p.query):
        yield base,None,None
        return
    if base in RULES.get('retry',[]) and re.fullmatch(r'd=[0-9]{13}&attempt=[1-5]',p.query):
        yield base,None,None
        return
    if base in RULES.get('release_notes',{}) and re.fullmatch(r'd=[0-9]{13}',p.query):
        yield base,'sha256',RULES['release_notes'][base]
        return
    if p.netloc!='apps.razer.com': return
    if url in RULES['navigation'] or url in RULES['launcher']:
        target,digest=(RULES['navigation'].get(url) or RULES['launcher'][url])
        yield target,'sha256',digest
        return
    m=re.fullmatch(r'__WB_REVISION__=([a-fA-F0-9]{1,128})',p.query)
    if m and m[1] in RULES['revisions'].get(base,[]):
        if url in RULES['pins']:
            for candidate in dict.fromkeys((base,base.removesuffix('index.html'))):
                yield candidate,'sha256',RULES['pins'][url]
        elif len(m[1])==32:
            yield base,'md5',m[1].lower()
            if base=='https://apps.razer.com/natalie/index.html':
                yield 'https://apps.razer.com/natalie/','md5',m[1].lower()
        return
    for key in ('d','_','t'):
        if p.path in RULES[key] and re.fullmatch(key+r'=[0-9]{13}',p.query):
            yield base,None,None
            return
    if p.path=='/synapse/dashboard/manifest.json' and (p.query=='v=0.0.86' or re.fullmatch(r'timestamp=[0-9]{13}',p.query)):
        yield base,None,None

def matches(path,record,algorithm,digest):
    if algorithm is None: return True # full SHA256 is verified by delivery
    if algorithm=='sha256': return record.get('sha256')==digest
    with path.open('rb') as f:
        return hashlib.file_digest(f,lambda:hashlib.md5(usedforsecurity=False)).hexdigest()==digest


def module_base(url):
    p=urlsplit(url)
    base=p._replace(query='').geturl()
    if base in RULES.get('modules',[]) and (not p.query or re.fullmatch(r'pindex=(?:0|[1-9][0-9]{0,8})',p.query)) and not p.fragment:
        return base
    return None


def release_api_candidates(url):
    # Exact known public values only; never discard or normalize private fields.
    p=urlsplit(url)
    if p.netloc!='apps.razer.com' or p.path!='/api/release-notes' or p.fragment or not p.query:
        return
    fields=p.query.split('&')
    if len(fields)>3 or len(set(fields))!=len(fields): return
    for known in RULES.get('release_api',[]):
        q=urlsplit(known)
        if (p.scheme,p.netloc,p.path)==(q.scheme,q.netloc,q.path) and sorted(fields)==sorted(q.query.split('&')):
            yield known


def canonical_product_catalog(url):
    import acquisition as a
    try:
        p=urlsplit(url)
        fields=parse_qsl(p.query,keep_blank_values=True,strict_parsing=True,max_num_fields=7)
        if p.fragment or len(fields)!=7 or len(dict(fields))!=7:return None
        for known in a.PRODUCT_CATALOG_URLS:
            q=urlsplit(known)
            if (p.scheme,p.netloc,p.path)==(q.scheme,q.netloc,q.path) and dict(fields)==dict(parse_qsl(q.query)):
                return known
    except (TypeError,ValueError):pass
    return None

def canonical_release_api(url):
    """Strict public app/version tuple, never a grant of upstream acquisition."""
    try:
        if not isinstance(url,str) or len(url)>256 or any(ord(c)<33 or ord(c)>126 for c in url): return None
        p=urlsplit(url)
        if p.scheme!='https' or p.netloc!='apps.razer.com' or p.path!='/api/release-notes' or p.fragment: return None
        fields=[x.split('=',1) for x in p.query.split('&')]
        if any(len(x)!=2 for x in fields): return None
        q=dict(fields)
        if len(q)!=len(fields) or set(q) not in ({'app','os'},{'version','app','os'}): return None
        if q['app'] not in ('synapse','chroma') or q['os']!='windows': return None
        if 'version' in q and not re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,12}){3}',q['version']): return None
        return 'https://apps.razer.com/api/release-notes?'+('version='+q['version']+'&' if 'version' in q else '')+'app='+q['app']+'&os=windows'
    except (ValueError,TypeError): return None


def release_body_valid(body):
    try:
        obj=json.loads(body)
        return isinstance(obj,dict) and set(obj)=={'title','firstPost'} and all(isinstance(obj[k],str) and obj[k].strip() for k in ('title','firstPost'))
    except (ValueError,TypeError,UnicodeError): return False


# A presentation-only derivative for the two confirmed shared popup hosts.
# Exact fingerprinted, unqualified stylesheet URLs only. Historical revision
# requests and the archived originals always retain their original bytes.
WIFI_LAYOUT_STYLES = frozenset('https://apps.razer.com'+path for path in (
    '/synapse/alexa/static/css/main.e8d01ff6.css',
    '/synapse/dashboard/static/css/App.6bcb6130.chunk.css',
    '/synapse/dashboard/static/css/55.9bcecc0b.chunk.css',
    '/synapse/dashboard/static/css/IotPopupRoot.56b22315.chunk.css',
))
WIFI_LAYOUT_REPRESENTATION = 'wifi-dialog-layout-v1'
WIFI_LAYOUT_CSS = b"""
/* Independent mirror compatibility presentation: WiFi popup only. */
.modal.iot-device-popup.iot-device-popup__mt {
  margin-top: 0 !important;
}
.modal.iot-device-popup .modal-dialog {
  box-sizing: border-box !important;
  width: min(850px, calc(100vw - 32px)) !important;
  max-width: none !important;
  min-width: 0 !important;
  height: min(600px, calc(100vh - 48px)) !important;
  max-height: none !important;
  min-height: 0 !important;
  padding: 0 !important;
  align-items: stretch !important;
}
.modal.iot-device-popup .modal-content {
  box-sizing: border-box !important;
  width: 100% !important;
  height: 100% !important;
  max-width: none !important;
  max-height: none !important;
  min-width: 0 !important;
  min-height: 0 !important;
}
.modal.iot-device-popup .modal-content .wrapper {
  box-sizing: border-box !important;
  width: 100% !important;
  height: 100% !important;
  min-height: 0 !important;
  padding: 0 !important;
}
.modal.iot-device-popup iframe {
  width: 100% !important;
  height: 100% !important;
  max-height: none !important;
  min-height: 0 !important;
}
.modal.iot-device-popup .close { z-index: 120 !important; }
.iot-device-add .popup-widget {
  box-sizing: border-box !important;
  display: flex !important;
  flex-direction: column !important;
  height: 100% !important;
  max-height: none !important;
  min-height: 0 !important;
}
.iot-device-add .popup-widget .head { flex: 0 0 36px !important; }
.iot-device-add .popup-widget .body {
  box-sizing: border-box !important;
  flex: 1 1 auto !important;
  height: auto !important;
  max-height: none !important;
  min-height: 0 !important;
  overflow-y: auto !important;
}
"""


def wifi_layout_derivative(url, record, index, mime, stream, size):
    """Called only after the original stream has passed SHA-256/size verification."""
    if (url not in WIFI_LAYOUT_STYLES or record.get('source') != url
        or index != 'package_integrity.json' or record.get('status', 200) != 200
        or mime.split(';', 1)[0].strip().lower() != 'text/css'
        or not 0 < size <= 4 * 1024 * 1024):
        return None
    body = stream.read(size + 1)
    stream.seek(0)
    if len(body) != size or hashlib.sha256(body).hexdigest() != record.get('sha256'):
        raise ValueError('stylesheet changed after verification')
    return body + WIFI_LAYOUT_CSS
