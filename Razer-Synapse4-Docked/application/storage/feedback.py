"""Local-only, opt-in feedback preservation. No upstream or archive extraction."""
import base64
import io
import json
import os
import re
import ssl
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote
from email import policy
from email.parser import BytesParser

ENDPOINT = '/api/feedback/report/submit'
MAX_BODY = 32 * 1024**2
MAX_STORE = 512 * 1024**2
MIN_FREE = 2 * 1024**3
LOCK = threading.RLock()
SLOTS = threading.BoundedSemaphore(2)
ACCOUNT = re.compile(r'(?i)(?:^|[/?&;])(?:account[-_]?(?:id|email|token)|razer[-_]?id|user[-_]?id|access[-_]?token|refresh[-_]?token|session[-_]?id|password|email|authorization|credential|api[-_]?key)(?:[=/]|$)')
DEVICE = re.compile(r'(?i)(?:^|[/?&;])(?:device[-_]?(?:id|guid|serial(?:[-_]?number)?)|serial(?:[-_]?number)?|(?:hardware[-_]?)?instance[-_]?id|container[-_]?id|machine[-_]?id|hardware[-_]?id|hwid)(?:[=/]|$)')
UUID = re.compile(r'(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
FIELDS = frozenset('category title description product razer_id language version device os zip_log os_version firmware_version extra_data os_language cpu_type memory_size memory_speed memory_type gpu_speed gpu_type cpu_speed serial_number'.split())

def privacy(target, headers, host=None):
    if any(headers.get_all(k) for k in ('Authorization','Proxy-Authorization','Cookie')): return 'account_credentials'
    # These exact public product-container selectors are not physical IDs.
    if host=='apps.razer.com' and target in {
        '/synapse/products/769/mw/index.html?containerId=philips-hue',
        '/synapse/products/769/ui/index.html?containerId=philips-hue'}: return None
    try:
        text=target
        for _ in range(3): text=unquote(text,errors='strict')
        if ACCOUNT.search(text): return 'account_identifier'
        if DEVICE.search(text) or UUID.search(text) or re.search(r'(?i)(?:USB|HID|PCI)[\\#]VID_',text): return 'device_identifier'
    except (ValueError,UnicodeError): return 'invalid_target'
    return None

def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError('duplicate key')
        out[k]=v
    return out

def bad_constant(_): raise ValueError('invalid constant')

def parse(raw, content_type):
    media=content_type.split(';',1)[0].strip().lower()
    archive=None
    if media=='application/json':
        data=json.loads(raw.decode('utf-8'),object_pairs_hook=unique,parse_constant=bad_constant)
        if not isinstance(data,dict): raise ValueError('object required')
        data=data.get('data',data)
        if not isinstance(data,dict): raise ValueError('object required')
        value=data.get('zip_log','')
        if not isinstance(value,str): raise ValueError('invalid attachment')
        if value: archive=base64.b64decode(value,validate=True)
    elif media=='multipart/form-data':
        if len(content_type)>1024 or '\r' in content_type or '\n' in content_type: raise ValueError('invalid type')
        msg=BytesParser(policy=policy.default).parsebytes(('Content-Type: '+content_type+'\r\nMIME-Version: 1.0\r\n\r\n').encode('ascii')+raw)
        if not msg.is_multipart() or msg.defects: raise ValueError('invalid multipart')
        data={}
        for part in msg.iter_parts():
            name=part.get_param('name',header='content-disposition')
            if not name or name in data or part.is_multipart() or part.defects: raise ValueError('invalid part')
            payload=part.get_payload(decode=True)
            if payload is None: raise ValueError('invalid payload')
            if name=='zip_log':
                if payload: raise ValueError('nonempty attachment requires JSON')
                data[name]=''
            elif name in FIELDS and not part.get_filename(): data[name]=payload.decode('utf-8')
            else: data[name]=None
    else: raise ValueError('unsupported content type')
    if not all(isinstance(data.get(k),str) and data[k].strip() for k in ('title','description')): raise ValueError('missing fields')
    for k,v in data.items():
        if k in FIELDS and not isinstance(v,(str,int,float,bool,type(None))): raise ValueError('invalid field')
    if archive is not None:
        if not archive.startswith(b'PK\x03\x04'): raise ValueError('not ZIP')
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            if not z.infolist(): raise ValueError('empty ZIP')
            # Never extract or decompress user archives; structural check only.
    return media,archive

def root(): return Path(os.environ.get('MIRROR_FEEDBACK_DIR','/feedback'))

def directory(path):
    if path.is_symlink(): raise OSError('unsafe directory')
    path.mkdir(mode=0o700,exist_ok=True)
    if not path.is_dir(): raise OSError('unsafe directory')
    return path

def write(path,body):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as f:
        f.write(body); f.flush(); os.fsync(f.fileno())

def save(raw,content_type,*,with_attachment_status=False):
    # Fail closed for every live entrypoint, independent of environment flags.
    import vault
    return vault.save(raw,content_type,with_attachment_status=with_attachment_status)

class StorageLimit(OSError): pass

class MissingArchivePassword(ValueError):
    """Valid submission without a qualifying report-specific identifier."""
    def __init__(self,attachment_present):
        super().__init__('no usable report-specific password')
        self.attachment_present=attachment_present

# Only outcomes recorded by the actual local intake handler may use these labels.
OUTCOMES={200:'feedback_saved_locally',400:'feedback_invalid_request',422:'feedback_no_archive_password'}

def intake_enabled():
    import vault
    return vault.intake_enabled()

def submit(h):
    h.close_connection=True
    h.feedback_outcome=None
    def reject_invalid():
        h.feedback_outcome=(400,None)
        return h.reply(400)
    if h.path!=ENDPOINT: return h.reply(405,[('Allow','GET, HEAD, OPTIONS')])
    if not intake_enabled(): return h.reply(403)
    if not isinstance(h.connection,ssl.SSLSocket) or h.headers.get_all('Host',[]) not in (['apps.razer.com'],['apps.razer.com:443'],['apps.razer.com:8443']): return h.reply(404)
    origins=h.headers.get_all('Origin',[]); refs=h.headers.get_all('Referer',[])
    h.privacy_category=privacy(h.path,h.headers)
    if h.privacy_category or not (origins==['https://apps.razer.com'] or (not origins and len(refs)==1 and refs[0].startswith('https://apps.razer.com/feedback/'))): return h.reply(403)
    lengths=h.headers.get_all('Content-Length',[]); types=h.headers.get_all('Content-Type',[])
    if h.headers.get_all('Transfer-Encoding') or h.headers.get_all('Content-Encoding') or len(lengths)!=1 or not re.fullmatch(r'[0-9]{1,10}',lengths[0]) or len(types)!=1: return reject_invalid()
    size=int(lengths[0])
    if not 0<size<=MAX_BODY: return h.reply(413)
    if not SLOTS.acquire(blocking=False): return h.reply(503)
    try:
        h.connection.settimeout(30)
        raw=h.rfile.read(size)
        if len(raw)!=size: return reject_invalid()
        ident,attachment_present=save(raw,types[0],with_attachment_status=True)
    except StorageLimit: return h.reply(507)
    except MissingArchivePassword as exc:
        h.feedback_outcome=(422,exc.attachment_present)
        return h.reply(422)
    except (ValueError,TypeError,UnicodeError,RecursionError,zipfile.BadZipFile,NotImplementedError): return reject_invalid()
    except OSError: return h.reply(500)
    finally: SLOTS.release()
    h.feedback_outcome=(200,attachment_present)
    body=json.dumps({'local_saved':True,'sent_to_razer':False,'local_report_id':ident,'message':'Saved locally. Not sent to Razer.'}).encode()
    h.send_response(200); h.send_header('Content-Type','application/json; charset=utf-8'); h.send_header('Cache-Control','no-store'); h.send_header('Content-Length',str(len(body))); h.end_headers(); h.wfile.write(body)

def diagnostic(method,code,category):
    if os.environ.get('MIRROR_DIAGNOSTICS_ENABLED','0')!='1': return
    # Fixed vocabulary only: never store targets, headers, client IPs or bodies.
    method=method if method in {'GET','HEAD','OPTIONS','POST','PUT','PATCH','DELETE'} else 'OTHER'
    try: code=int(code)
    except (TypeError,ValueError): code=0
    if category not in {'account_credentials','account_identifier','device_identifier','invalid_target'}:
        category={200:'served',206:'partial',301:'redirect',400:'invalid_request',403:'policy_rejected',404:'unresolved',405:'unsupported_method',413:'body_limit',416:'range_rejected',422:'feedback_no_archive_password',500:'storage_error',503:'unavailable_or_integrity',507:'storage_limit'}.get(code,'other')
    row=(json.dumps({'utc':datetime.now(timezone.utc).isoformat(),'method':method,'status':code,'category':category})+'\n').encode()
    try:
        with LOCK:
            dest=directory(directory(root())/'Diagnostics'); path=dest/'requests.jsonl'; old=dest/'requests.previous.jsonl'
            if path.is_symlink() or old.is_symlink(): return
            if path.exists() and path.stat().st_size+len(row)>1024**2: path.replace(old)
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'ab') as f: f.write(row)
    except OSError: pass

DETAIL_LIMIT = 1024**2
DETAIL_FILES = ('runtime.previous.jsonl','runtime.jsonl')

def extended_diagnostic(record):
    if os.environ.get('MIRROR_DIAGNOSTICS_ENABLED','0')!='1': return True
    row=(json.dumps(record,ensure_ascii=True,separators=(',',':'))+'\n').encode()
    if len(row)>16384: return False
    try:
        with LOCK:
            dest=directory(directory(root())/'Diagnostics'); old,path=(dest/name for name in DETAIL_FILES)
            for candidate in (old,path):
                if candidate.is_symlink() or (candidate.exists() and not candidate.is_file()): return False
            if path.exists() and path.stat().st_size+len(row)>DETAIL_LIMIT: path.replace(old)
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
            with os.fdopen(fd,'ab') as f:
                if not __import__('stat').S_ISREG(os.fstat(f.fileno()).st_mode): return False
                f.write(row)
        return True
    except OSError: return False
