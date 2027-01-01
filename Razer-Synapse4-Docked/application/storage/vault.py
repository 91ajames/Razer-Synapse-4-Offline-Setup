"""Local feedback archives with mandatory encryption. No raw feedback or serials in public metadata."""
from operation import sync_directory as syncdir
import contextlib, datetime, fcntl, getpass, hashlib, hmac, io, json, os, re, secrets, shutil, stat, sys, zipfile
import feedback
import vault_zip

ID=re.compile(r'[a-f0-9]{32}\Z')
SERIAL=re.compile(r'[A-Za-z0-9]{10,32}\Z')
EMAIL=re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+\Z")
MAX_STORAGE_JSON=8*1024**2
MAX_ENTRIES=2048
MAX_META=16384
PASSWORD_MIN=8
SCHEMA=1


def base():return feedback.directory(feedback.root())
def control():return feedback.directory(base()/'.vault')
def store():return feedback.directory(base()/'Vault')
def configured():return (feedback.root()/'.vault'/'settings.json').is_file()


def safe_read(p,limit):
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW),'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>limit:raise OSError('invalid vault file')
        data=f.read(limit+1)
        if len(data)>limit:raise OSError('vault file too large')
        return data

def json_bytes(obj):return json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=True).encode('ascii')+b'\n'
def password_valid(p):return isinstance(p,str) and PASSWORD_MIN<=len(p)<=128 and all(32<=ord(c)<=126 for c in p) and p.strip()==p

def kdf(password,salt):return hashlib.scrypt(password.encode('utf-8'),salt=salt,n=2**15,r=8,p=1,dklen=32,maxmem=64*1024**2)

def setup(password):
    if not password_valid(password):raise ValueError('use 8–128 printable ASCII characters')
    with locked():
        if configured():raise OSError('vault already configured')
        p=control();salt=secrets.token_bytes(16)
        settings={'schema':SCHEMA,'salt':salt.hex(),'portal_verifier':kdf(password,salt).hex()}
        feedback.write(p/'settings.json',json_bytes(settings));syncdir(p)

def settings():
    p=feedback.root()/'.vault'/'settings.json'
    if p.parent.is_symlink():raise OSError('unsafe vault directory')
    if not configured():raise OSError('Data Farm needs a password. Run razer dashboard password.')
    r=json.loads(safe_read(p,4096))
    if p.stat().st_mode&0o077 or r.get('schema')!=SCHEMA or len(bytes.fromhex(r['salt']))!=16 or len(bytes.fromhex(r['portal_verifier']))!=32:raise OSError('invalid vault configuration')
    # Keep the existing verifier field so upgrades need no password reset.
    return r

def reset_password(password):
    if not password_valid(password):raise ValueError('use 8–128 printable ASCII characters')
    with locked():
        settings();p=control();salt=secrets.token_bytes(16)
        r={'schema':SCHEMA,'salt':salt.hex(),'portal_verifier':kdf(password,salt).hex()}
        tmp=p/('.settings-'+secrets.token_hex(16))
        try:
            feedback.write(tmp,json_bytes(r));os.replace(tmp,p/'settings.json');syncdir(p)
        finally:tmp.unlink(missing_ok=True)

PORTAL_NAME='razer.home.arpa'

def published_port():
    # The home and mirror certificates share one HTTPS listener.
    return 443

def preferences():
    p=feedback.root()/'.vault'/'preferences.json'
    if p.parent.is_symlink():raise OSError('unsafe vault directory')
    try:
        r=json.loads(safe_read(p,4096),object_pairs_hook=feedback.unique)
    except FileNotFoundError:
        return {'schema':1,'intake':os.getenv('MIRROR_FEEDBACK_ENABLED','0')=='1'}
    if p.stat().st_mode&0o077 or not isinstance(r,dict) or set(r)!={'schema','intake'} or r['schema']!=1 or type(r['intake']) is not bool:raise ValueError('invalid vault preferences')
    return r

def update_preferences(*,intake):
    if not configured():raise OSError('Data Farm needs a password. Run razer dashboard password.')
    with locked():
        settings();r=preferences();r['intake']=intake
        if type(r['intake']) is not bool:raise ValueError('invalid intake setting')
        p=control();tmp=p/('.preferences-'+secrets.token_hex(16))
        try:
            feedback.write(tmp,json_bytes(r));os.replace(tmp,p/'preferences.json');syncdir(p)
        finally:tmp.unlink(missing_ok=True)
    return r

def intake_enabled():
    try:return preferences()['intake'] and configured()
    except (OSError,ValueError,TypeError,KeyError):return False

def authenticate(password,r):
    if not isinstance(password,str) or not 1<=len(password)<=128:return False
    return hmac.compare_digest(kdf(password,bytes.fromhex(r['salt'])),bytes.fromhex(r['portal_verifier']))

@contextlib.contextmanager
def locked():
    p=control()/'.write.lock'
    with os.fdopen(os.open(p,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),'a+b') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        yield

def serial_valid(value):
    return isinstance(value,str) and bool(SERIAL.fullmatch(value)) and any(c.isalpha() for c in value) and any(c.isdigit() for c in value) and len(set(value.lower()))>3

def decode_nested(value):return json.loads(value,object_pairs_hook=feedback.unique) if isinstance(value,str) else value

def device_records(archive):
    if not archive:return []
    records=[]
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            entries=z.infolist()
            if len(entries)>MAX_ENTRIES:return []
            # Exact root-level structured source, no recursive or arbitrary log scraping.
            hits=[e for e in entries if e.filename=='localStorage.json']
            if len(hits)!=1:return []
            e=hits[0]
            if e.file_size>MAX_STORAGE_JSON or e.flag_bits&1 or e.is_dir():return []
            with z.open(e) as f:raw=f.read(MAX_STORAGE_JSON+1)
            if len(raw)>MAX_STORAGE_JSON:return []
            doc=json.loads(raw.decode('utf-8-sig'),object_pairs_hook=feedback.unique)
            devices=decode_nested(doc['connectedDeviceInfo'])
            if not isinstance(devices,list) or len(devices)>128:return []
            for item in devices:
                if not isinstance(item,dict):continue
                cat=item.get('category');serial=item.get('serialNumber');pid=item.get('productId')
                if cat not in ('MOUSE','KEYBOARD') or not serial_valid(serial):continue
                if isinstance(pid,str) and re.fullmatch(r'[0-9]{1,8}',pid):pid=int(pid)
                if type(pid)!=int or not 0<pid<100000000:continue
                name=item.get('productName');name=name.get('en','') if isinstance(name,dict) else name
                if not isinstance(name,str) or not name.lower().startswith('razer '):continue
                records.append((cat,pid,serial))
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,NotImplementedError,zipfile.BadZipFile,RecursionError):return []
    return sorted(set(records),key=lambda r:(r[0]!='MOUSE',r[1],r[2]))

def email_valid(value):
    if not isinstance(value,str) or not 3<=len(value)<=254 or not EMAIL.fullmatch(value):return False
    local,domain=value.rsplit('@',1)
    return len(local)<=64 and not local.startswith('.') and not local.endswith('.') and '..' not in local and all(len(label)<=63 for label in domain.split('.'))

def identity_fields(raw,media,content_type=None):
    if media=='application/json':
        obj=json.loads(raw,object_pairs_hook=feedback.unique);return obj.get('data',obj)
    if media=='multipart/form-data' and content_type:
        # feedback.parse has already validated the MIME structure. Only these exact fields.
        from email import policy
        from email.parser import BytesParser
        msg=BytesParser(policy=policy.default).parsebytes(('Content-Type: '+content_type+'\r\nMIME-Version: 1.0\r\n\r\n').encode('ascii')+raw)
        return {part.get_param('name',header='content-disposition'):part.get_payload(decode=True).decode('utf-8') for part in msg.iter_parts() if not part.get_filename() and part.get_param('name',header='content-disposition') in ('serial_number','email','extra_data')}
    return {}

def select(raw,media,archive,content_type=None):
    devices=device_records(archive);obj=identity_fields(raw,media,content_type);explicit=obj.get('serial_number')
    if serial_valid(explicit):
        matches=[d for d in devices if d[2]==explicit]
        if len(matches)==1:
            cat,pid,sn=matches[0];return sn,{'method':'device_serial','category':cat,'product_id':pid}
        if not devices:return explicit,{'method':'selected_serial'}
    for category in ('MOUSE','KEYBOARD'):
        matches=[d for d in devices if d[0]==category]
        if len(matches)==1:
            cat,pid,sn=matches[0];return sn,{'method':'device_serial','category':cat,'product_id':pid}
    # Only explicit email or the entire first line of the observed extra_data format.
    # Never search arbitrary diagnostics, developer addresses or Razer ID.
    explicit_email=obj.get('email');extra=obj.get('extra_data')
    first=extra.split('\n',1)[0].strip() if isinstance(extra,str) else None
    for value in (explicit_email,first):
        if email_valid(value):return value.lower(),{'method':'email'}
    return None,None

def used_bytes():
    total=0
    for folder in (base()/'Feedback',base()/'Vault'):
        if not folder.exists():continue
        if folder.is_symlink() or not folder.is_dir():raise OSError('invalid feedback directory')
        for p in folder.iterdir():
            if p.is_symlink() or not p.is_dir():raise OSError('invalid feedback entry')
            for f in p.iterdir():
                if f.is_symlink() or not f.is_file():raise OSError('invalid feedback file')
                total+=f.stat().st_size
    return total

def digest(body):return hashlib.sha256(body).hexdigest()
def file_digest(p):
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW),'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def filename(ident,received):
    dt=datetime.datetime.fromisoformat(received)
    if dt.tzinfo is None:raise ValueError('timestamp without timezone')
    return 'Feedback_'+dt.astimezone(datetime.timezone.utc).strftime('%Y%m%d_%H%M%SZ')+'_'+ident+'.zip'

def payload(raw,content_type,ident,received):
    media,archive=feedback.parse(raw,content_type)
    files={'submission.json' if media=='application/json' else 'submission.multipart':raw}
    if archive is not None:files['diagnostics.zip']=archive
    meta={'schema':1,'id':ident,'received_utc':received,'content_type':content_type,'sent_to_razer':False,'files':{n:{'bytes':len(b),'sha256':digest(b)} for n,b in files.items()}}
    files['metadata.json']=json_bytes(meta)
    files['SHA256SUMS.txt']=''.join(digest(b)+'  '+n+'\n' for n,b in files.items()).encode('ascii')
    return media,archive,files

def publish(raw,content_type,ident,received,*,with_attachment_status=False):
    if not ID.fullmatch(ident):raise ValueError('invalid report id')
    settings();media,attachment,files=payload(raw,content_type,ident,received)
    password,choice=select(raw,media,attachment,content_type)
    if password is None:raise feedback.MissingArchivePassword(attachment is not None)
    result=(ident,attachment is not None) if with_attachment_status else ident
    root=store();final=root/ident;name=filename(ident,received)
    if final.exists():
        # Verify an existing archive before accepting an identical publication.
        row=read_index(final)
        if row['archive']!=name:raise OSError('existing archive differs')
        if row['password_source']!=choice:raise OSError('existing archive password source differs')
        vault_zip.verify(final/name,files,password);return result
    estimate=sum(map(len,files.values()))+65536
    if used_bytes()+estimate>feedback.MAX_STORE or shutil.disk_usage(root).free-estimate<feedback.MIN_FREE:raise feedback.StorageLimit()
    stage=root/('.pending-'+ident);stage.mkdir(mode=0o700)
    try:
        archive=stage/name;vault_zip.create(archive,files,password)
        with archive.open('rb') as f:os.fsync(f.fileno())
        row={'schema':SCHEMA,'id':ident,'received_utc':received,'archive':name,'bytes':archive.stat().st_size,'sha256':file_digest(archive),'encryption':'AES-256','password_source':choice,'attachment_present':attachment is not None,'sent_to_razer':False,'verified_on_creation':True}
        feedback.write(stage/'index.json',json_bytes(row));syncdir(stage);stage.rename(final);syncdir(root)
    except BaseException:
        if stage.exists():shutil.rmtree(stage)
        raise
    return result

def save(raw,content_type,*,with_attachment_status=False):
    if not 0<len(raw)<=feedback.MAX_BODY:raise ValueError('body limit')
    if not configured():raise OSError('feedback vault not configured')
    with locked():return publish(raw,content_type,secrets.token_hex(16),datetime.datetime.now(datetime.timezone.utc).isoformat(),with_attachment_status=with_attachment_status)

def read_index(p,verify_digest=True):
    if p.is_symlink() or not p.is_dir() or not ID.fullmatch(p.name):raise OSError('invalid report')
    r=json.loads(safe_read(p/'index.json',MAX_META)); ident=p.name
    if r.get('schema')!=SCHEMA or r.get('id')!=ident or r.get('archive')!=filename(ident,r['received_utc']) or r.get('encryption')!='AES-256' or r.get('sent_to_razer') is not False or r.get('verified_on_creation') is not True:raise OSError('invalid report index')
    src=r['password_source']
    if src in ({'method':'fallback'},{'method':'email'},{'method':'selected_serial'}):pass
    elif r['encryption']=='AES-256' and set(src)=={'method','category','product_id'} and src['method']=='device_serial' and src['category'] in ('MOUSE','KEYBOARD') and type(src['product_id'])==int and 0<src['product_id']<100000000:pass
    else:raise OSError('invalid password source')
    file=p/r['archive']
    if file.is_symlink() or not file.is_file() or file.stat().st_size!=r['bytes'] or not re.fullmatch(r'[a-f0-9]{64}',r['sha256']):raise OSError('invalid archive')
    if verify_digest and file_digest(file)!=r['sha256']:raise OSError('archive checksum mismatch')
    # Explicit output fields only; never expose arbitrary index data.
    return {k:r[k] for k in ('id','received_utc','archive','bytes','sha256','encryption','password_source','attachment_present','sent_to_razer','verified_on_creation')}

def inspect_reports(verify_digest=True):
    p=store();rows=[]
    for d in sorted(p.iterdir()):
        if not ID.fullmatch(d.name):continue
        try:rows.append({**read_index(d,verify_digest),'verified':True if verify_digest else None})
        except (OSError,ValueError,KeyError,TypeError):rows.append({'id':d.name,'verified':False})
    return rows

def prompt_password(*, first_start=False):
    """Read the shared password only from a private terminal, never from Docker arguments."""
    import warnings
    os.umask(0o077)
    try:
        exists = configured()
        if exists:
            settings()
            if first_start:
                return 0
        if not sys.stdin.isatty():
            print('ERROR: Run password setup in an interactive terminal.', file=sys.stderr)
            return 1
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            action = 'Change' if exists else 'Create'
            value = getpass.getpass(action+' Data Farm password (8-128 characters): ')
            if value != getpass.getpass('Confirm Data Farm password: '):
                print('ERROR: Passwords do not match.', file=sys.stderr)
                return 1
        if not password_valid(value):
            print('ERROR: Use 8-128 printable ASCII characters without leading or trailing spaces.', file=sys.stderr)
            return 1
        if exists:
            reset_password(value)
            print('PASS: Data Farm password changed. Sign in again on all browsers.')
        else:
            setup(value)
            print('PASS: Data Farm password created.')
        return 0
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print('Password entry cancelled.', file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print('ERROR: Check Data Farm settings and storage permissions.', file=sys.stderr)
        return 1
