"""Verified immutable overlay selection. No writes to the original resource tree."""
import hashlib,json,os,re,threading,zlib,struct,subprocess,sys,tempfile,xml.etree.ElementTree as ET
from urllib.parse import urlsplit
from pathlib import Path
import acquisition as a
import discovery as d
import refresh as r
from operation import reserve

CONTROL=Path(os.getenv('MIRROR_CONTROL_DIR','/control'))
REFRESH=Path(os.getenv('MIRROR_REFRESH_DIR','/refresh'))
LIMIT=8*1024**2

def read(p,limit=LIMIT):
    if not r.regular(p) or p.stat().st_size>limit: raise ValueError('unsafe activation file')
    raw=p.read_bytes(); return d.document(raw,limit),raw

def pointer(path):
    obj,_=read(path,4096)
    if set(obj)!={'generation'}: raise ValueError('activation pointer')
    gid=obj['generation']
    if gid is not None and (not isinstance(gid,str) or not d.HEX.fullmatch(gid)): raise ValueError('activation ID')
    return gid

def verified_object(root,ref):
    if set(ref)!={'bytes','sha256'} or type(ref['bytes']) is not int or not 0<ref['bytes']<=r.MAX_OBJECT or not d.HEX.fullmatch(ref['sha256']): raise ValueError('object reference')
    p=root/'objects'/ref['sha256']
    if p.parent.is_symlink() or not r.regular(p) or r.digest_file(p)!=ref: raise ValueError('object integrity')
    return p

def load(gid,root=REFRESH):
    if gid is None: return {}
    if not isinstance(gid,str) or not d.HEX.fullmatch(gid): raise ValueError('generation id')
    p=root/'generations'/(gid+'.json')
    if p.parent.is_symlink(): raise ValueError('generation directory')
    gen,raw=read(p)
    if d.sha(raw)!=gid or gen.get('schema')!=1 or gen.get('mode')!='isolated_staging': raise ValueError('generation integrity')
    obs=gen['observation']; r.reconcile(obs,obs)
    source={x['url']:x for x in obs['documents']+obs['dependencies']}
    if len(source)!=len(obs['documents'])+len(obs['dependencies']) or len(source)!=len(gen['entries']): raise ValueError('generation coverage')
    entries={}; seen=set()
    for e in gen['entries']:
        u=e['url']; row=source[u]
        if u in seen or e['status']!=row['status']: raise ValueError('generation declaration')
        seen.add(u)
        document=u in d.CATALOGS or a.managed_manifest(u)
        if (e['kind']=='document')!=document or (not document and (e['kind']!='package' or not d.package_allowed(u))) or a.private_device_url(u): raise ValueError('activation scope')
        if 'object' in e:
            expected={'bytes':row['bytes'],'sha256':row['sha256'] or row.get('head_metadata',{}).get('x-amz-meta-sha256','').lower()}
            if e['object']!=expected: raise ValueError('object declaration')
            path=verified_object(root,expected)
            if document:
                if u in d.CATALOGS: d.catalog_entries(path.read_bytes())
                else: d.manifest_entries(u,path.read_bytes())
            if u in a.MODULES and (expected['bytes'],expected['sha256'])!=tuple(a.MODULES[u][:2]): raise ValueError('immutable module pin')
            if 'previous_object' in e:
                if e['previous_object']!={'bytes':row['local_bytes'],'sha256':row['local_sha256']}: raise ValueError('history declaration')
                verified_object(root,e['previous_object'])
            # Keep baseline headers and exact behavior for identical original bytes.
            if row.get('local_state')=='verified' and expected=={'bytes':row['local_bytes'],'sha256':row['local_sha256']}:
                if r.digest_file(r.local_path(u))!=expected: raise ValueError('baseline integrity')
                continue
            if row.get('local_state')=='verified':
                if 'previous_object' not in e or r.digest_file(r.local_path(u))!=e['previous_object']: raise ValueError('missing historical object or changed baseline')
            rec={**expected,'source':u,'status':200}
            if document: rec['content_type']='application/json'
            entries[u]=(path,rec,'api_integrity.json' if u in d.CATALOGS else 'package_integrity.json')
        else:
            if document or e.get('local_reference')!={'bytes':row['local_bytes'],'sha256':row['local_sha256']} or r.digest_file(r.local_path(u))!=e['local_reference']: raise ValueError('local reference integrity')
    if seen!=set(source): raise ValueError('missing generation entry')
    return entries

ACTIVATED=set()

def select(gid,control=CONTROL,root=REFRESH,rollback=False, *, prefix="", loader=load):
    """Validate complete generation before commit. Caller holds control and refresh locks."""
    entries=loader(gid,root)
    current=control/(prefix+'active.json'); recovery=control/(prefix+'last_good.json'); previous=control/(prefix+'previous_good.json')
    try:
        old=pointer(current) if current.exists() or current.is_symlink() else pointer(recovery) if recovery.exists() else None
        old_entries=entries if old==gid else loader(old,root)
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        if not rollback: raise
        old=None; old_entries={}
    if not rollback and set(old_entries)-set(entries): raise ValueError('activation would withdraw active resources; explicit rollback required')
    changed_urls=sorted(u for u,entry in entries.items() if u not in old_entries or any(entry[1][k]!=old_entries[u][1][k] for k in ('bytes','sha256')))
    reserve(control,16384)
    if rollback or old!=gid or not current.exists():
        second=control/(prefix+'second_previous_good.json')
        if old!=gid:
            older=None
            try:
                candidate=pointer(previous)
                if candidate not in (None,old,gid):
                    loader(candidate,root)
                    older=candidate
            except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):pass
            r.atomic(second,r.encode({'generation':older}))
        r.atomic(previous,r.encode({'generation':old}))
        r.atomic(recovery,r.encode({'generation':old}))
        r.atomic(current,r.encode({'generation':gid}))
    r.atomic(recovery,r.encode({'generation':gid}))
    if not rollback and changed_urls:
        import farm_maintenance
        ACTIVATED.update(changed_urls)
        farm_maintenance.add('updated', len(changed_urls))
    return {'generation':gid,'previous_generation':old,'overlay_entries':len(entries),'changed':old!=gid,'production_resources_written':0,'changed_resources':len(changed_urls),'changed_urls':changed_urls}

class Loader:
    """Immutable request snapshot, validated on pointer change; persisted recovery after restart."""
    def __init__(self,control=CONTROL,root=REFRESH, *, prefix="", loader=load):
        self.prefix=prefix; self.loader=loader; self.control=control; self.root=root; self.lock=threading.Lock(); self.sig=None; self.rows={}; self.loaded=False; self.gid=None
    def signature(self):
        result=[]
        for p in (self.control/(self.prefix+name) for name in ('active.json','last_good.json','previous_good.json','second_previous_good.json')):
            try:
                s=p.lstat(); result.append((s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns))
            except OSError: result.append(None)
        return tuple(result)
    def current(self):
        with self.lock:
            sig=self.signature()
            if self.loaded and sig==self.sig: return self.rows
            for name in ('active.json','last_good.json','previous_good.json','second_previous_good.json'):
                try:
                    gid=pointer(self.control/(self.prefix+name)); rows=self.loader(gid,self.root)
                    self.rows=rows; self.gid=gid; self.loaded=True; self.sig=sig; return rows
                except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError): pass
                # A running valid snapshot takes priority over an older recovery pointer.
                if self.loaded: break
            self.sig=sig
            return self.rows

LOADER=Loader()

# Standalone catalog artwork is independent of the application's Workbox generation.
# Exact independent catalog URLs only; no executable, script, HTML, manifest or revision alias.
VISUAL_PREFIX='visual_'
VISUAL_LIMIT=16*1024**2
ASSET_MEDIA={
    ".png":"image/png", ".jpg":"image/jpeg", ".jpeg":"image/jpeg", ".svg":"image/svg+xml",
    ".ico":"image/x-icon", ".gif":"image/gif", ".webp":"image/webp",
    ".wav":"audio/wav", ".mp3":"audio/mpeg", ".mp4":"video/mp4", ".webm":"video/webm",
    ".woff":"font/woff", ".woff2":"font/woff2", ".ttf":"font/ttf", ".otf":"font/otf",
}
# Formats with bounded validation appropriate for independently indexed catalog assets.
CATALOG_MEDIA=frozenset({".png",".jpg",".jpeg",".svg",".ico",".wav",".mp4",".mp3",".gif",".webp",".webm"})
TEXT_MEDIA={".json":"application/json",".webmanifest":"application/manifest+json",".xml":"application/xml",".jws":"application/jose",".html":"text/html",".js":"application/javascript",".mjs":"application/javascript",".css":"text/css"}

def suffix(url):
    path=urlsplit(url).path
    return ".html" if path.endswith("/") else Path(path).suffix.lower()

def asset_mime(url):
    return 'application/zip' if haptic_version(url) else (ASSET_MEDIA|TEXT_MEDIA)[suffix(url)]


def visual_scope(url):
    from recovery import safe_url
    if not safe_url(url):return False
    p=urlsplit(url)
    return (p.scheme=='https' and p.netloc==a.CDN and not p.query and not p.fragment
            and bool(re.fullmatch(r'/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+',p.path)) and suffix(url) in CATALOG_MEDIA
            and not re.search(r'(?:^|[._-])[a-fA-F0-9]{8,}(?:[._-]|$)',Path(p.path).name)
            and not a.private_device_url(url) and url not in a.STATIC_KNOWN)


def validate_png(body):
    # Bounded structural and decompression checks. Interlaced images are deferred.
    if not 33<=len(body)<=VISUAL_LIMIT or body[:8]!=b'\x89PNG\r\n\x1a\n': raise ValueError('PNG signature/size')
    pos=8; count=0; chunks=[]; palette=False; ended=False; closed=False
    while pos+12<=len(body):
        n=int.from_bytes(body[pos:pos+4],'big'); tag=body[pos+4:pos+8]; end=pos+12+n
        if end>len(body) or not re.fullmatch(rb'[A-Za-z]{4}',tag) or not 65<=tag[2]<=90: raise ValueError('PNG chunk')
        raw=body[pos+8:pos+8+n]
        if zlib.crc32(tag+raw)!=int.from_bytes(body[end-4:end],'big'): raise ValueError('PNG CRC')
        if count==0:
            if tag!=b'IHDR' or n!=13:raise ValueError('PNG header')
            width,height=(int.from_bytes(raw[i:i+4],'big') for i in (0,4)); depth,color=raw[8:10]
            formats={0:(1,(1,2,4,8,16)),2:(3,(8,16)),3:(1,(1,2,4,8)),4:(2,(8,16)),6:(4,(8,16))}
            if not 0<width<=16384 or not 0<height<=16384 or color not in formats or depth not in formats[color][1] or raw[10:]!=b'\x00\x00\x00':raise ValueError('PNG format')
            stride=(width*formats[color][0]*depth+7)//8+1; expanded=stride*height
            if expanded>64*1024**2:raise ValueError('PNG decoded size limit')
        elif tag==b'IHDR': raise ValueError('PNG duplicate header')
        elif tag==b'PLTE':
            if palette or chunks or color in (0,4) or not 0<n<=768 or n%3 or color==3 and n//3>2**depth:raise ValueError('PNG palette')
            palette=True
        elif tag==b'IDAT':
            if closed or color==3 and not palette:raise ValueError('PNG data order')
            chunks.append(raw)
        elif tag==b'IEND':
            if n or end!=len(body) or not chunks: raise ValueError('PNG end')
            ended=True; break
        elif 65<=tag[0]<=90:raise ValueError('PNG unsupported critical chunk')
        elif chunks:closed=True
        pos=end; count+=1
        if count>65536: raise ValueError('PNG chunk limit')
    if not ended: raise ValueError('PNG incomplete')
    decoder=zlib.decompressobj()
    try:decoded=decoder.decompress(b''.join(chunks),expanded+1)
    except zlib.error as exc:raise ValueError('PNG compression') from exc
    if len(decoded)!=expanded or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or any(decoded[i]>4 for i in range(0,expanded,stride)):raise ValueError('PNG scanline data')


def _require(ok, reason):
    if not ok: raise ValueError(reason)


def _xml(body):
    # No DTD, entities or alternate encoding bypasses. XML is never executed.
    text=body.decode('utf-8-sig',errors='strict')
    _require(not re.search(r'<!\s*(?:DOCTYPE|ENTITY)',text,re.I) and not re.search(r'<\?(?!xml\s)',text,re.I),'XML declaration')
    try:return ET.fromstring(text)
    except ET.ParseError as exc:raise ValueError('XML structure') from exc


def _jpeg(body):
    _require(body.startswith(b'\xff\xd8') and body.endswith(b'\xff\xd9'),'JPEG signature')
    pos=2; frame=False; scan=False; entropy=False
    while pos<len(body):
        _require(body[pos]==255,'JPEG marker');pos+=1
        while pos<len(body) and body[pos]==255:pos+=1
        _require(pos<len(body),'JPEG truncated marker');marker=body[pos];pos+=1
        if marker==217:
            _require(pos==len(body) and frame and scan and entropy,'JPEG end');return
        _require(marker not in (0,216,1) and not 208<=marker<=215 and pos+2<=len(body),'JPEG marker')
        n=int.from_bytes(body[pos:pos+2],'big');end=pos+n
        _require(n>=2 and end<=len(body),'JPEG segment')
        if marker in (192,193,194):
            _require(not frame and n>=11 and body[pos+2] in (8,12) and int.from_bytes(body[pos+3:pos+5],'big')>0 and int.from_bytes(body[pos+5:pos+7],'big')>0 and 1<=body[pos+7]<=4 and n==8+3*body[pos+7],'JPEG frame');frame=True
        if marker==218:
            _require(frame and n>=8 and 1<=body[pos+2]<=4 and n==6+2*body[pos+2],'JPEG scan');scan=True;pos=end
            while pos<len(body):
                nxt=body.find(b'\xff',pos)
                _require(nxt>=0 and nxt+1<len(body),'JPEG entropy')
                entropy=entropy or nxt>pos
                if body[nxt+1]==0 or 208<=body[nxt+1]<=215:entropy=True;pos=nxt+2;continue
                pos=nxt;break
        else:pos=end
    raise ValueError('JPEG incomplete')


def _boxes(body,start=0,end=None):
    end=len(body) if end is None else end;pos=start;count=0
    while pos<end:
        _require(pos+8<=end,'MP4 box header');n=int.from_bytes(body[pos:pos+4],'big');tag=body[pos+4:pos+8];header=8
        if n==1:
            _require(pos+16<=end,'MP4 extended box');n=int.from_bytes(body[pos+8:pos+16],'big');header=16
        # Defer indefinite-length boxes; exact container bounds are required.
        _require(n>=header and pos+n<=end,'MP4 box size');yield tag,pos+header,pos+n
        pos+=n;count+=1;_require(count<=100000,'MP4 box count')


def _mp4(body):
    boxes=list(_boxes(body));_require(bool(boxes) and boxes[0][0]==b'ftyp','MP4 file type')
    _,start,end=boxes[0];_require(end-start>=8 and (end-start)%4==0,'MP4 brands')
    brands={body[start:start+4],*(body[i:i+4] for i in range(start+8,end,4))}
    _require(bool(brands&{b'isom',b'iso2',b'iso4',b'iso5',b'iso6',b'mp41',b'mp42',b'avc1',b'M4V ',b'dash'}),'MP4 brand')
    moov=[(x,y) for tag,x,y in boxes if tag==b'moov'];_require(len(moov)==1 and any(tag==b'mdat' and y>x for tag,x,y in boxes),'MP4 media')
    nested=list(_boxes(body,*moov[0]));_require(any(t==b'mvhd' and y-x>=20 for t,x,y in nested) and any(t==b'trak' and {v[0] for v in _boxes(body,x,y)}>={b'tkhd',b'mdia'} for t,x,y in nested),'MP4 movie structure')


def _font(body,ext):
    def u16(i):return int.from_bytes(body[i:i+2],'big')
    def u32(i):return int.from_bytes(body[i:i+4],'big')
    if ext in ('.woff','.woff2'):
        minimum=44 if ext=='.woff' else 48
        _require(len(body)>=minimum and body[:4]==(b'wOFF' if ext=='.woff' else b'wOF2') and u32(8)==len(body) and 0<u16(12)<=256 and u16(14)==0 and 0<u32(16)<=64*1024**2,'font header')
        if ext=='.woff2':
            _require(0<u32(20)<len(body)-48,'WOFF2 compressed size');return
        count=u16(12);directory=44+20*count;_require(directory<=len(body),'WOFF directory');ranges=[];tags=set();decoded_total=0
        for i in range(44,directory,20):
            tag=body[i:i+4];off,comp,raw,checksum=struct.unpack_from('>IIII',body,i+4)
            _require(tag not in tags and directory<=off and 0<comp<=raw<=64*1024**2 and off+comp<=len(body),'WOFF table');tags.add(tag);ranges.append((off,off+comp))
            decoded_total+=raw;_require(decoded_total<=64*1024**2,'WOFF decoded size')
            if comp<raw:
                dec=zlib.decompressobj()
                try:plain=dec.decompress(body[off:off+comp],raw+1)
                except zlib.error as exc:raise ValueError('WOFF compression') from exc
                _require(len(plain)==raw and dec.eof and not dec.unused_data and not dec.unconsumed_tail,'WOFF compressed table')
        _require(all(x[1]<=y[0] for x,y in zip(sorted(ranges),sorted(ranges)[1:])),'WOFF overlapping tables')
    else:
        _require(len(body)>=12 and body[:4] in (b'\x00\x01\x00\x00',b'OTTO',b'true') and 0<u16(4)<=256,'SFNT header')
        end=12+16*u16(4);_require(end<=len(body),'SFNT directory');tags=set();ranges=[]
        for i in range(12,end,16):
            tag=body[i:i+4];off=u32(i+8);size=u32(i+12)
            _require(tag not in tags and off>=end and off+size<=len(body),'SFNT table');tags.add(tag)
            if size:ranges.append((off,off+size))
        _require({b'head',b'maxp',b'cmap'}<=tags and all(x[1]<=y[0] for x,y in zip(sorted(ranges),sorted(ranges)[1:])),'SFNT tables')


def _mp3(body):
    pos=0
    if body.startswith(b'ID3'):
        _require(len(body)>=10 and body[3] in (2,3,4) and all(x<128 for x in body[6:10]),'MP3 ID3');pos=10+sum(x<<(7*(3-i)) for i,x in enumerate(body[6:10]))+(10 if body[5]&16 and body[3]==4 else 0)
    end=len(body)-128 if len(body)>=128 and body[-128:-125]==b'TAG' else len(body);frames=0
    while pos<end:
        _require(pos+4<=end,'MP3 header');h=int.from_bytes(body[pos:pos+4],'big');version=(h>>19)&3;layer=(h>>17)&3;br=(h>>12)&15;sr=(h>>10)&3
        _require(h>>21==2047 and version!=1 and layer==1 and 0<br<15 and sr<3,'MP3 frame')
        rate=(44100,48000,32000)[sr]//(1 if version==3 else 2 if version==2 else 4)
        kbps=((0,32,40,48,56,64,80,96,112,128,160,192,224,256,320) if version==3 else (0,8,16,24,32,40,48,56,64,80,96,112,128,144,160))[br]
        n=(144000 if version==3 else 72000)*kbps//rate+((h>>9)&1);_require(n>=4 and pos+n<=end,'MP3 frame size');pos+=n;frames+=1
    _require(pos==end and frames>=2,'MP3 incomplete')


def _gif(body):
    _require(len(body)>=14 and body[:6] in (b'GIF87a',b'GIF89a'),'GIF header')
    width,height=struct.unpack_from('<HH',body,6);_require(0<width<=16384 and 0<height<=16384,'GIF dimensions')
    pos=13;packed=body[10];frames=0
    if packed&128:pos+=3*(2**((packed&7)+1))
    def blocks(pos):
        while pos<len(body):
            n=body[pos];pos+=1
            if not n:return pos
            pos+=n
        raise ValueError('GIF sub-blocks')
    while pos<len(body):
        tag=body[pos];pos+=1
        if tag==0x3b:
            _require(frames>0 and pos==len(body),'GIF trailer');return
        if tag==0x21:
            _require(pos<len(body),'GIF extension');pos=blocks(pos+1)
        elif tag==0x2c:
            _require(pos+9<=len(body),'GIF image descriptor')
            x,y,w,h,flags=struct.unpack_from('<HHHHB',body,pos);pos+=9
            _require(w>0 and h>0 and x+w<=width and y+h<=height,'GIF frame dimensions')
            if flags&128:pos+=3*(2**((flags&7)+1))
            _require(pos+1<len(body) and 2<=body[pos]<=8 and body[pos+1]>0,'GIF LZW header');pos=blocks(pos+1);frames+=1
        else:raise ValueError('GIF block')
    raise ValueError('GIF missing trailer')


def _webp(body):
    _require(len(body)>=20 and body[:4]==b'RIFF' and body[8:12]==b'WEBP' and int.from_bytes(body[4:8],'little')+8==len(body),'WebP RIFF')
    pos=12;images=0;extended=False
    while pos+8<=len(body):
        tag=body[pos:pos+4];n=int.from_bytes(body[pos+4:pos+8],'little');start=pos+8;end=start+n
        _require(end+(n&1)<=len(body) and (not n&1 or body[end]==0),'WebP chunk size')
        raw=body[start:end]
        if tag==b'VP8X':
            _require(pos==12 and n==10 and not raw[0]&0xc3 and raw[1:4]==b'\0'*3,'WebP extended header (animation deferred)');extended=True
        elif tag==b'VP8 ':
            _require(n>=10 and not raw[0]&1 and raw[3:6]==b'\x9d\x01\x2a' and (int.from_bytes(raw[6:8],'little')&0x3fff)>0 and (int.from_bytes(raw[8:10],'little')&0x3fff)>0,'WebP VP8 header');images+=1
        elif tag==b'VP8L':
            _require(n>=5 and raw[0]==0x2f and not raw[4]&0xe0,'WebP VP8L header');images+=1
        else:_require(extended and tag in {b'ICCP',b'ALPH',b'EXIF',b'XMP '},'WebP unsupported chunk')
        pos=end+(n&1)
    _require(pos==len(body) and images==1,'WebP image coverage')


def _ebml_vint(body,pos,end,*,identifier=False):
    _require(pos<end and body[pos]!=0,'WebM integer')
    width=9-body[pos].bit_length()
    _require(width<=(4 if identifier else 8) and pos+width<=end,'WebM integer width')
    value=int.from_bytes(body[pos:pos+width],'big')
    if identifier:return value,pos+width,False
    value&=(1<<(7*width))-1
    return value,pos+width,value==(1<<(7*width))-1


def _webm_complete(body):
    """Bounded EBML container/track/block audit; not a codec decoder.

    Unknown-length segments or clusters, encrypted tracks and laced blocks
    remain candidates, not automatically activated.
    """
    count=0
    def children(start,end):
        nonlocal count
        pos=start
        while pos<end:
            count+=1;_require(count<=200000,'WebM element budget')
            tag,pos,_=_ebml_vint(body,pos,end,identifier=True)
            length,pos,unknown=_ebml_vint(body,pos,end)
            _require(not unknown,'WebM unknown element size')
            stop=pos+length;_require(stop<=end,'WebM truncated element')
            yield tag,pos,stop;pos=stop
        _require(pos==end,'WebM element coverage')
    def integer(start,end):
        _require(0<end-start<=8,'WebM unsigned integer');return int.from_bytes(body[start:end],'big')
    top=list(children(0,len(body)))
    _require(len(top)==2 and [x[0] for x in top]==[0x1a45dfa3,0x18538067],'WebM header/segment')
    header=list(children(*top[0][1:]))
    _require(sum(t==0x4282 and body[b:e]==b'webm' for t,b,e in header)==1,'WebM document type')
    segment=list(children(*top[1][1:]));tracks={};blocks=[];info=0;track_sets=0
    codecs={1:{b'V_VP8',b'V_VP9',b'V_AV1'},2:{b'A_OPUS',b'A_VORBIS'}}
    for tag,start,end in segment:
        if tag==0x1549a966:
            info+=1;list(children(start,end))
        elif tag==0x1654ae6b:
            track_sets+=1
            for t,b,e in children(start,end):
                if t!=0xae:continue
                fields={}
                for field,x,y in children(b,e):
                    if field in (0xd7,0x83,0x86):
                        _require(field not in fields,'WebM duplicate track field');fields[field]=(x,y)
                    _require(field!=0x6d80,'WebM encoded/encrypted track')
                _require(set(fields)=={0xd7,0x83,0x86},'WebM track declaration')
                num=integer(*fields[0xd7]);kind=integer(*fields[0x83]);x,y=fields[0x86]
                _require(num>0 and num not in tracks and kind in codecs and body[x:y] in codecs[kind],'WebM track codec');tracks[num]=kind
        elif tag==0x1f43b675:
            timestamp=0;before=len(blocks)
            for t,b,e in children(start,end):
                if t==0xe7:integer(b,e);timestamp+=1
                elif t==0xa3:blocks.append((b,e))
                elif t==0xa0:
                    group=[(x,y) for f,x,y in children(b,e) if f==0xa1]
                    _require(len(group)==1,'WebM block group');blocks.extend(group)
            _require(timestamp==1 and len(blocks)>before,'WebM cluster coverage')
    _require(info==1 and track_sets==1 and bool(tracks) and bool(blocks),'WebM tracks and clusters')
    used=set()
    for start,end in blocks:
        num,pos,unknown=_ebml_vint(body,start,end)
        _require(not unknown and num in tracks and pos+3<end and not body[pos+2]&6,'WebM block or lacing')
        used.add(num)
    _require(used==set(tracks),'WebM track coverage')


def _woff2_sfnt(body):
    """Decode WOFF2 in a bounded isolated subprocess; retain original bytes."""
    _font(body,'.woff2')
    code=("import resource,sys; "
          "resource.setrlimit(resource.RLIMIT_AS,(384*1024**2,384*1024**2)); "
          "resource.setrlimit(resource.RLIMIT_CPU,(8,8)); "
          "resource.setrlimit(resource.RLIMIT_FSIZE,(64*1024**2,64*1024**2)); "
          "from fontTools.ttLib.woff2 import decompress; decompress(sys.argv[1],sys.argv[2])")
    with tempfile.TemporaryDirectory(prefix='font-review-') as td:
        source=Path(td)/'source.woff2';target=Path(td)/'decoded.sfnt';source.write_bytes(body)
        try:
            result=subprocess.run([sys.executable,'-I','-c',code,str(source),str(target)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=12,check=False,env={**os.environ,'OPENBLAS_NUM_THREADS':'1','OMP_NUM_THREADS':'1'})
            _require(result.returncode==0 and r.regular(target) and 0<target.stat().st_size<=64*1024**2,'WOFF2 decode')
            return target.read_bytes()
        except (OSError,subprocess.SubprocessError) as exc:raise ValueError('WOFF2 decode') from exc


def validate_catalog(url,body):
    validate_asset(url,body)
    if suffix(url)=='.webm':_webm_complete(body)


# SVG originals may contain normal paint, layout and font styling. Accept a
# bounded passive CSS subset without interpreting or rewriting the vendor bytes.
SVG_NS='http://www.w3.org/2000/svg'
XHTML_NS='http://www.w3.org/1999/xhtml'
SVG_ELEMENTS=frozenset('svg g defs symbol use switch view title desc metadata path rect circle ellipse line polyline polygon text tspan tref textpath image clippath mask pattern marker lineargradient radialgradient stop filter feblend fecolormatrix fecomponenttransfer fecomposite feconvolvematrix fediffuselighting fedisplacementmap fedistantlight fedropshadow feflood fefunca fefuncb fefuncg fefuncr fegaussianblur feimage femerge femergenode femorphology feoffset fepointlight fespecularlighting fespotlight fetile feturbulence style foreignobject a'.split())
XHTML_ELEMENTS=frozenset('div span p b strong i em u small br sub sup'.split())
CSS_PROPERTIES=frozenset('fill fill-opacity fill-rule stroke stroke-opacity stroke-width stroke-linecap stroke-linejoin stroke-miterlimit stroke-dasharray stroke-dashoffset clip clip-path clip-rule mask filter flood-color flood-opacity lighting-color stop-color stop-opacity color color-interpolation color-interpolation-filters color-rendering shape-rendering text-rendering image-rendering opacity display visibility overflow backdrop-filter -webkit-backdrop-filter vector-effect paint-order pointer-events font font-family font-size font-style font-weight font-variant font-stretch letter-spacing word-spacing text-anchor text-decoration text-align dominant-baseline alignment-baseline baseline-shift writing-mode direction unicode-bidi white-space transform transform-origin transform-box enable-background isolation mix-blend-mode background background-color background-image background-position background-size background-repeat border border-color border-width border-style border-radius border-top border-right border-bottom border-left box-shadow box-sizing width height min-width min-height max-width max-height x y margin margin-top margin-right margin-bottom margin-left padding padding-top padding-right padding-bottom padding-left position top right bottom left inset vertical-align line-height flex flex-direction flex-grow flex-shrink flex-basis align-items align-self justify-content gap stroke-alignment mask-type transform-style font-kerning font-variant-ligatures font-feature-settings text-overflow overflow-wrap line-break text-transform tab-size will-change object-fit object-position -webkit-font-smoothing -moz-osx-font-smoothing'.split())
CSS_FUNCTIONS=frozenset('rgb rgba hsl hsla calc min max clamp matrix matrix3d translate translatex translatey translate3d scale scalex scaley scale3d rotate rotatex rotatey rotatez skew skewx skewy conic-gradient linear-gradient radial-gradient repeating-linear-gradient repeating-radial-gradient circle ellipse polygon inset drop-shadow blur brightness contrast grayscale hue-rotate invert opacity saturate sepia scalez translatez rotate3d hwb oklab oklch lab lch color color-mix'.split())
LOCAL_URL=re.compile(r'''\burl\(\s*(?:"#[A-Za-z0-9_.:-]+"|'#[A-Za-z0-9_.:-]+'|#[A-Za-z0-9_.:-]+)\s*\)''',re.I)
FRAGMENT=re.compile(r'#[A-Za-z0-9_.:-]+')


def _local_svg_urls(value):
    return not re.search(r'\burl\s*\(',LOCAL_URL.sub('',value),re.I)


def _css_text(value):
    _require(len(value)<=65536 and '\\' not in value and not any(ord(c)<32 and c not in '\t\r\n' for c in value),'SVG CSS unsupported syntax')
    value=re.sub(r'/\*.*?\*/','',value,flags=re.S)
    _require('/*' not in value and '*/' not in value and '@' not in value,'SVG CSS unsupported syntax')
    return value


def _svg_declarations(value):
    for declaration in _css_text(value).split(';'):
        if not declaration.strip():continue
        name,sep,raw=declaration.partition(':'); name=name.strip().lower(); raw=raw.strip()
        _require(bool(sep) and name in CSS_PROPERTIES and bool(raw),'SVG CSS unsupported property')
        _require(len(raw)<=4096,'SVG CSS unsupported syntax')
        _require(_local_svg_urls(raw),'SVG external content')
        raw=LOCAL_URL.sub(' localref ',raw)
        raw=re.sub(r'\s*!important\s*$','',raw,flags=re.I)
        # Quoted font names only; no arbitrary strings, escapes, custom properties,
        # schemes, variable indirection, nested rules, or resource-loading functions.
        if name in ('font','font-family'):
            raw=re.sub(r'''(?:"[A-Za-z0-9 _-]+"|'[A-Za-z0-9 _-]+')''',' fontname ',raw)
        _require(bool(raw) and re.fullmatch(r'[A-Za-z0-9_#.,%+*/()\s-]+',raw) is not None,'SVG CSS unsupported syntax')
        _require(all(fn.lower() in CSS_FUNCTIONS for fn in re.findall(r'([A-Za-z_-][A-Za-z0-9_-]*)\s*\(',raw)),'SVG CSS unsupported function')
        level=0
        for ch in raw:
            if ch=='(':level+=1
            elif ch==')':level-=1
            _require(0<=level<=12,'SVG CSS unsupported syntax')
        _require(level==0,'SVG CSS unsupported syntax')


def _svg_stylesheet(value):
    text=_css_text(value); pos=0
    rule=re.compile(r'\s*([^{}]+)\{([^{}]*)\}')
    while pos<len(text):
        if text[pos:].isspace():break
        match=rule.match(text,pos)
        _require(match is not None,'SVG CSS unsupported syntax')
        selector=match[1].strip()
        _require(0<len(selector)<=1024 and re.fullmatch(r'[A-Za-z0-9_.#,:*+>~\s-]+',selector) is not None,'SVG CSS unsupported selector')
        _svg_declarations(match[2]); pos=match.end()


def _numeric_animation(el):
    """Allow bounded local geometry and opacity animation only on the parent element."""
    attrs=el.attrib
    if len(el) or (el.text or '').strip() or len(attrs)>18:return False
    allowed={'attributeName','attributeType','type','dur','begin','repeatCount','fill',
             'from','to','values','keyTimes','keySplines','calcMode','additive'}
    if not attrs.keys()<=allowed or any(len(v)>4096 for v in attrs.values()):return False
    if attrs.get('attributeType','XML')!='XML':return False
    field=attrs.get('attributeName')
    if el.tag.rsplit('}',1)[-1]=='animateTransform':
        if field!='transform' or attrs.get('type') not in ('rotate','translate','scale','skewX','skewY'):return False
    elif 'type' in attrs or field not in {'opacity','fill-opacity','stroke-opacity','stroke-dashoffset','stroke-dasharray',
                                        'stroke-width','r','rx','ry','x','y','cx','cy','width','height'}:return False
    if not (('values' in attrs and 'from' not in attrs and 'to' not in attrs) or
            ('values' not in attrs and {'from','to'}<=attrs.keys())):return False
    if attrs.get('fill','remove') not in ('remove','freeze'):return False
    if attrs.get('calcMode','linear') not in ('linear','spline','discrete','paced'):return False
    if attrs.get('additive','replace') not in ('replace','sum'):return False
    if not re.fullmatch(r'indefinite|[1-9]\d{0,3}',attrs.get('repeatCount','1')):return False
    if field=='stroke-dasharray':
        # Local geometric dashes only. Bound list lengths and avoid expanding
        # mismatched lists during interpolation. Existing timing limits still apply.
        parts=attrs['values'].split(';') if 'values' in attrs else [attrs['from'],attrs['to']]
        if parts and not parts[-1].strip() and 'values' in attrs:parts.pop()
        if not 2<=len(parts)<=128 or attrs.get('additive','replace')!='replace':return False
        count=None
        for part in parts:
            values=re.split(r'\s*,\s*|\s+',part.strip())
            if not 1<=len(values)<=6 or count not in (None,len(values)):return False
            if any(not re.fullmatch(r'(?:[0-9]{1,6}(?:\.[0-9]{1,9})?|\.[0-9]{1,9})%?',v) for v in values):return False
            count=len(values)
    for key in ('dur','begin'):
        m=re.fullmatch(r'(-?(?:[0-9]{1,5}(?:\.[0-9]{1,6})?|\.[0-9]{1,6}))(ms|s)?',attrs.get(key,'0s'))
        if not m or key=='dur' and float(m[1])*(.001 if m[2]=='ms' else 1)<.016:return False
    for name in ('from','to','values','keyTimes','keySplines'):
        if name not in attrs:continue
        frames=attrs[name].strip().rstrip(';').split(';')
        if len(frames)>128:return False
        for frame in frames:
            values=re.split(r'[,\s]+',frame.strip())
            if len(values)>6 or any(not re.fullmatch(r'[+-]?(?:\d{1,6}(?:\.\d{1,9})?|\.\d{1,9})%?',v) for v in values):return False
    return True


def _svg(body):
    root=_xml(body);_require(root.tag in ('svg','{'+SVG_NS+'}svg'),'SVG root')
    # Only static XHTML text/layout is permitted inside foreignObject, not arbitrary HTML.
    stack=[(root,False,0)];seen=0;animations=0
    while stack:
        el,inside,depth=stack.pop();seen+=1
        _require(depth<=128 and seen<=100000,'SVG structure limit')
        ns,tag=el.tag[1:].split('}',1) if el.tag.startswith('{') else ('',el.tag)
        tag=tag.lower()
        if not inside and ns in ('',SVG_NS) and tag in ('animate','animatetransform'):
            animations+=1
            _require(animations<=128 and _numeric_animation(el),'SVG active content: animation')
            continue
        _require(tag!='script','SVG active content: executable element')
        _require(tag not in {'animate','set','animatetransform','animatemotion','animatecolor','discard','mpath'},'SVG active content: animation')
        if inside:
            _require(ns==XHTML_NS and tag in XHTML_ELEMENTS,'SVG foreign object content')
        else:
            _require(ns in ('',SVG_NS) and tag in SVG_ELEMENTS,'SVG unsupported element')
        if tag=='style':
            _require(not len(el) and el.get('type','text/css').lower()=='text/css','SVG CSS unsupported syntax')
            _svg_stylesheet(el.text or '')
        for key,value in el.attrib.items():
            name=key.rsplit('}',1)[-1].lower()
            _require(not name.startswith('on'),'SVG active content: event handler')
            _require(name!='base' and '\\' not in value and (name not in {'href','src'} or FRAGMENT.fullmatch(value) is not None) and _local_svg_urls(value),'SVG external content')
            if inside:
                _require(name in {'id','class','style','title','lang','dir','role'} or name.startswith('aria-'),'SVG foreign object content')
            if name=='style':_svg_declarations(value)
            elif name in CSS_PROPERTIES and name not in {'x','y','width','height','transform'}:
                _require(';' not in value,'SVG CSS unsupported syntax')
                _svg_declarations(name+':'+value)
        stack.extend((child,inside or tag=='foreignobject',depth+1) for child in reversed(list(el)))


def validate_asset(url,body):
    ext=suffix(url);_require(0<len(body)<=VISUAL_LIMIT,'asset size')
    if ext=='.png':validate_png(body)
    elif ext in ('.jpg','.jpeg'):_jpeg(body)
    elif ext=='.svg':_svg(body)
    elif ext in ('.ico','.wav'):
        from recovery import verify_fallback_format
        verify_fallback_format(url,body)
    elif ext=='.mp4':_mp4(body)
    elif ext=='.mp3':_mp3(body)
    elif ext in ('.woff','.woff2','.ttf','.otf'):_font(body,ext)
    elif ext=='.webm':
        # Initial candidate envelope; activation additionally checks finite elements, tracks and blocks.
        _require(body.startswith(b'\x1aE\xdf\xa3') and b'webm' in body[:256] and b'\x18S\x80g' in body[4:4096] and b'\x1fC\xb6u' in body[4:],'WebM envelope')
    elif ext=='.gif':_gif(body)
    elif ext=='.webp':_webp(body)
    else:raise ValueError('unsupported asset format')
    a.validate_static_bytes(url,body)


def validate_candidate(url,body):
    ext=suffix(url)
    if ext in ASSET_MEDIA:validate_asset(url,body);return
    _require(0<len(body)<=VISUAL_LIMIT and ext in TEXT_MEDIA,'candidate format')
    if ext=='.xml':
        root=_xml(body);_require(root.tag.rsplit('}',1)[-1].lower() not in {'html','head','body'},'XML instead of HTML')
    elif ext=='.jws':a.validate_signed_flags(body) # envelope, not cryptographic signature verification
    elif ext in ('.json','.webmanifest'):
        obj=json.loads(body,object_pairs_hook=d.unique_pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
        _require(isinstance(obj,(dict,list)),'JSON shape')
    else:
        text=body.decode('utf-8-sig',errors='strict').lstrip();_require(bool(text) and '\0' not in text,'text content')
        html=bool(re.match(r'<(?:!doctype\s+html|html\b|head\b|body\b)',text,re.I))
        _require(html==(ext=='.html'),'text format')
    a.validate_static_bytes(url,body)

def api_candidate_scope(url):
    # Fixed public discovery/release-note selectors only. The package catalog is
    # already handled by the package-generation transaction. No client selectors.
    return (isinstance(url,str) and url in (a.PUBLIC_SERVICE_DISCOVERY|{a.DISCOVERY_URL}|a.RELEASE_NOTES_URLS)
            and bool(a.api_url(url)) and not a.private_device_url(url))


def validate_api_candidate(url,body):
    if not api_candidate_scope(url):raise ValueError('API candidate scope')
    d.document(body,a.MAX_API);a.validate_api(url,body)


def indexed_candidate_scope(url):
    from recovery import safe_url
    if not safe_url(url) or suffix(url) not in ASSET_MEDIA|TEXT_MEDIA or d.package_allowed(url) or a.managed_manifest(url):return False
    p=urlsplit(url)
    # Exact inventory membership is checked by the review before transport.
    return ((p.netloc==a.APP_HOST and bool(a.package_url(url)) and (url==a.SIGNED_FLAGS_URL or not a.private_device_url(url)))
            or (p.netloc=='app-assets.razer.com' and a.optional_metadata(url)))


def visual_baseline(url,index):
    if not visual_scope(url): raise ValueError('visual scope')
    target=urlsplit(url).path; row=index[target]
    ref={k:row[k] for k in ('bytes','sha256')}; path=a.resource_path(target)
    if row.get('source')!=url or not r.regular(path) or not 0<ref['bytes']<=VISUAL_LIMIT or r.digest_file(path)!=ref: raise ValueError('visual baseline integrity')
    return path,ref


# Separate immutable overlay namespaces. Their originals remain in the ordinary
# indexed resource tree; each namespace has its own activation and fallback.
PUBLIC_PREFIX='public_'
LEAF_PREFIX='leaf_'


def mutable_api(url):
    return api_candidate_scope(url) and url==a.RELEASE_NOTES_API


def unversioned_indexed(url):
    """Exact unversioned public resource, excluding known historical identities."""
    if not indexed_candidate_scope(url):return False
    p=urlsplit(url)
    if p.netloc!=a.APP_HOST or p.query or p.fragment:return False
    if re.search(r'(?:^|[./_-])(?:[a-fA-F0-9]{8,}|v?\d+(?:\.\d+)+)(?:[./_-]|$)',p.path):return False
    if url in a.STATIC_KNOWN or url in a.STATIC_REVISIONS or url in a.OBSERVED_STATIC_HASHES:return False
    rules=a.compatibility.RULES
    if url in rules.get('revisions',{}) or url in rules.get('release_notes',{}) or any(u.partition('?')[0]==url for u in rules.get('pins',{})):return False
    if any(u.partition('?')[0]==url for u in a.ORIGIN_REVISION_ALIASES):return False
    return not any(row[0]==url for key in ('navigation','launcher') for row in rules.get(key,{}).values())


def mutable_leaf(url):
    return unversioned_indexed(url) and suffix(url) in CATALOG_MEDIA|{'.woff','.woff2','.ttf','.otf'}


def indexed_baseline(url,index,*,api=False):
    if not (mutable_api(url) if api else mutable_leaf(url)):raise ValueError('independent resource scope')
    row=index[url];ref={k:row[k] for k in ('bytes','sha256')};path=a.api_path(url) if api else a.package_path(url)
    limit=a.MAX_API if api else VISUAL_LIMIT
    if row.get('source')!=url or not r.regular(path) or not 0<ref['bytes']<=limit or r.digest_file(path)!=ref:raise ValueError('indexed baseline integrity')
    return path,ref


def api_baseline(url,index):return indexed_baseline(url,index,api=True)


def leaf_baseline(url,index):return indexed_baseline(url,index)


def validate_leaf(url,body):
    if not mutable_leaf(url):raise ValueError('mutable leaf scope')
    validate_passive(url,body)


def validate_passive(url,body):
    validate_asset(url,body)
    # Full container checks for independently validated WebM and decoded WOFF2 fonts.
    ext=suffix(url)
    if ext=='.webm':_webm_complete(body);return
    if ext=='.woff2':
        body=_woff2_sfnt(body);ext='.otf' if body.startswith(b'OTTO') else '.ttf';_font(body,ext)
    if ext not in {'.woff','.ttf','.otf'}:return
    def check(tag,raw,expected):
        if tag==b'head':
            _require(len(raw)>=54,'font head table');raw=raw[:8]+b'\0'*4+raw[12:]
        raw+=b'\0'*((-len(raw))%4)
        _require(sum(x[0] for x in struct.iter_unpack('>I',raw))&0xffffffff==expected,'font table checksum')
    if ext=='.woff':
        count=int.from_bytes(body[12:14],'big')
        for pos in range(44,44+20*count,20):
            tag,off,comp,raw,checksum=struct.unpack_from('>4sIIII',body,pos);data=body[off:off+comp]
            if comp<raw:data=zlib.decompress(data)
            check(tag,data,checksum)
    else:
        count=int.from_bytes(body[4:6],'big')
        for pos in range(12,12+16*count,16):
            tag,checksum,off,size=struct.unpack_from('>4sIII',body,pos);check(tag,body[off:off+size],checksum)


def load_independent(gid,root,kind,index_path,baseline_for,validate,index_name,limit):
    if gid is None:return {}
    if not isinstance(gid,str) or not d.HEX.fullmatch(gid):raise ValueError('overlay generation ID')
    p=root/(kind+'_generations')/(gid+'.json')
    if p.parent.is_symlink():raise ValueError('overlay generation directory')
    gen,raw=read(p)
    if d.sha(raw)!=gid or gen.get('schema')!=1 or gen.get('mode')!=kind+'_overlay':raise ValueError('overlay generation integrity')
    index=r.read_json(index_path,32*1024**2);entries={}
    for row in gen['entries']:
        url=row['url']
        if url in entries:raise ValueError('overlay duplicate')
        _,base=baseline_for(url,index)
        if base!=row['baseline']:raise ValueError('overlay baseline changed')
        for key in ('baseline','previous_object','object'):
            _require(type(row[key].get('bytes')) is int and 0<row[key]['bytes']<=limit,'overlay object size')
            path=verified_object(root,row[key])
        validate(url,path.read_bytes())
        entries[url]=(path,{**row['object'],'source':url,'status':200,'content_type':'application/json' if kind=='public' else asset_mime(url)},index_name)
    return entries


def load_visual(gid,root=REFRESH):
    return load_independent(gid,root,'visual',a.INDEX,visual_baseline,validate_catalog,'visual_integrity.json',VISUAL_LIMIT)


def load_public(gid,root=REFRESH):
    return load_independent(gid,root,'public',a.API_INDEX,api_baseline,validate_api_candidate,'api_integrity.json',a.MAX_API)


def load_leaf(gid,root=REFRESH):
    return load_independent(gid,root,'leaf',a.PACKAGE_INDEX,leaf_baseline,validate_leaf,'package_integrity.json',VISUAL_LIMIT)


# Bounded resource generations: explicit passive manifests and recognized
# Workbox cache sets. Literal dependency closure is not runtime certification.
BUNDLE_PREFIX='bundle_'
BUNDLE_ROWS=128
BUNDLE_MEMBERS=64
BUNDLE_BYTES=32*1024**2
BUNDLE_MANIFEST_LIMIT=256*1024
BUNDLE_TOTAL_BYTES=256*1024**2
BUNDLE_TOTAL_MEMBERS=256


def bundle_scope(url):
    return unversioned_indexed(url) and suffix(url) in {'.json','.webmanifest'} and urlsplit(url).netloc==a.APP_HOST and url not in a.SHARED_REVISIONS and url not in a.HISTORICAL_RESOURCE_HASHES


def bundle_baseline(url,index):
    if not (bundle_scope(url) or workbox_scope(url)):raise ValueError('bundle manifest scope')
    row=index[url];ref={k:row[k] for k in ('bytes','sha256')};path=a.package_path(url)
    if row.get('source')!=url or not r.regular(path) or not 0<ref['bytes']<=BUNDLE_MANIFEST_LIMIT or r.digest_file(path)!=ref:raise ValueError('bundle baseline integrity')
    return path,ref


def haptic_version(url):
    directory=a.HAPTIC_INDEX.rsplit('/',1)[0]+'/'
    m=re.fullmatch(re.escape(directory)+r'hapticFolders-v([0-9]{1,10}(?:\.[0-9]{1,10}){0,5})\.zip',url)
    return tuple(map(int,m[1].split('.'))) if m else ()


def check_haptic_change(previous,declared,body=None):
    if body is not None:
        def metadata(raw):
            return {k:v for k,v in d.document(raw,BUNDLE_MANIFEST_LIMIT).items()
                    if k not in {'file','sha256','size','bytes','version'}}
        if metadata(previous)!=metadata(body):raise ValueError('unrecognized haptic metadata change')
    old=bundle_declarations(a.HAPTIC_INDEX,previous)
    before,after=next(iter(old)),next(iter(declared))
    if haptic_version(after)<=haptic_version(before) and (before!=after or old[before]['sha256']!=declared[after]['sha256']):
        raise ValueError('haptic version conflict')


def validate_haptic(body):
    import io,zipfile,stat,zlib
    if not 0<len(body)<=BUNDLE_BYTES or not body.startswith(b'PK\x03\x04'):raise ValueError('haptic archive')
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            entries=z.infolist()
            if len(entries)>4096 or not 0<sum(m.file_size for m in entries)<=128*1024**2:raise ValueError('haptic archive limit')
            names=set()
            for m in entries:
                name=m.orig_filename.replace('\\','/').rstrip('/').casefold()
                if not name or '\0' in name or ':' in name or name in names or any(p.rstrip(' ') in {'','.','..'} for p in name.split('/')) or m.flag_bits&1 or stat.S_IFMT(m.external_attr>>16) not in (0,stat.S_IFREG,stat.S_IFDIR) or m.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
                    raise ValueError('unsafe haptic member')
                names.add(name)
            if z.testzip() is not None:raise ValueError('haptic member integrity')
    except (zipfile.BadZipFile,RuntimeError,EOFError,zlib.error) as exc:
        raise ValueError('haptic archive invalid') from exc


def bundle_declarations(url,body):
    import graph_discovery as g
    if not bundle_scope(url):raise ValueError('bundle manifest scope')
    obj=d.document(body,BUNDLE_MANIFEST_LIMIT)
    validate_candidate(url,body)
    if url==a.HAPTIC_INDEX:
        if not isinstance(obj,dict) or not isinstance(obj.get('file'),str):raise ValueError('haptic schema')
        target=url.rsplit('/',1)[0]+'/'+obj['file']
        sha=obj.get('sha256');size=obj.get('size',obj.get('bytes'))
        if 'size' in obj and 'bytes' in obj and obj['size']!=obj['bytes']:raise ValueError('haptic size conflict')
        if 'version' in obj and not (type(obj['version']) is int and obj['version']>=0 or
                                     isinstance(obj['version'],str) and re.fullmatch(r'[a-zA-Z0-9._+-]{1,80}',obj['version'])):
            raise ValueError('haptic version')
        if not haptic_version(target) or not isinstance(sha,str) or not d.HEX.fullmatch(sha.lower()):raise ValueError('haptic declaration')
        if size is not None and (type(size) is not int or not 0<size<=BUNDLE_BYTES):raise ValueError('haptic size')
        return {target:{'bytes':size,'sha256':sha.lower()}}
    if not isinstance(obj,dict) or not set(obj)<={'resources','version'} or not isinstance(obj.get('resources'),list) or not 0<len(obj['resources'])<=BUNDLE_MEMBERS or ('version' in obj and not d.safe_version(obj['version'])):raise ValueError('not a data-only resource manifest')
    rows={};directory=url.rsplit('/',1)[0]+'/';total=0
    for item in obj['resources']:
        if not isinstance(item,dict) or set(item)!={'url','size','sha256'}:raise ValueError('bundle declaration schema')
        target=g.resolve(url,item['url'],set())
        if not target or not target.startswith(directory) or not indexed_candidate_scope(target) or suffix(target) not in ASSET_MEDIA:raise ValueError('bundle dependency scope')
        # Newly published members use versioned names and cannot shadow the
        # mutable leaf overlay. A name alone is never proof of integrity.
        if not re.search(r'(?:^|[._-])[a-fA-F0-9]{8,}(?:[._-]|$)',Path(urlsplit(target).path).name):raise ValueError('bundle dependency not revision named')
        size=item['size'];sha=item['sha256']
        if type(size) is not int or not 0<size<=VISUAL_LIMIT or not isinstance(sha,str) or not d.HEX.fullmatch(sha) or target in rows:raise ValueError('bundle dependency digest')
        total+=size
        if total>BUNDLE_BYTES:raise ValueError('bundle dependency size limit')
        rows[target]={'bytes':size,'sha256':sha}
    return rows


def bundle_dependency_check(url,ref,index,path):
    from recovery import ROOT as recovery_root,record_path,read_record
    # No conflicting exact index, recovery object, or historical declaration.
    row=index.get(url);local=None
    if row is not None:
        local=a.package_path(url)
        if row.get('source')!=url or {k:row[k] for k in ('bytes','sha256')}!=ref or not r.regular(local) or r.digest_file(local)!=ref:raise ValueError('bundle dependency baseline conflict')
    elif url in a.STATIC_KNOWN or url in a.STATIC_REVISIONS or url in a.OBSERVED_STATIC_HASHES or url in a.HISTORICAL_RESOURCE_HASHES or url in a.SHARED_REVISIONS or url in a.compatibility.RULES.get('revisions',{}) or any(u.partition('?')[0]==url for u in a.ORIGIN_REVISION_ALIASES) or any(u.partition('?')[0]==url for u in a.compatibility.RULES.get('pins',{})) or any(row[0]==url for key in ('navigation','launcher') for row in a.compatibility.RULES.get(key,{}).values()):raise ValueError('bundle dependency historical pin')
    record=record_path(recovery_root,url)
    if record.exists() or record.is_symlink():
        item=read_record(recovery_root,url)
        if item is None or {k:item[1][k] for k in ('bytes','sha256')}!=ref or r.digest_file(item[0])!=ref:raise ValueError('bundle dependency recovery conflict')
        if local is None:local=item[0]
    if url in a.STATIC_KNOWN and a.STATIC_KNOWN[url][0]!=ref['sha256']:raise ValueError('bundle dependency historical pin')
    if path is not None:
        if haptic_version(url):validate_haptic(path.read_bytes())
        else:validate_passive(url,path.read_bytes())
    return local



def workbox_scope(url):
    return unversioned_indexed(url) and url not in a.HISTORICAL_RESOURCE_HASHES and url not in a.SHARED_REVISIONS and urlsplit(url).path.endswith(('/service-worker.js','/sw.js'))


def workbox_import(url,body):
    """Only a single literal, same-directory precache import may change."""
    import graph_discovery as g
    if not workbox_scope(url) or len(body)>BUNDLE_MANIFEST_LIMIT:raise ValueError('worker scope')
    validate_candidate(url,body)
    text=body.decode('utf-8-sig');directory=url.rsplit('/',1)[0]+'/'
    imports=[ref for ref,kind,*_ in g.extract(url,body) if kind=='js_worker_import_literal']
    matches=[ref for ref in imports if re.fullmatch(r'(?:.*/)?precache-manifest\.[a-fA-F0-9]{8,128}\.js',ref)]
    if len(matches)!=1 or text.count(matches[0])!=1:raise ValueError('worker precache import')
    target=g.resolve(url,matches[0],set())
    if not target or target.rsplit('/',1)[0]+'/'!=directory or not indexed_candidate_scope(target):raise ValueError('worker manifest scope')
    other=[]
    for ref in imports:
        if ref==matches[0]:continue
        u=g.resolve(url,ref,set())
        if not u or not u.startswith(directory) or not indexed_candidate_scope(u):raise ValueError('worker import scope')
        other.append(u)
    return target,text.replace(matches[0],'<precache>',1),other


def workbox_declarations(worker,manifest,body):
    """Parse the Workbox 4 generated data assignment, never evaluate JavaScript."""
    import graph_discovery as g
    if len(body)>BUNDLE_MANIFEST_LIMIT:raise ValueError('precache size')
    text=body.decode('utf-8-sig')
    m=re.fullmatch(r'\s*self\.__precacheManifest\s*=\s*\(self\.__precacheManifest\s*\|\|\s*\[\]\)\.concat\(\s*(\[.*\])\s*\)\s*;?\s*',text,re.S)
    if not m:raise ValueError('precache declaration syntax')
    rows=json.loads(m[1],object_pairs_hook=d.unique_pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite precache JSON')))
    if not isinstance(rows,list) or not 0<len(rows)<=BUNDLE_MEMBERS:raise ValueError('precache declaration count')
    directory=worker.rsplit('/',1)[0]+'/';out={}
    for item in rows:
        if not isinstance(item,dict) or not {'url','revision'}<=set(item) or not set(item)<={'url','revision','sha256','size'}:raise ValueError('precache schema')
        target=g.resolve(manifest,item['url'],set());rev=item['revision'];sha=item.get('sha256');size=item.get('size')
        if not target or not target.startswith(directory) or target in (worker,manifest) or not indexed_candidate_scope(target) or target in out:raise ValueError('precache member scope')
        if not isinstance(rev,str) or not re.fullmatch(r'[a-fA-F0-9]{32}',rev) or sha is not None and (not isinstance(sha,str) or not d.HEX.fullmatch(sha)) or size is not None and (type(size)is not int or not 0<size<=VISUAL_LIMIT):raise ValueError('precache member digest')
        if suffix(target) not in ASSET_MEDIA.keys()|{'.html','.js','.mjs','.css','.json','.webmanifest'}:raise ValueError('precache member type')
        out[target]={'md5':rev.lower(),'sha256':sha,'bytes':size}
    if not any(suffix(u)=='.html' for u in out):raise ValueError('precache entrypoint missing')
    return out


def workbox_mutable(url,index):
    return url in index and unversioned_indexed(url) and url not in a.HISTORICAL_RESOURCE_HASHES and url not in a.SHARED_REVISIONS and suffix(url) in {'.html','.json','.webmanifest'}


def workbox_member(url,ref,index,path,*,mutable=False):
    if ref['bytes']>VISUAL_LIMIT or mutable_leaf(url):raise ValueError('precache independent overlay conflict')
    if mutable and workbox_mutable(url,index):
        row=index[url];base={k:row[k] for k in ('bytes','sha256')};local=a.package_path(url)
        if row.get('source')!=url or not r.regular(local) or r.digest_file(local)!=base:raise ValueError('precache baseline integrity')
        from recovery import ROOT as recovery_root,record_path
        record=record_path(recovery_root,url)
        if record.exists() or record.is_symlink():raise ValueError('precache recovery conflict')
    else:
        if url not in index and not re.search(r'(?:^|[._-])[a-fA-F0-9]{8,}(?:[._-]|$)',Path(urlsplit(url).path).name):raise ValueError('precache member not revision named')
        bundle_dependency_check(url,ref,index,None)
    body=path.read_bytes()
    if suffix(url) in ASSET_MEDIA:validate_passive(url,body)
    else:validate_candidate(url,body)
    return body


def workbox_group(worker,original,body,manifest_ref,dependencies,index,root):
    """Verify the complete declared cache set and its literal local graph."""
    import graph_discovery as g
    target,template,imports=workbox_import(worker,body)
    old_target,old_template,old_imports=workbox_import(worker,original)
    old_row=index[old_target];old_path=a.package_path(old_target)
    if old_row.get('source')!=old_target or not r.regular(old_path) or not 0<old_row['bytes']<=BUNDLE_MANIFEST_LIMIT or r.digest_file(old_path)!={k:old_row[k] for k in ('bytes','sha256')}:raise ValueError('worker original manifest integrity')
    old_declared=workbox_declarations(worker,old_target,old_path.read_bytes())
    if template!=old_template or imports!=old_imports:raise ValueError('worker runtime changed')
    manifest=verified_object(root,manifest_ref);raw=workbox_member(target,manifest_ref,index,manifest)
    declared=workbox_declarations(worker,target,raw)
    if set(dependencies)!=set(declared)|set(imports) or target in dependencies:raise ValueError('precache dependency coverage')
    if sum(ref['bytes'] for ref in dependencies.values())+manifest_ref['bytes']>BUNDLE_BYTES:raise ValueError('precache size budget')
    bodies={};entries={target:(manifest,manifest_ref)}
    for u,ref in dependencies.items():
        obj=verified_object(root,ref);payload=workbox_member(u,ref,index,obj,mutable=u in declared and u not in imports)
        if u in declared:
            row=declared[u]
            original_ref={k:index[u][k] for k in ('bytes','sha256')} if u in index else None
            if suffix(u) in TEXT_MEDIA and ref!=original_ref and row['sha256'] is None:raise ValueError('precache changed code requires SHA256')
            if (row['sha256'] is not None and row['sha256']!=ref['sha256']) or (row['bytes'] is not None and row['bytes']!=ref['bytes']) or hashlib.md5(payload,usedforsecurity=False).hexdigest()!=row['md5']:raise ValueError('precache digest mismatch')
        if u in imports and u not in index:raise ValueError('worker runtime import not indexed')
        bodies[u]=payload;entries[u]=(obj,ref)
    for u,payload in bodies.items():
        if not g.text_url(u) or u in imports:continue
        for literal,_,rev,size,sha in g.extract(u,payload):
            resolved=g.resolve(u,literal,set(index)|set(entries))
            if resolved==worker:continue
            if resolved not in bodies:raise ValueError('precache literal dependency missing')
            dep=dependencies[resolved]
            if (size is not None and size!=dep['bytes']) or (sha is not None and sha!=dep['sha256']) or (rev is not None and (len(rev)!=32 or hashlib.md5(bodies[resolved],usedforsecurity=False).hexdigest()!=rev.lower())):raise ValueError('precache literal dependency conflict')
    return entries,declared,old_declared

def load_bundle(gid,root=REFRESH):
    if gid is None:return {}
    if not isinstance(gid,str) or not d.HEX.fullmatch(gid):raise ValueError('bundle generation ID')
    p=root/'bundle_generations'/(gid+'.json')
    if p.parent.is_symlink():raise ValueError('bundle generation directory')
    gen,raw=read(p)
    if d.sha(raw)!=gid or gen.get('schema')!=1 or gen.get('mode')!='bundle_overlay' or not isinstance(gen.get('entries'),list) or not 0<len(gen['entries'])<=BUNDLE_ROWS:raise ValueError('bundle generation integrity')
    index=r.read_json(a.PACKAGE_INDEX,32*1024**2);entries={};last={};members={};owners={};total=0
    for row in gen['entries']:
        url=row['url'];baseline_path,base=bundle_baseline(url,index)
        if not workbox_scope(url):bundle_declarations(url,baseline_path.read_bytes())
        if row['baseline']!=base or row['previous_object']!=last.get(url,base):raise ValueError('bundle history chain')
        verified_object(root,base);verified_object(root,row['previous_object']);path=verified_object(root,row['object'])
        if row['object']['bytes']>BUNDLE_MANIFEST_LIMIT:raise ValueError('bundle manifest size')
        if workbox_scope(url):
            if url in members:raise ValueError('worker overlaps bundle member')
            group,declared,old_declared=workbox_group(url,baseline_path.read_bytes(),path.read_bytes(),row['manifest'],row['dependencies'],index,root)
            # Keep exact, verified baseline cache revisions when mutable entrypoints change.
            for u,old in old_declared.items():
                if u not in declared or not workbox_mutable(u,index):continue
                alias=u+'?__WB_REVISION__='+old['md5']
                if alias in index or alias in a.ORIGIN_REVISION_ALIASES or alias in a.compatibility.RULES.get('pins',{}):continue
                local=a.package_path(u);rec=index[u];ref={k:rec[k] for k in ('bytes','sha256')}
                if rec.get('source')!=u or not 0<ref['bytes']<=VISUAL_LIMIT or not r.regular(local) or r.digest_file(local)!=ref:raise ValueError('precache baseline alias integrity')
                if old['bytes'] is not None and old['bytes']!=ref['bytes'] or old['sha256'] is not None and old['sha256']!=ref['sha256'] or hashlib.md5(local.read_bytes(),usedforsecurity=False).hexdigest()!=old['md5']:continue
                if alias in entries and entries[alias][1]['sha256']!=ref['sha256']:raise ValueError('precache baseline alias collision')
                entries[alias]=(local,{**ref,'source':alias,'status':200,'content_type':asset_mime(u)},'package_integrity.json')
            for u,(obj,ref) in group.items():
                if u in last:raise ValueError('precache member overlaps bundle root')
                if u in owners and owners[u]!=url and (members[u]!=ref or workbox_mutable(u,index)):raise ValueError('bundle member owner conflict')
                if u in members and members[u]!=ref and not workbox_mutable(u,index):raise ValueError('bundle dependency revision conflict')
                if u not in members or members[u]!=ref:total+=ref['bytes']
                owners[u]=url;members[u]=ref
                rec={**ref,'source':u,'status':200,'content_type':asset_mime(u)}
                entries[u]=(obj,rec,'package_integrity.json')
                if u in declared:
                    alias=u+'?__WB_REVISION__='+declared[u]['md5']
                    if alias in index or alias in a.ORIGIN_REVISION_ALIASES or alias in a.compatibility.RULES.get('pins',{}):
                        # Existing exact historical routes remain governed by their original evidence.
                        if workbox_mutable(u,index):raise ValueError('precache historical alias conflict')
                    elif alias not in entries:entries[alias]=(obj,{**rec,'source':alias},'package_integrity.json')
                    elif entries[alias][1]['sha256']!=ref['sha256']:raise ValueError('precache revision collision')
            if len(members)>BUNDLE_TOTAL_MEMBERS or len(entries)>BUNDLE_TOTAL_MEMBERS*3+BUNDLE_ROWS or total>BUNDLE_TOTAL_BYTES:raise ValueError('bundle cumulative limit')
            last[url]=row['object'];entries[url]=(path,{**row['object'],'source':url,'status':200,'content_type':asset_mime(url)},'package_integrity.json')
            continue
        if url in members:raise ValueError('manifest overlaps bundle member')
        declared=bundle_declarations(url,path.read_bytes())
        if url==a.HAPTIC_INDEX:
            check_haptic_change(verified_object(root,row['previous_object']).read_bytes(),declared,path.read_bytes())
            target=next(iter(declared))
            size=row['dependencies'][target]['bytes']
            if type(size) is not int or not 0<size<=BUNDLE_BYTES:raise ValueError('haptic size')
            if declared[target]['bytes'] is None:declared[target]['bytes']=size
        if row['dependencies']!=declared:raise ValueError('bundle dependency coverage')
        for u,ref in declared.items():
            if u in last:raise ValueError('bundle member overlaps bundle root')
            if u in members:
                if members[u]!=ref:raise ValueError('bundle dependency revision conflict')
                continue
            total+=ref['bytes']
            if len(members)>=BUNDLE_TOTAL_MEMBERS or total>BUNDLE_TOTAL_BYTES:raise ValueError('bundle cumulative limit')
            obj=verified_object(root,ref);bundle_dependency_check(u,ref,index,obj);members[u]=ref;owners[u]=url
            entries[u]=(obj,{**ref,'source':u,'status':200,'content_type':asset_mime(u)},'package_integrity.json')
        last[url]=row['object'];entries[url]=(path,{**row['object'],'source':url,'status':200,'content_type':asset_mime(url)},'package_integrity.json')
    return entries


VISUAL_LOADER=Loader(prefix=VISUAL_PREFIX,loader=load_visual)
PUBLIC_LOADER=Loader(prefix=PUBLIC_PREFIX,loader=load_public)
LEAF_LOADER=Loader(prefix=LEAF_PREFIX,loader=load_leaf)
BUNDLE_LOADER=Loader(prefix=BUNDLE_PREFIX,loader=load_bundle)


def loaders():
    return LOADER,VISUAL_LOADER,PUBLIC_LOADER,LEAF_LOADER,BUNDLE_LOADER
