"""WinZip AES-256 via system libarchive (no passwords in subprocess arguments)."""
import ctypes as C
import ctypes.util
import os
import zipfile
from pathlib import Path

lib=C.CDLL(ctypes.util.find_library('archive') or 'libarchive.so.13')
P=C.c_void_p; S=C.c_char_p; I=C.c_int; Z=C.c_size_t; L=C.c_ssize_t

def bind(name,restype,*args):
    f=getattr(lib,name);f.restype=restype;f.argtypes=args;return f

wn=bind('archive_write_new',P)
wf=bind('archive_write_set_format_zip',I,P)
wo=bind('archive_write_set_format_option',I,P,S,S,S)
wp=bind('archive_write_set_passphrase',I,P,S)
wopen=bind('archive_write_open_filename',I,P,S)
wh=bind('archive_write_header',I,P,P)
wd=bind('archive_write_data',L,P,P,Z)
wc=bind('archive_write_close',I,P)
wfree=bind('archive_write_free',I,P)
en=bind('archive_entry_new',P)
ef=bind('archive_entry_free',None,P)
epath=bind('archive_entry_set_pathname',None,P,S)
etype=bind('archive_entry_set_filetype',None,P,I)
eperm=bind('archive_entry_set_perm',None,P,I)
esize=bind('archive_entry_set_size',None,P,C.c_int64)
rn=bind('archive_read_new',P)
rf=bind('archive_read_support_format_zip',I,P)
rp=bind('archive_read_add_passphrase',I,P,S)
ropen=bind('archive_read_open_filename',I,P,S,Z)
rh=bind('archive_read_next_header',I,P,C.POINTER(P))
rd=bind('archive_read_data',L,P,P,Z)
rfree=bind('archive_read_free',I,P)
rpath=bind('archive_entry_pathname',S,P)


def check(code):
    if code!=0: raise OSError('AES archive operation failed')

def create(path,files,password):
    """Caller uses private staging directory. No plaintext temporary files."""
    if not isinstance(password,str) or not password or '\x00' in password:raise ValueError('nonempty archive password required')
    a=wn()
    if not a:raise OSError('archive allocation failed')
    try:
        check(wf(a));check(wo(a,b'zip',b'encryption',b'aes256'));check(wp(a,password.encode('utf-8')))
        check(wopen(a,os.fsencode(path)))
        for name,body in files.items():
            e=en()
            if not e:raise OSError('archive entry allocation failed')
            try:
                epath(e,name.encode('ascii'));etype(e,0o100000);eperm(e,0o600);esize(e,len(body));check(wh(a,e))
                if body and wd(a,body,len(body))!=len(body):raise OSError('archive write incomplete')
            finally:ef(e)
        check(wc(a))
    finally:wfree(a)
    Path(path).chmod(0o600)
    verify(path,files,password)

def verify(path,files,password):
    if not isinstance(password,str) or not password or '\x00' in password:raise ValueError('nonempty archive password required')
    with zipfile.ZipFile(path) as z:
        if len(z.infolist())!=len(files) or set(z.namelist())!=set(files):raise OSError('archive members differ')
        for e in z.infolist():
            extra=e.extra; aes=False
            while len(extra)>=4:
                typ=int.from_bytes(extra[:2],'little');n=int.from_bytes(extra[2:4],'little');v=extra[4:4+n];extra=extra[4+n:]
                if typ==0x9901 and len(v)==7 and v[2:4]==b'AE' and v[4]==3:aes=True
            if not (aes and e.flag_bits&1 and e.compress_type==99):raise OSError('archive is not AES-256')
    a=rn()
    if not a:raise OSError('archive allocation failed')
    try:
        check(rf(a));check(rp(a,password.encode('utf-8')));check(ropen(a,os.fsencode(path),65536))
        seen=set();e=P();buf=C.create_string_buffer(65536)
        while True:
            status=rh(a,C.byref(e))
            if status==1:break
            check(status);name=rpath(e).decode('ascii')
            if name in seen or name not in files:raise OSError('archive member mismatch')
            seen.add(name);original=files[name];pos=0
            while True:
                n=rd(a,buf,len(buf))
                if n<0:raise OSError('archive authentication/decryption failed')
                if n==0:break
                if buf.raw[:n]!=original[pos:pos+n]:raise OSError('archive payload mismatch')
                pos+=n
            if pos!=len(original):raise OSError('archive payload truncated')
        if seen!=set(files):raise OSError('archive incomplete')
    finally:rfree(a)
