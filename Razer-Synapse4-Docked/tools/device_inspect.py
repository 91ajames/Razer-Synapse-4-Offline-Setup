"""Static package inspection in a time- and memory-limited child. No extraction to disk."""
import json
import os
import struct
import subprocess
import sys


def examine(stream, record):
    if record['kind'] in ('quarantine','unresolved'):
        return {'format':'Protected','listing':'Hash review only'}
    if record['kind']=='manifest':
        return {'format':'Manifest','listing':'Hash matched'}
    stream.seek(0)
    try:
        fd=stream.fileno()
        command=[sys.executable,'-ISB',os.path.abspath(__file__),str(fd)]
        run=subprocess.run(command,stdin=subprocess.DEVNULL,pass_fds=(fd,),stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL,timeout=12,env={'LC_ALL':'C.UTF-8'},cwd='/')
        if not run.returncode:
            return json.loads(run.stdout)
    except (ValueError,subprocess.SubprocessError,OSError):
        pass
    return {'format':'Unavailable','listing':'Inspection unavailable or limit reached'}


def pe(stream):
    """Read the PE machine type and certificate directory. No publisher trust claim."""
    result={'format':'PE','signature':'Not verified'}
    stream.seek(60)
    offset=struct.unpack('<I',stream.read(4))[0]
    total=os.fstat(stream.fileno()).st_size
    if not 64<=offset<=total-26:
        raise ValueError('PE offset')
    stream.seek(offset)
    header=stream.read(24)
    if header[:4]!=b'PE\0\0':
        raise ValueError('PE header')
    machine=struct.unpack_from('<H',header,4)[0]
    result['machine']={0x14c:'x86',0x8664:'x64',0xaa64:'ARM64',0x1c4:'ARM'}.get(machine,'unknown')
    optional=stream.read(min(struct.unpack_from('<H',header,20)[0],512))
    start={0x10b:96,0x20b:112}.get(struct.unpack_from('<H',optional)[0])
    if start and len(optional)>=start+40 and struct.unpack_from('<I',optional,start-4)[0]>=5:
        pos,size=struct.unpack_from('<II',optional,start+32)
        if pos>=offset+24 and size>=8 and pos+size<=total:
            result['signature']='Certificate table present, publisher unverified'
        elif pos==size==0:
            result['signature']='No embedded certificate table, catalog signature unknown'
    return result


def list_members(stream):
    """Read headers using system libarchive without creating archive entries on disk."""
    import ctypes as c
    from collections import Counter
    from pathlib import PurePosixPath
    lib=c.CDLL('libarchive.so.13')
    ptr=c.c_void_p
    def fn(name,restype,*args):
        f=getattr(lib,'archive_'+name)
        f.argtypes=args
        f.restype=restype
        return f
    reader=fn('read_new',ptr)()
    if not reader:
        raise ValueError('No archive reader')
    release=fn('read_free',c.c_int,ptr)
    try:
        for fmt in ('zip','cab','7zip'):
            fn('read_support_format_'+fmt,c.c_int,ptr)(reader)
        os.lseek(stream.fileno(),0,0)
        if fn('read_open_fd',c.c_int,ptr,c.c_int,c.c_size_t)(reader,stream.fileno(),65536)!=0:
            return {'listing':'No readable ZIP, MSIX, CAB or 7-Zip directory'}
        entry=ptr()
        advance=fn('read_next_header',c.c_int,ptr,c.POINTER(ptr))
        name_of=fn('entry_pathname',c.c_char_p,ptr)
        skip=fn('read_data_skip',c.c_int,ptr)
        counts=Counter()
        members=[]
        state='Partial directory'
        for _ in range(8192):
            status=advance(reader,c.byref(entry))
            if status==1:
                state='Directory listed'
                break
            if status!=0:
                break
            raw=name_of(entry)
            if not raw or len(raw)>4096:
                break
            path=PurePosixPath(raw.decode('utf-8','replace').replace('\\','/'))
            ext=path.suffix.lower()
            if ext in ('.inf','.cat','.sys','.dll','.exe','.zip','.cab','.msi','.msix','.json','.7z'):
                counts[ext]+=1
                if len(members)<256 and not path.is_absolute() and '..' not in path.parts and ':' not in str(path) and str(path).isprintable():
                    members.append(str(path)[:240])
            else:
                counts['other']+=1
            if skip(reader)<0:
                break
        return {'listing':state,'entry_types':dict(counts),'selected_members':members,
                'selection_limited':sum(v for k,v in counts.items() if k!='other')>len(members)}
    finally:
        release(reader)


def _child(fd):
    import resource
    if os.geteuid()==0:
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_CPU,(6,6))
    resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(0,0))
    with os.fdopen(fd,'rb',buffering=0) as f:
        prefix=f.read(8)
        info={'format':'Other binary'}
        if prefix.startswith(b'MZ'):
            try:
                info=pe(f)
            except (struct.error,ValueError):
                info={'format':'Invalid PE header'}
        elif prefix.startswith(b'PK'):
            info={'format':'ZIP / MSIX'}
        elif prefix.startswith(b'MSCF'):
            info={'format':'CAB'}
        elif prefix.startswith(b'7z'):
            info={'format':'7-Zip'}
        try:
            info.update(list_members(f))
        except (ValueError,OSError,AttributeError):
            info['listing']='Archive reader unavailable'
        print(json.dumps(info))


if __name__=='__main__':
    _child(int(sys.argv[1]))
