import ctypes as c,sys,hashlib
from pathlib import Path,PurePosixPath
lib=c.CDLL('libarchive.so.13')
P=c.c_void_p; I=c.c_int; S=c.c_char_p; Z=c.c_size_t
def bind(n,res,*args):
    f=getattr(lib,n); f.restype=res; f.argtypes=args;return f
new=bind('archive_read_new',P)
support=bind('archive_read_support_format_iso9660',I,P)
openf=bind('archive_read_open_filename',I,P,S,Z)
nextf=bind('archive_read_next_header',I,P,c.POINTER(P))
pathf=bind('archive_entry_pathname',S,P)
typef=bind('archive_entry_filetype',I,P)
sizef=bind('archive_entry_size',c.c_int64,P)
read=bind('archive_read_data',c.c_ssize_t,P,P,Z)
free=bind('archive_read_free',I,P)
a=new(); assert support(a)==0 and openf(a,sys.argv[1].encode(),65536)==0
target=Path(sys.argv[2]);target.mkdir(mode=0o700)
e=P(); seen=set(); buf=c.create_string_buffer(65536)
while True:
    ret=nextf(a,c.byref(e))
    if ret==1: break
    assert ret==0,ret
    p=PurePosixPath(pathf(e).decode('ascii'))
    assert not p.is_absolute() and '..' not in p.parts and p not in seen
    seen.add(p)
    t=typef(e)
    if t==0o40000: continue
    assert t==0o100000
    f=target.joinpath(*p.parts)
    f.parent.mkdir(parents=True,exist_ok=True)
    h=hashlib.sha256();n=0
    with f.open('xb') as out:
        while (m:=read(a,buf,len(buf)))>0:
            chunk=buf.raw[:m];h.update(chunk);n+=m;out.write(chunk)
        assert m==0 and n==sizef(e)
    print(f'{p}\t{n}\t{h.hexdigest()}')
assert free(a)==0
