"""Join numbered, unmodified raw 7z parts and recover only one ISO member."""
import ctypes as C
import hashlib
import json
import re
import struct
import sys
import tempfile
import zlib
from pathlib import Path

def need(x, s):
    if not x:
        raise ValueError(s)

def reconstruct(iso, parts):
    need(parts and 2 <= len(parts) <= 9,"unexpected number of parts")
    base=parts[0].name[:-3]
    need(all(p.name == base+f'{i:03d}' and p.is_file() and not p.is_symlink()
             for i,p in enumerate(parts,1)), "parts not consecutive or mixed set")
    need(base.endswith('.iso.7z.') and not iso.exists(),"not an ISO set or output exists")
    with tempfile.TemporaryDirectory(dir=iso.parent) as d:
        joined=Path(d)/'archive.7z'; out=Path(d)/'image.iso'
        stats=[]
        with joined.open('xb') as o:
            for f in parts:
                with f.open('rb') as p:
                    h=hashlib.sha256(); n=0
                    while b:=p.read(1024**2):
                        h.update(b); n+=len(b); o.write(b)
                    stats.append(dict(name=f.name,bytes=n,sha256=h.hexdigest()))
        with joined.open('rb') as f:
            head=f.read(32)
            need(len(head)==32 and head[:6]==b"7z\xbc\xaf'\x1c","bad 7z signature")
            s_crc, off, size, n_crc=struct.unpack_from('<IQQI',head,8)
            need(zlib.crc32(head[12:])==s_crc,"bad 7z start header CRC")
            need(32+off+size==joined.stat().st_size and 0<size<=2**20,"truncated or excess numbered volumes")
            f.seek(32+off)
            need(zlib.crc32(f.read(size))==n_crc,"bad 7z next header CRC")
        l=C.CDLL('libarchive.so.13')
        I,P,S,Z=C.c_int,C.c_void_p,C.c_char_p,C.c_size_t
        def bind(name,rt,*args):
            fn=getattr(l,name);fn.restype=rt;fn.argtypes=args
            return fn
        a=bind('archive_read_new',P)()
        free=bind('archive_read_free',I,P)
        try:
            need(bind('archive_read_support_format_7zip',I,P)(a)==0,"7z reader unavailable")
            need(bind('archive_read_open_filename',I,P,S,Z)(a,str(joined).encode(),65536)==0,"cannot read archive")
            header=bind('archive_read_next_header',I,P,C.POINTER(P)); e=P()
            need(header(a,C.byref(e))==0,"archive header")
            name=bind('archive_entry_pathname',S,P)(e).decode('utf-8')
            need(bind('archive_entry_filetype',I,P)(e)==0o100000 and re.fullmatch(r'[^/\\]+\.iso',name,re.I),"bad ISO member")
            size=bind('archive_entry_size',C.c_int64,P)(e)
            need(36*1024<size<=800*1024**2 and size%2048==0,"invalid archive member size")
            read=bind('archive_read_data',C.c_ssize_t,P,P,Z); buf=C.create_string_buffer(2**20)
            n=0;h=hashlib.sha256()
            with out.open('xb') as o:
                while (m:=read(a,buf,len(buf)))>0:
                    w=buf.raw[:m];h.update(w);n+=m
                    need(n<=size,"expanded bytes exceed declared size")
                    o.write(w)
            need(m==0 and n==size and header(a,C.byref(e))==1,"archive data or extra member")
            result=dict(parts=stats, member=name,image_bytes=n,sha256=h.hexdigest(),archive_headers_crc=True)
        finally:
            code=free(a)
        need(code==0,"archive reader failed on close")
        with out.open('rb') as f:
            f.seek(16*2048+1);need(f.read(5)==b'CD001',"not an ISO9660 image")
        out.replace(iso)
    return result

if __name__=='__main__':
    print(json.dumps(reconstruct(Path(sys.argv[1]),[Path(x) for x in sys.argv[2:]]),indent=2,ensure_ascii=False,sort_keys=True))
