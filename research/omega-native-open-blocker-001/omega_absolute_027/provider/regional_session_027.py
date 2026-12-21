"""Read original and authored offline data; never creates an OEM session or navigation medium."""
import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import sys
import tempfile
from types import MappingProxyType

CHUNK=1<<20
MAX_INDEX=16<<20
MAX_KEYS=100000
H=re.compile('[0-9a-f]{64}')
K=re.compile('[A-Za-z0-9][A-Za-z0-9._-]{0,95}')
PINS={'catalog_provider':'5f167664d3d97fc68cbd8a1aa4b588120590e3ff8dd54de84ba2b0d10e7e625a',
      'edition_session_026':'9e38c9bf866b8c5100c82dff7e8a815cb2c28fb7e61218d7920d066eae7d1654'}
def check(x,msg):
    if not x: raise ValueError(msg)
def token(s): return type(s) is str and K.fullmatch(s)
def is_sha(s): return type(s) is str and H.fullmatch(s)
def sha(b): return hashlib.sha256(b).hexdigest()
def enc(x): return (json.dumps(x,separators=(',',':'),sort_keys=True,ensure_ascii=False)+'\n').encode()
def mod(base):
    root=Path(base).resolve()/'research/omega-native-open-blocker-001/omega_absolute_026'
    for name,sub in [('catalog_provider','provider'),('edition_session_026','completion/provider')]:
        p=root/sub/(name+'.py')
        check(sha(p.read_bytes())==PINS[name], 'wrong baseline: '+name)
        if name not in sys.modules:
            sys.path.insert(0,str(p.parent))
            try: importlib.import_module(name)
            finally: sys.path.remove(str(p.parent))
        check(sha(Path(sys.modules[name].__file__).read_bytes())==PINS[name],'foreign provider module')
    return sys.modules['catalog_provider'],sys.modules['edition_session_026']

def pack(base,dest,profile,geometry_sha256,layout,members):
    """Verify source component pins while streaming; make an immutable authored LAB generation.
    members={key: (regular_file, expected_size, expected_sha256)} from qualified producer manifests.
    Publisher must validate producer lineage before calling; a hash is not provenance.
    """
    mod(base)
    check(token(profile) and token(layout) and is_sha(geometry_sha256),'invalid cohort identity')
    check(type(members) is dict and 0<len(members)<=MAX_KEYS and all(token(k) for k in members),'invalid member map')
    dest=Path(dest)
    if dest.exists(): raise FileExistsError(dest)
    tmp=Path(tempfile.mkdtemp(prefix='.o27-private-',dir=dest.parent))
    try:
        entries=[]; offset=0; hpack=hashlib.sha256()
        with (tmp/'DATA.PACK').open('xb') as out:
            for key in sorted(members):
                p,n,pin=members[key]
                check(type(n) is int and 0<=n<2**63 and is_sha(pin),'invalid size/digest for '+key)
                fd=os.open(p,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
                with os.fdopen(fd,'rb') as f:
                    st=os.fstat(fd)
                    check(stat.S_ISREG(st.st_mode) and st.st_size==n,'type/length mismatch for '+key)
                    h=hashlib.sha256(); total=0
                    while chunk:=f.read(CHUNK):
                        total+=len(chunk); check(total<=n,'growing member '+key)
                        out.write(chunk); h.update(chunk); hpack.update(chunk)
                    check(total==n and h.hexdigest()==pin,'source pin mismatch for '+key)
                entries.append([key,offset,n,pin]);offset+=n
            out.flush(); os.fsync(out.fileno())
        index=enc({'schema':'ncdr.027.physical-extents/1','profile':profile,'geometry_sha256':geometry_sha256,'layout':layout,'entries':entries})
        check(len(index)<=MAX_INDEX,'extent metadata too large')
        (tmp/'INDEX.JSON').write_bytes(index)
        files=[{'key':k,'path':k,'size':n,'sha256':h} for k,n,h in
               [('DATA.PACK',offset,hpack.hexdigest()),('INDEX.JSON',len(index),sha(index))]]
        meta=enc({'schema':'ncdr.offline-edition/1','kind':'authored-lab','edition':'O27-'+sha(index)[:32],'files':files})
        (tmp/'OFFLINE-EDITION.json').write_bytes(meta)
        if dest.exists(): raise FileExistsError(dest)
        tmp.rename(dest)
        return sha(meta)
    finally:
        if tmp.exists(): shutil.rmtree(tmp)

@dataclass(frozen=True)
class SliceBinding:
    edition_pin:str
    key:str
    offset:int
    size:int
    sha256:str

class Slice(io.RawIOBase):
    """Logical member; owns an independent EditionSession region and position."""
    def __init__(self,region,binding):
        super().__init__()
        self._region,self.binding=region,binding
        region.seek(binding.offset)
    def tell(self): return self._region.tell()-self.binding.offset
    def seek(self,n,whence=0):
        check(type(n) is int and whence in (0,1,2),'invalid member seek')
        offset=(0,self.tell(),self.binding.size)[whence]+n
        check(0<=offset<=self.binding.size,'seek outside member')
        self._region.seek(self.binding.offset+offset);return offset
    def readable(self): return not self.closed
    def seekable(self): return not self.closed
    def read(self,size=-1):
        # A large read(n) on RawIOBase may short-read; consumers of binary page directories
        # need complete requested local bytes. Never read beyond the current member.
        check(type(size) is int,'integer size required')
        left=self.binding.size-self.tell()
        n=left if size<0 else min(size,left)
        if n<=CHUNK:return self._region.read(n)
        result=bytearray(n); dst=memoryview(result); off=0
        while off<n:
            got=self._region.readinto(dst[off:off+min(CHUNK,n-off)])
            check(got>0,'truncated session snapshot');off+=got
        return bytes(result)
    def readinto(self,b):
        v=memoryview(b).cast('B')
        if v.readonly: raise TypeError('writable buffer required')
        n=min(len(v),CHUNK,self.binding.size-self.tell())
        return self._region.readinto(v[:n])
    def close(self):
        if not self.closed:
            try:self._region.close()
            finally:super().close()

class Bundle:
    """017/025 catalog -> 026 EditionSession -> 027 independently seekable lab extents."""
    def __init__(self,base,root,pin):
        cp,es=mod(base); self.pin=pin
        self._stack=ExitStack(); root=Path(root)
        try:
            cat=self._stack.enter_context(cp.Catalog.directory(root,root/'OFFLINE-EDITION.json',pin))
            check(cat._source.kind=='authored-lab' and set(cat._source.files)=={'INDEX.JSON','DATA.PACK'},'wrong bundle members')
            self._s=self._stack.enter_context(es.EditionSession())
            self._g=self._s.replace(cat,[cat.bind(k) for k in ('INDEX.JSON','DATA.PACK')])
            with self._s.open('INDEX.JSON',self._g) as f:
                check(0<f.length<=MAX_INDEX,'bad index length')
                index=json.loads(f.read(),object_pairs_hook=cp.old.unique_obj)
            check(set(index)=={'schema','profile','layout','geometry_sha256','entries'} and index['schema']=='ncdr.027.physical-extents/1','bad index schema')
            self.profile,self.layout,self.geometry_sha256=(index[k] for k in ('profile','layout','geometry_sha256'))
            check(token(self.profile) and token(self.layout) and is_sha(self.geometry_sha256),'bad cohort')
            entries=index['entries']; check(type(entries) is list and 0<len(entries)<=MAX_KEYS,'bad member count')
            mapping={}; prev=''; end=0
            for row in entries:
                check(type(row) is list and len(row)==4,'bad extent row')
                k,off,n,h=row
                check(token(k) and k>prev and type(n) is type(off) is int and n>=0 and off==end and is_sha(h),'bad key, gap, overlap or digest')
                mapping[k]=SliceBinding(pin,k,off,n,h);prev=k;end+=n
            check(end==cat.bind('DATA.PACK').size,'extent coverage mismatch')
            self._members=MappingProxyType(mapping)
        except BaseException:self._stack.close();raise
    def keys(self): return tuple(self._members)
    def bind(self,key):
        if key not in self._members:raise FileNotFoundError(key)
        return self._members[key]
    def stat(self,key):
        b=self.bind(key)
        return {'key':b.key,'offset':b.offset,'size':b.size,'sha256':b.sha256}
    def open(self,key):
        b=key if isinstance(key,SliceBinding) else self.bind(key)
        check(b==self.bind(b.key),'foreign edition binding')
        return Slice(self._s.open('DATA.PACK',self._g),b)
    def close(self):self._stack.close()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()

class Original:
    """Same open(key)/stat(key) API for selected members on the pinned authorized offline original."""
    def __init__(self,base,licensed_image,keys):
        cp,es=mod(base);self.stack=ExitStack()
        try:
            self.cat=self.stack.enter_context(cp.Catalog.benelux(licensed_image))
            self.s=self.stack.enter_context(es.EditionSession())
            self._keys=tuple(keys)
            self.gen=self.s.replace(self.cat,[self.cat.bind(k) for k in self._keys]); self.pin=self.cat.pin
        except BaseException:self.stack.close();raise
    def keys(self):return self._keys
    def stat(self,key):
        if key not in self._keys:raise FileNotFoundError(key)
        b=self.cat.bind(key);return {'key':key,'size':b.size,'sha256':b.sha256}
    def open(self,key):return self.s.open(key,self.gen)
    def __enter__(self):return self
    def __exit__(self,*args):self.stack.close()

def scan(s,chunk=65537):
    check(type(chunk) is int and 0<chunk<=CHUNK,'invalid scan block')
    rows=[]
    for key in s.keys():
        info=s.stat(key);h=hashlib.sha256();n=0
        with s.open(key) as f,s.open(key) as twin:
            while b:=f.read(chunk):
                check(twin.read(len(b))==b,'reopen differs: '+key)
                h.update(b);n+=len(b)
            check(n==info['size'] and h.hexdigest()==info['sha256'] and twin.read(1)==b'','metadata/EOF differs')
        rows.append({'key':key,'sha256':h.hexdigest(),'size':n})
    return {'scope':'LAB_OFFLINE','edition_pin':s.pin,'members':rows,'bytes':sum(r['size'] for r in rows)}

def read_s5(handle,physical_slot):
    """Decode raw O27 detached S5 (<HHI), no permissions or native-use interpretation."""
    check(type(physical_slot) is int and physical_slot>=0,'invalid physical slot')
    handle.seek(physical_slot*8);b=handle.read(8)
    check(len(b)==8,'incomplete physical S5')
    return struct.unpack('<HHI',b)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base',type=Path);p.add_argument('root',type=Path);p.add_argument('pin');p.add_argument('command',choices=['scan','list','s5'])
    p.add_argument('--slot',type=int);p.add_argument('--key',default='MP0.S5')
    a=p.parse_args()
    with Bundle(a.base,a.root,a.pin) as s:
        if a.command=='scan':r=scan(s)
        elif a.command=='list':r=[s.stat(k) for k in s.keys()]
        else:
            with s.open(a.key) as f:r=read_s5(f,a.slot)
        print(json.dumps(r,sort_keys=True))
if __name__=='__main__':
    main()
