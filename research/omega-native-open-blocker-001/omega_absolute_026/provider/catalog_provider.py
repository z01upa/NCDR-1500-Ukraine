"""OMEGA 026. Read-only, edition-bound, host-side catalogs. Not a CDFS mount."""
import argparse
import hashlib
import io
import importlib.util
import json
import os
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

def check(ok, why):
    if not ok:
        raise ValueError(why)

def dep(path, pin, name):
    check(hashlib.sha256(path.read_bytes()).hexdigest() == pin, 'baseline module pin mismatch: '+name)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

DEFAULT = Path(__file__).resolve().parents[2] / 'omega_absolute_025/provider'
BASE = Path(os.environ.get('NCDR_PROVIDER_BASE', str(DEFAULT))).resolve()
old = dep(BASE/'offline_provider.py','a61ad82c2378716eb6b3a8939a410fef78465253aaa02dbdd475e5c762ecd5d2','provider025')
MANIFEST_PIN = '6204fc603153f40e7f8d45c52ee90cca84dedf065fbb26bcbe7425a582ad5152'
ISO_PIN = '0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd'
ISO_SIZE = 281085952
def reader_pair():
    base = BASE.parents[1]
    return (dep(base/'omega_absolute_017/provider/provider_sources_017.py','6e8e077f41cb66bab576262031198b43c71558183791c915a6ab9ff113357c30','catalog017'),
            dep(base/'omega_absolute_015/integration/source_handoff_015.py','38d83562c716b6b0ab809cdaa96fdbe21aea43a71ca786bc8eceaa11b6bb6d52','extents015'))

@dataclass(frozen=True)
class Binding:
    edition_pin: str
    origin: str
    key: str
    size: int
    sha256: str

class Region(io.RawIOBase):
    """Seekable read-only slice. Owns a descriptor so the creating handle can close."""
    def __init__(self, fd, start, length, binding):
        super().__init__()
        self._fd, self.start, self.length, self.binding = os.dup(fd), start, length, binding
        self._pos=0
    def readable(self): return not self.closed
    def seekable(self): return not self.closed
    def tell(self):
        if self.closed: raise ValueError('closed region')
        return self._pos
    def seek(self, offset, whence=os.SEEK_SET):
        self.tell()
        check(type(offset) is int and whence in (os.SEEK_SET, os.SEEK_CUR, os.SEEK_END),'invalid region seek')
        target=offset+(0 if whence==os.SEEK_SET else self._pos if whence==os.SEEK_CUR else self.length)
        check(0<=target<=self.length,'seek outside region')
        self._pos=target
        return target
    def readinto(self, b):
        self.tell()
        dst=memoryview(b).cast('B')
        if dst.readonly: raise TypeError('writable destination required')
        n=min(len(dst),old.CHUNK,self.length-self._pos)
        data=os.pread(self._fd,n,self.start+self._pos)
        check(len(data)==n,'short immutable region')
        dst[:n]=data
        self._pos+=n
        return n
    def close(self):
        if not self.closed:
            try: os.close(self._fd)
            finally: super().close()

class Handle:
    """A verified private snapshot; strict scatter/gather reads do not move the public cursor."""
    def __init__(self, resource, binding):
        self._r, self.binding = resource, binding
    @property
    def size(self): return self._r.size
    def tell(self): return self._r.tell()
    def seek(self, offset): return self._r.seek(offset)
    def read(self, count): return self._r.read(count)
    def close(self): return self._r.close()
    def region(self, offset, length):
        check(type(offset) is type(length) is int and 0<=offset<=self.size and 0<=length<=self.size-offset,
              'region outside resource')
        return Region(self._r._fp.fileno(),offset,length,self.binding)
    def windows(self, spans):
        check(isinstance(spans,(tuple,list)) and len(spans)<=4096, 'invalid window batch')
        total = 0
        for span in spans:
            check(isinstance(span,(tuple,list)) and len(span)==2,'invalid span')
            offset, count = span
            check(type(offset) is type(count) is int and 0<=offset<=self.size and
                  0<=count<=min(old.MAX_READ,self.size-offset), 'window outside resource')
            total += count
        check(total<=old.MAX_READ, 'excessive aggregate read')
        pos = self.tell()
        try:
            chunks=[]
            for offset, count in spans:
                self.seek(offset); chunk=self.read(count)
                check(len(chunk)==count,'short logical window')
                chunks.append(chunk)
            return tuple(chunks)
        finally:
            self.seek(pos)
    def __enter__(self): return self
    def __exit__(self,*exc): self.close()

def stateguard(fd):
    s=os.fstat(fd)
    return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns

class Catalog:
    """Use .directory or .benelux; .listdir names only manifest-scoped entries actually present."""
    @classmethod
    def directory(cls, root, manifest, pin):
        cat=cls()
        cat._fd=None
        cat._source=old.Provider(root, manifest, pin)
        cat._locations={k:v[0] for k,v in cat._source.files.items()}
        cat.origin='host-directory'
        return cat

    @classmethod
    def benelux(cls, iso, manifest=None):
        path=Path(iso)
        cat=cls()
        cat.origin='licensed-offline-iso:'+ISO_PIN
        cat._fd=None
        cat._source=old.Provider(path.parent, manifest or BASE/'BENELUX-CD7184-DB.json',MANIFEST_PIN)
        try:
            cat._fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            check(stat.S_ISREG(os.fstat(cat._fd).st_mode),'expected a regular image file')
            cat._state=stateguard(cat._fd)
            check(cat._state[2]==ISO_SIZE,'wrong image size')
            inv,reader=reader_pair()
            with os.fdopen(os.dup(cat._fd),'rb') as src:
                check(hashlib.file_digest(src,'sha256').hexdigest()==ISO_PIN,'wrong image edition')
                cat._ext,cat.namespace_lbas=inv.tree_inventory(reader,src)
            check(set(cat._ext)==set(cat._source.files) and
                  all(cat._ext[k][1]==v[1] for k,v in cat._source.files.items()),'catalog/manifest disagreement')
            cat._locations={k:'DB/'+k for k in cat._ext}
            cat._live()
            return cat
        except BaseException:
            cat.close()
            raise

    @property
    def edition(self): return self._source.edition
    @property
    def pin(self): return self._source.pin
    def _live(self):
        check(self._source._root is not None,'catalog closed')
        if self._fd is not None: check(stateguard(self._fd)==self._state,'source changed')
    def listdir(self, path=''):
        self._live()
        parts=old.relative(path) if path else []
        prefix=('/'.join(parts)+'/') if parts else ''
        entries={}
        for key,loc in self._locations.items():
            if not loc.startswith(prefix): continue
            name,sep,_=loc[len(prefix):].partition('/')
            ent=({'name':name,'type':'directory'} if sep else
                 {'name':name,'type':'file','key':key,'size':self._source.files[key][1]})
            check(name not in entries or ent==entries[name],'file/directory conflict')
            entries[name]=ent
        if not entries: raise FileNotFoundError('directory absent from catalog')
        if self._fd is None:
            fd=os.dup(self._source._root)
            try:
                for part in parts:
                    other=os.open(part,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
                    os.close(fd);fd=other
                seen=set()
                with os.scandir(fd) as physical:
                    for e in physical:
                        ent=entries.get(e.name)
                        if ent is None: continue
                        s=e.stat(follow_symlinks=False)
                        if ent['type']=='directory':check(stat.S_ISDIR(s.st_mode),'expected directory')
                        else:check(stat.S_ISREG(s.st_mode) and s.st_size==ent['size'],'expected regular member of declared size')
                        seen.add(e.name)
                check(seen==set(entries),'missing declared directory member')
            finally: os.close(fd)
        return [entries[n] for n in sorted(entries)]
    def bind(self,key):
        self._live()
        if key not in self._source.files:raise FileNotFoundError('key absent from edition')
        _,size,sha=self._source.files[key]
        return Binding(self.pin,self.origin,key,size,sha)
    def open(self, binding):
        self._live()
        check(isinstance(binding,Binding) and binding==self.bind(binding.key),'foreign edition or binding')
        if self._fd is None:
            return Handle(self._source.open(binding.key),binding)
        start=self._ext[binding.key][0]*2048
        fp=tempfile.TemporaryFile('w+b')
        try:
            pos=0;digest=hashlib.sha256()
            while pos<binding.size:
                b=os.pread(self._fd,min(old.CHUNK,binding.size-pos),start+pos)
                check(b,'short original member')
                digest.update(b);fp.write(b);pos+=len(b)
            self._live()
            check(digest.hexdigest()==binding.sha256,'original member digest mismatch')
            fp.seek(0)
            return Handle(old.Resource(fp,pos),binding)
        except BaseException:
            fp.close()
            raise
    def close(self):
        if self._fd is not None:
            os.close(self._fd);self._fd=None
        self._source.close()
    def __enter__(self): return self
    def __exit__(self,*exc): self.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('command',choices=['list','windows'])
    grp=p.add_mutually_exclusive_group(required=True);grp.add_argument('--directory');grp.add_argument('--benelux-image')
    p.add_argument('--manifest');p.add_argument('--pin');p.add_argument('--path',default='')
    p.add_argument('--key');p.add_argument('--span',action='append',default=[],metavar='START:COUNT')
    a=p.parse_args()
    try:
        if a.directory:
            check(a.manifest and a.pin,'directory requires manifest and pin')
            c=Catalog.directory(a.directory,a.manifest,a.pin)
        else:
            check(not a.pin or a.pin==MANIFEST_PIN,'wrong edition manifest pin')
            c=Catalog.benelux(a.benelux_image,a.manifest)
        with c:
            result={'scope':'HOST_ONLY','edition':c.edition,'manifest_sha256':c.pin,'origin':c.origin}
            if a.command=='list':
                check(a.key is None and not a.span,'use --path to enumerate catalog')
                result['entries']=c.listdir(a.path)
            else:
                check(a.key and a.span and not a.path,'windows requires key and span(s)')
                spans=[tuple(map(int,s.split(':'))) for s in a.span]
                with c.open(c.bind(a.key)) as h:
                    result['member_sha256']=h.binding.sha256
                    result['windows']=[{'offset':o,'bytes':n,'sha256':hashlib.sha256(b).hexdigest()} for (o,n),b in zip(spans,h.windows(spans))]
            print(json.dumps(result,sort_keys=True))
    except (TypeError,ValueError,OSError,KeyError) as e:
        print('offline catalog refused: '+str(e),file=sys.stderr);return 2
    return 0

if __name__=='__main__':sys.exit(main())
