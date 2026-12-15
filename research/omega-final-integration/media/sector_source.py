"""Read-only, single data track adapter for ODYSSEY; no extraction or media writing."""
import argparse, hashlib, json, os, stat, struct
from pathlib import Path

SYNC = b'\0' + b'\xff'*10 + b'\0'
WIDTH = {'MODE1/2352':2352, 'MODE2/2352':2352, 'MODE1/2048':2048}

class Track:
    def __init__(self, f, mode, index01=0):
        self.f, self.mode, self.width = f, mode, WIDTH[mode]
        n, trailing = divmod(f.seek(0, 2), self.width)
        if trailing or not 0 <= index01 < n:
            raise ValueError('partial frame or invalid INDEX 01')
        self.start = index01
        self.size = (n-index01)*2048
        self.pos = 0

    def seek(self, pos):
        if not 0 <= pos <= self.size:
            raise ValueError('seek outside data track')
        self.pos = pos
        return pos

    def frame(self, n):
        self.f.seek((n+self.start)*self.width)
        b = self.f.read(self.width)
        if len(b)!=self.width:
            raise EOFError('short sector')
        if self.width == 2048:
            return b
        if b[:12]!=SYNC or b[15]!=int(self.mode[4]):
            raise ValueError(f'bad sync or mode at LBA {n}')
        if b[15]==1:
            return b[16:2064]
        if b[16:20]!=b[20:24] or b[18]&32:
            raise ValueError(f'not XA Form 1 at LBA {n}')
        return b[24:2072]

    def read(self, length):
        if not 0 <= length <= 8*1024*1024:
            raise ValueError('unsupported read size')
        end = min(self.pos+length, self.size)
        out = bytearray()
        while self.pos < end:
            n, off = divmod(self.pos,2048)
            count = min(end-self.pos,2048-off)
            out.extend(self.frame(n)[off:off+count])
            self.pos += count
        return bytes(out)

def inspect(path, mode, index01):
    import primary_tree as tree
    from optical_paths import crosscheck
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as raw:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size>1280*1024**2:
            raise ValueError('expected regular single-track CD capture')
        stream = Track(raw,mode,index01)
        result = tree.enumerate_primary(stream,stream.size)
        pvd = tree.read_at(stream,2048*next(d['lba'] for d in result['descriptors'] if d['type']==1),2048)
        size = tree.dual(pvd,132,4)
        if not 0 < size <= 8000*264:
            raise ValueError('unsupported table size')
        tables = {}
        for key,lba in zip(('L','L2','M','M2'), struct.unpack_from('<II',pvd,140)+struct.unpack_from('>II',pvd,148)):
            if lba:
                tables[key] = tree.read_at(stream,lba*2048,size)
        result['path_topology'] = crosscheck(tables,result['nodes'])
        raw.seek(0)
        digest = hashlib.file_digest(raw,'sha256').hexdigest()
        after = os.fstat(fd)
        if any(getattr(before,k)!=getattr(after,k) for k in ('st_size','st_mtime_ns','st_ctime_ns')):
            raise ValueError('capture changed during inventory')
        return dict(mode=mode,index01=index01,sha256=digest,inventory=result,release='NO_GO',
                    physical_compatibility='UNVERIFIED',ecc_edc='NOT_CHECKED')

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('capture',type=Path)
    p.add_argument('--mode',choices=WIDTH,required=True)
    p.add_argument('--index01',type=int,required=True,help='file-relative INDEX 01 in frames')
    a = p.parse_args()
    print(json.dumps(inspect(a.capture,a.mode,a.index01),indent=2))
