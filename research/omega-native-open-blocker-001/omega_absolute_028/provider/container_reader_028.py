"""Independent random-access structural readback for the historical H26 authored, inert straight-only LAB family.
No writer, full-image buffer, route permissions, original identity check, installable image or OEM call.
"""
from collections import Counter
from dataclasses import dataclass
import hashlib
import io
import struct
import zlib

def need(x, msg):
    if not x: raise ValueError(msg)

def number(x):
    return type(x) is int

def require_read(f, size):
    data=f.read(size)
    need(len(data)==size,'truncated extent')
    return data

def decode(raw, size):
    if len(raw)==size: return raw
    try:
        d=zlib.decompressobj()
        out=d.decompress(raw,size+1)
    except zlib.error as e:
        raise ValueError('invalid compressed block') from e
    need(d.eof and not d.unused_data and not d.unconsumed_tail and len(out)==size,
         'wrong logical length or nonexclusive compressed stream')
    return out

@dataclass(frozen=True)
class Row:
    bounds:tuple
    offset:int
    logical:int
    stored:int

def split_page(raw):
    h=struct.unpack_from('<23H',raw)
    offsets=h[:22:2]+(len(raw),)
    counts=h[1:22:2]
    need(offsets[0]==46 and all(a<=b for a,b in zip(offsets,offsets[1:]))
         and h[22]==offsets[11]-offsets[10],'invalid section directory')
    # This reader handles the straight H26 subset, not arbitrary populated S8/S10.
    for k in (1,3,6,8,9,10):
        need(counts[k]==0 and offsets[k]==offsets[k+1],f'unsupported S{k}')
    for k,width in ((4,10),(5,14),(7,7)):
        need(offsets[k+1]-offsets[k]==width*counts[k],f'S{k} length')
    need(counts[0]==counts[4]>0 and 0<counts[5]<=4096,'unsupported slot counts')
    return offsets,counts

def coords(data, n, local):
    offset=0; result=[]
    while offset<len(data):
        need(offset+10<=len(data),'coordinate run header truncated')
        more,x,y=struct.unpack_from('<Hii',data,offset);offset+=10
        need(more+1<=n-len(result) and 4*more<=len(data)-offset,'coordinate run exceeds section')
        result.append((x,y))
        for _ in range(more):
            dx,dy=struct.unpack_from('<Hh' if local else '<hh',data,offset);offset+=4
            x+=dx; y+=dy; result.append((x,y))
    need(len(result)==n and (not local or all(a[0]<=b[0] for a,b in zip(result,result[1:]))),
         'coordinate cardinality/order')
    return result

def validate(raw, bbox, rd_count):
    starts,counts=split_page(raw)
    def field(k):return raw[starts[k]:starts[k+1]]
    local=coords(field(0),counts[0],True); remote=coords(field(2),counts[2],False)
    need(len(set(remote))==len(remote),'duplicate remote coordinates')
    xs,ys=zip(*local)
    need((min(xs),min(ys),max(xs),max(ys))==bbox,'catalog box disagrees with S0')
    incidence=set(); heads=set(); i=0
    while i<counts[4]:
        at=starts[4]+10*i; prefix,side=raw[at:at+2]; n=prefix&15
        need(1<=n<=7,'unsupported H26 degree')
        width=1+int(n>4); heads.add(i)
        if width==2:
            need(i+1<len(local) and local[i]==local[i+1] and prefix==n and raw[at+2:at+4]==b'\0\0','S4 continuation')
            p=at+4
        else:
            need(side==0,'S4 reserved byte'); side=prefix>>4;p=at+2
        refs=struct.unpack_from('<'+'H'*n,raw,p)
        need(side>>n==0 and len(set(refs))==n and max(refs)<counts[5] and
             not any(raw[p+2*n:at+10*width]),'S4 incidence key or padding')
        for k,e in enumerate(refs): incidence.add((i,e,(side>>k)&1))
        i+=width
    touched=set()
    for idx,(flags,a,b,l) in enumerate(struct.iter_unpack('<H4xHHI',field(5))):
        need(not(flags&0x8000) and flags&0x3000!=0x3000,'not a strict straight side pair')
        for s,t in enumerate((a,b)):
            if flags & (4096<<s):
                need(t<len(remote),'S5 external slot'); touched.add(t)
            else:
                need(t in heads and (t,idx,s) in incidence,'S5 local slot or S4 reciprocity')
                incidence.remove((t,idx,s))
    need(not incidence and touched==set(range(len(remote))),'orphan S4 or S2')
    old=-1
    for e,tag,rd in struct.iter_unpack('<HBI',field(7)):
        need(old<e<counts[5] and tag==0 and rd<rd_count,'S7 order/physical owner/RD domain')
        old=e
    return counts

class Reader:
    """open_fresh returns an independently positioned read-only file. Use Provider for SHA-pinned admission."""
    def __init__(self,open_fresh,size,*,rd_count):
        self._open=open_fresh;self.size=size;self.rd_count=rd_count
        need(number(size) and size>=114 and number(rd_count) and 0<rd_count<=2**32,'invalid file or RD domain')
        with self._open() as f:
            f.seek(0,2);need(f.tell()==size and f.read(1)==b'','MP0 size/EOF');f.seek(0)
            h=require_read(f,114)
            need(h[:86]==b'(*$SIEMENS&^)NO_GO'.ljust(86,b'\0'),'not historical held author family')
            count,payload,*t=struct.unpack_from('<II4iHH',h,86);bounds=tuple(t[:4])
            start=114+28*count
            need(1<=count<=65535 and t[4]==0 and t[5]==count and start<size and
                 payload in (0,size-start),'header counts or extent')
            self.rows=[]
            for _ in range(count):
                w,s,e,n,o,l,c=struct.unpack('<4iIHH',require_read(f,24))
                need(w<=e and s<=n and 46<=l and 0<c<=l and start<=o<=size-c,'invalid catalog row')
                self.rows.append(Row((w,s,e,n),o,l,c))
            need(not any(require_read(f,count*4)),'unsupported auxiliary directory')
            self.rows=tuple(self.rows)
        cur=start
        for r in sorted(self.rows,key=lambda r:r.offset):
            need(r.offset==cur,'physical extent overlaps or gaps');cur+=r.stored
        need(cur==size,'unowned trailing bytes')
        need(bounds==tuple(fn(r.bounds[i] for r in self.rows) for i,fn in enumerate((min,min,max,max))),
             'root bounds do not match child boxes')
        self.payload_start=start;self.bounds=bounds
    def _row(self,i):
        need(number(i) and 0<=i<len(self.rows),'invalid parcel ordinal');return self.rows[i]
    def page(self,i):
        r=self._row(i)
        with self._open() as f:
            f.seek(r.offset);raw=decode(require_read(f,r.stored),r.logical)
        validate(raw,r.bounds,self.rd_count)
        return raw
    def section(self,i,k):
        need(number(k) and 0<=k<11,'invalid section')
        raw=self.page(i);offsets,_=split_page(raw);return raw[offsets[k]:offsets[k+1]]
    def records(self,i,k):
        """S5 (flags, uninterpreted detail[4], a, b, length) or S7 (local S5, tag, RD)."""
        need(k in (5,7),'unknown fixed record')
        return struct.iter_unpack('<H4sHHI' if k==5 else '<HBI',self.section(i,k))
    def audit(self):
        totals=[0]*11; h=hashlib.sha256(); semantic=hashlib.sha256(b"o28:ordered-XY-and-opaque-sections:v1\0")
        for i,r in enumerate(self.rows):
            raw=self.page(i); off,counts=split_page(raw)
            semantic.update(struct.pack('<I4i11H',i,*r.bounds,*counts))
            for k in range(11):
                body=raw[off[k]:off[k+1]]
                if k in (0,2):
                    body=b''.join(struct.pack('<2i',x,y) for x,y in coords(body,counts[k],k==0))
                semantic.update(struct.pack('<I',len(body)));semantic.update(body)
            h.update(struct.pack('<IH',i,len(raw)));h.update(raw)
            for k in range(11): totals[k]+=counts[k]
        return dict(pages=len(self.rows),file_bytes=self.size,logical_page_bytes=sum(r.logical for r in self.rows),
                    stored_page_bytes=self.size-self.payload_start,compressed_pages=sum(r.stored<r.logical for r in self.rows),
                    section_counts=totals,ordinal_page_sha256=h.hexdigest(),max_single_page_bytes=max(r.logical for r in self.rows),
                    normalized_sections_sha256=semantic.hexdigest(),rd_domain_checked=self.rd_count,scope='H26_AUTHORED_STRAIGHT_ONLY',native_accepted=False)

class ZipLogical(io.RawIOBase):
    """Seekable ZIP1 logical address space. Retains at most one decompressed 3072-byte page per handle."""
    def __init__(self,handle,size):
        super().__init__();self.handle=handle;self.pos=0;self.cache=(-1,b'')
        try:
            handle.seek(0,2);need(handle.tell()==size,'zip1 extent mismatch');handle.seek(0)
            magic,self.pitch,self.size,maximum=struct.unpack('<4sIII',require_read(handle,16))
            need(magic==b'zip\1' and self.pitch==3072 and self.size>0,'unsupported ZIP1 header')
            n=(self.size+self.pitch-1)//self.pitch
            need(16+4*(n+1)<size,'ZIP1 table outside resource')
            self.d=struct.unpack('<'+str(n+1)+'I',require_read(handle,4*(n+1)))
            need(self.d[0]==16+4*(n+1) and self.d[-1]==size,'ZIP1 unowned bytes')
            maximum_seen=0
            for i,(a,b) in enumerate(zip(self.d,self.d[1:])):
                need(0<b-a<=min(self.pitch,self.size-i*self.pitch),'ZIP1 invalid block')
                maximum_seen=max(maximum_seen,b-a)
            need(maximum_seen==maximum,'ZIP1 max record span')
        except BaseException:
            handle.close();raise
    def seekable(self):return not self.closed
    def readable(self):return not self.closed
    def tell(self):self._checkClosed();return self.pos
    def seek(self,n,whence=0):
        self._checkClosed();need(number(n) and whence in (0,1,2),'invalid seek')
        at=(0,self.pos,self.size)[whence]+n;need(0<=at<=self.size,'seek outside logical member')
        self.pos=at;return at
    def _page(self,i):
        if self.cache[0]!=i:
            a,b=self.d[i:i+2];self.handle.seek(a)
            self.cache=(i,decode(require_read(self.handle,b-a),min(self.pitch,self.size-i*self.pitch)))
        return self.cache[1]
    def readinto(self,b):
        self._checkClosed();v=memoryview(b).cast('B')
        if v.readonly: raise TypeError('readinto needs a writable buffer')
        done=0
        while done<len(v) and self.pos<self.size:
            i,k=divmod(self.pos,self.pitch);d=self._page(i);n=min(len(v)-done,len(d)-k)
            v[done:done+n]=d[k:k+n];done+=n;self.pos+=n
        return done
    def close(self):
        if not self.closed:
            try:self.handle.close()
            finally:super().close()

class FeaReader:
    """O28 authored zero-prefixed four-level FEA. Random cells, exclusive extents; not Atlas.
    Only directory metadata and the selected cell are held in memory.
    """
    def __init__(self,open_fresh,size):
        self._open=open_fresh;self.size=size
        with open_fresh() as f:
            f.seek(0,2);need(f.tell()==size,'FEA size mismatch');f.seek(0)
            h=require_read(f,404)
            lev,mr,ms=struct.unpack_from('>III',h,88)
            need(not any(h[:88]) and lev==4 and 0<ms<=mr<=4000000,'not supported inert FEA framing')
            levels=[struct.unpack_from('>19i',h,100+76*i) for i in range(4)]
            tables=[l[-1] for l in levels]+[size];self.layers=[]
            need(tables[0]==404 and all(a<b for a,b in zip(tables,tables[1:])),'FEA outer level spans')
            actual_raw=0;actual_stored=0
            for j,l in enumerate(levels):
                ox,oy,ex,ey,dx,dy,w,nh=l[:8];n=w*nh
                need(dx>0 and dy>0 and 0<w and 0<nh and n<=500000 and
                     ex==ox+w*dx-1 and ey==oy+nh*dy-1,'FEA level grid')
                begin,end=tables[j:j+2];start=begin+10*(n+1)
                need(start<=end,'FEA table beyond level')
                f.seek(begin);tab=require_read(f,10*(n+1));rows=[]
                for i in range(n):
                    off,logical,count=struct.unpack_from('>IIH',tab,10*i)
                    after=struct.unpack_from('>I',tab,10*i+10)[0];stored=after-off
                    need(start<=off<=after<=end and 0<=stored<=logical<=mr and stored<=ms and
                         bool(stored)==bool(logical)==bool(count) and (i>0 or off==start),'bad FEA physical cell coverage')
                    rows.append((off,stored,logical,count));actual_raw=max(actual_raw,logical);actual_stored=max(actual_stored,stored)
                need(struct.unpack_from('>IIH',tab,10*n)==(end,0,0),'FEA level closing sentinel')
                self.layers.append(tuple(rows))
            need(actual_raw==mr and actual_stored==ms,'FEA maxima differ')
        self.layers=tuple(self.layers)
    def cell(self,level,index):
        need(number(level) and 0<=level<len(self.layers) and number(index) and
             0<=index<len(self.layers[level]),'unknown FEA cell')
        off,n,logical,count=self.layers[level][index]
        if not n:return b''
        with self._open() as f:
            f.seek(off);return decode(require_read(f,n),logical)
