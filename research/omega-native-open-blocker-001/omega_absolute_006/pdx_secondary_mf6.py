
"""PDX secondary deck: regenerate sparse BE12 directories without guessing selection."""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import groupby
import json
from pathlib import Path
from struct import unpack_from
import sys

BASE = '8d6a884638d8426c2827a63d80ef1a1646106bfc'
TREE = 'research/omega-native-open-blocker-001'
ORIGINAL = ('7178','7182','7183','7184','7185','7186','7187','7188')
I32 = 1 << 31
U32 = 1 << 32
MAX_DATA = 128 << 20
TRAIN = '7184'


def need(condition, msg):
    if not condition:
        raise ValueError(msg)


@dataclass(frozen=True)
class Grid:
    xmin: int
    ymin: int
    xmax: int
    ymax: int
    dx: int
    dy: int

    def __post_init__(self):
        need(all(type(x) is int and -I32 <= x < I32
                 for x in (self.xmin,self.ymin,self.xmax,self.ymax)), 'signed coordinate range')
        need(0 < self.xmax-self.xmin < I32 and 0 < self.ymax-self.ymin < I32,
             'nonempty signed region extent')
        need(all(type(x) is int and 0 < x < I32 for x in (self.dx,self.dy)),
             'positive declared grid steps')
        need(self.nx*self.ny <= U32, 'grid cell key space > u32')

    @property
    def nx(self):
        return 1 + (self.xmax-self.xmin-1)//self.dx

    @property
    def ny(self):
        return 1 + (self.ymax-self.ymin-1)//self.dy

    def key(self,x,y):
        need(type(x) is int and type(y) is int and self.xmin <= x < self.xmax and
             self.ymin <= y < self.ymax,'row outside half-open grid')
        return (x-self.xmin)//self.dx*self.ny+(y-self.ymin)//self.dy


@dataclass(frozen=True)
class Row:
    wire: bytes
    city: int
    x: int
    y: int
    label: bytes
    name: bytes
    address: bytes
    without_city: bytes


def until(buf,start,limit):
    end=buf.find(b'\0',start,limit)
    need(end>=start,'unterminated PDX field')
    return buf[start:end],end+1


def parse_row(data,start,end):
    name,p=until(data,start,end)
    addr,p=until(data,p,end)
    need(p+8<=end,'incomplete PDX address numbers')
    ix=unpack_from('>I',data,p+4)[0]
    label,q=until(data,p+8,end)
    _,k=until(data,q,end)
    nxt=k+20
    need(nxt<=end,'incomplete PDX row trailer')
    x,y=unpack_from('>ii',data,k)
    return Row(data[start:nxt],ix,x,y,label,name,addr,data[start:p+4]+data[q:nxt]),nxt


def load_rows(data,start,end,count):
    need(0<=start<end<=len(data) and 0<count<=(end-start)//32, 'invalid row window/count')
    for _ in range(count):
        row,start=parse_row(data,start,end)
        yield row
    need(start==end,'trailing payload or wrong row size')


def compile_secondary(grid, reviewed_rows, *, start_offset=0):
    """Bucket explicit reviewed wire rows in stable within-cell order; no membership policy."""
    need(type(grid) is Grid and type(start_offset) is int and 0<=start_offset<U32,
         'malformed grid or secondary offset')
    cells=defaultdict(list)
    nbytes=0
    for raw in reviewed_rows:
        need(type(raw) is bytes and 32<=len(raw)<=4096,'invalid reviewed wire row')
        row,stop=parse_row(raw,0,len(raw))
        need(stop==len(raw),'reviewed row bytes have trailing payload')
        nbytes+=stop
        need(nbytes<=MAX_DATA and start_offset+nbytes<U32,'secondary section limit')
        cells[grid.key(row.x,row.y)].append(raw)
    need(cells,'empty secondary section is not in the compiled profile')
    directory=bytearray()
    payload=bytearray()
    for key in sorted(cells):
        pieces=cells[key]
        directory.extend(key.to_bytes(4,'big'))
        directory.extend(len(pieces).to_bytes(4,'big'))
        directory.extend((start_offset+len(payload)).to_bytes(4,'big'))
        payload.extend(b''.join(pieces))
    return bytes(directory),bytes(payload)


@dataclass(frozen=True)
class Category:
    code: int
    mode: int
    declared_rows: int
    grid: Grid
    primary: tuple
    secondary: tuple
    secondary_index: tuple
    secondary_payload: tuple


def original_categories(data):
    from struct import Struct
    # Independent row parser: no MF005 index/row or directory census reuse.
    head=Struct('>6i10I'); record=Struct('>10IB'); index=Struct('>3I')
    need(len(data)>=158 and data[:16].rstrip(b'\0')==b'SIEMENS' and
         data[84:94]==b'\x1a'+b'\0'*9,'unknown PDX profile')
    x,y,xx,yy,w,h,nc,cp,ni,di,npr,d1,nj,dj,nsr,d2=head.unpack_from(data,94)
    need(w==xx-x>0 and h==yy-y>0 and 0<nc and
         158==cp<di<d1<dj<d2<len(data),'bad PDX container extent')
    need(ni*12+di==d1 and nj*12+dj==d2,'bad PDX directory sizes')
    ix1=list(index.iter_unpack(memoryview(data)[di:d1]))
    ix2=list(index.iter_unpack(memoryview(data)[dj:d2]))
    need(ix1[0][2]==ix2[0][2]==0,'first PDX payload offset')
    p1=p2=t1=t2=0
    codes=set()

    def buckets(ix,body,end,p,count):
        need(0<=p<=p+count<=len(ix),'bad PDX category directory extent')
        prev=-1
        for i in range(p,p+count):
            key,n,o=ix[i]
            limit=next_off(ix,body,end,i+1)
            need(prev<key,'directory keys not strictly increasing')
            prev=key
            yield ix[i], tuple(load_rows(data,body+o,limit,n))

    for _ in range(nc):
        _,cp=until(data,cp,di)
        need(cp+record.size<=di,'truncated category')
        code,n,k1,o1,dx,dy,nx,ny,k2,o2,mode=record.unpack_from(data,cp)
        cp+=record.size
        need(o1==p1*12 and o2==p2*12 and code not in codes and
             mode in (1,2) and k1>0, 'category reference mismatch')
        codes.add(code)
        g=Grid(x,y,xx,yy,dx,dy)
        need((nx,ny)==(g.nx,g.ny),'secondary grid dimensions do not match ceil')
        primary=tuple(r for _,rs in buckets(ix1,d1,dj,p1,k1) for r in rs)
        secondary=tuple(buckets(ix2,d2,len(data),p2,k2))
        a,b=next_off(ix2,d2,len(data),p2),next_off(ix2,d2,len(data),p2+k2)
        t1+=len(primary); t2+=sum(len(rs) for _,rs in secondary)
        yield Category(code,mode,n,g,primary,secondary,(dj+12*p2,dj+12*(p2+k2)),(a,b))
        p1+=k1; p2+=k2
    need((cp,p1,p2,t1,t2)==(di,ni,nj,npr,nsr),'incomplete PDX tail or row total (+150)')


def next_off(ix,body,end,i):
    return body+ix[i][2] if i<len(ix) else end


def analyse_category(data,c):
    g=c.grid
    rows=[r for _,rs in c.secondary for r in rs]
    pri=Counter(r.wire for r in c.primary)
    sec=Counter(r.wire for r in rows)
    # Unlike raw occurrence matching, projection removes ONLY the city selector
    # and city display spelling. Each city retains its true multiplicity.
    aliases=defaultdict(Counter)
    kept=defaultdict(Counter)
    for r in c.primary:
        aliases[r.without_city][r.city]+=1
    for r in rows:
        kept[r.without_city][r.city]+=1
    s=Counter(categories=1,primary_rows=len(c.primary),secondary_rows=len(rows),
              secondary_buckets=len(c.secondary),secondary_only_exact=sum((sec-pri).values()),
              primary_only_exact=sum((pri-sec).values()))
    for identity,counts in aliases.items():
        out=kept.get(identity,{})
        s['projected_primary_distinct']+=1
        s['projected_primary_ambiguous_city']+=len(counts)>1
        s['projected_identity_missing_secondary']+=not out
        s['projected_rows_missing_secondary']+=sum(counts.values()) if not out else 0
        s['projected_one_city_pick']+=len(counts)>1 and len(out)==1
        s['projected_many_city_pick']+=len(counts)>1 and len(out)>1
        s['projected_min_city_rule_fails']+=len(counts)>1 and len(out)==1 and min(counts) not in out
        s['projected_foreign_city_or_multiplicity']+=sum(n>counts.get(k,0) for k,n in out.items())
    s['projected_secondary_new_identity']=len(set(kept)-set(aliases))
    where=defaultdict(set)
    for r in c.primary:
        where[(r.x,r.y)].add(r.city)
    hit=defaultdict(set)
    for (k,count,offset), payload in c.secondary:
        need(count==len(payload),'mismatched secondary pack count')
        for r in payload:
            need(g.key(r.x,r.y)==k,'secondary row not owned by grid key')
            hit[(r.x,r.y)].add(r.city)
        if len(set(r.wire for r in payload))>1:
            s['order_controls']+=1
            s['wire_lex_order_fail']+=list(r.wire for r in payload)!=sorted(r.wire for r in payload)
            s['name_lex_order_fail']+=list(r.name for r in payload)!=sorted(r.name for r in payload)
    s['multi_city_xy_groups']=sum(len(cs)>1 for cs in where.values())
    s['xy_multi_city_secondary_count']=sum(len(cs)>1 for cs in hit.values())
    s['xy_absent_secondary']=len(set(where)-set(hit))
    s['xy_nonminimum_single_city']=sum(len(cs)>1 and len(hit.get(xy,()))==1 and
                                      min(cs) not in hit[xy] for xy,cs in where.items())
    s['exact_span_divisions']=int((g.xmax-g.xmin)%g.dx==0)+int((g.ymax-g.ymin)%g.dy==0)

    a,b=c.secondary_index; v,w=c.secondary_payload
    if rows:
        di,bo=compile_secondary(g,(r.wire for r in rows),start_offset=c.secondary[0][0][2])
        need(di==data[a:b] and bo==data[v:w],'original ordered secondary replay failed')
        s['byte_identical_replayed_directories']+=len(di)//12
        s['byte_identical_replayed_payload']+=len(bo)
    else:
        need(a==b and v==w,'empty category has nonempty bytes')
        s['empty_secondary_categories']+=1
    return s


def corpus(repo,paths,visit=None):
    upstream=repo/TREE/'omega_absolute_005'
    sys.path.insert(0,str(upstream))
    from pdx_primary_mf5 import original_inputs
    need(set(paths)==set(ORIGINAL),'pinned eight original editions only')
    totals=Counter()
    out={}
    for i in (TRAIN,*(v for v in ORIGINAL if v!=TRAIN)):
        data,cty,pins=original_inputs(repo,i,paths[i])
        local=Counter()
        for c in original_categories(data):
            local.update(analyse_category(data,c))
            if visit:
                visit(i,c)
        totals.update(local)
        out[i]={'input':pins,'totals':dict(local)}
    return {'schema':'mf006-secondary-pdx-eight-editions-v1','base_commit':BASE,
            'training':TRAIN,'held_out':[k for k in ORIGINAL if k!=TRAIN],
            'originals':out,'totals':dict(totals),'release':'NO_GO',
            'complete_author_pdx':False,'selection_or_sorting_reconstructed':False,
            'notes':'replay requires stock selected/order inputs; exact coverage is structure, not inference or native file read'}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('repo',type=Path)
    p.add_argument('iso',type=Path,help='directory with eight pinned CD_<id>.iso files')
    r=p.parse_args()
    print(json.dumps(corpus(r.repo,{i:r.iso/f'CD_{i}.iso' for i in ORIGINAL}),sort_keys=True,indent=2))

