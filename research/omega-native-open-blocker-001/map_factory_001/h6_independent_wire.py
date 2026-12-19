#!/usr/bin/env python3
"""Independent reader-side metric replay on the authentic disabled H6 wire, not H26."""
import argparse, hashlib, json, math, struct, zlib, zipfile
from heldout_uk import CAT, PAIR, RAD, coord, parcel

ARCHIVE="b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c"
MEMBER="87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"

class LabWire:
    def __init__(self,filename):
        with open(filename,"rb") as f:
            assert hashlib.file_digest(f,"sha256").hexdigest()==ARCHIVE
        with zipfile.ZipFile(filename) as z:
            data=z.read("KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab")
        assert hashlib.sha256(data).hexdigest()==MEMBER
        assert data[:18]==b"(*$SIEMENS&^)NO_GO"
        n,=struct.unpack_from("<I",data,86)
        assert n==78
        self.rows=list(CAT.iter_unpack(data[114:114+78*CAT.size]))
        self.data=data
    def decode(self,p):
        *_,x,raw,packed=self.rows[p]
        y=self.data[x:x+packed]
        if raw==packed:
            return y
        stream=zlib.decompressobj()
        out=stream.decompress(y,raw+1)
        assert len(out)==raw and stream.eof and not stream.unused_data and not stream.unconsumed_tail
        return out

def run(w):
    points={}
    for p in range(len(w.rows)):
        g=w.decode(p)
        a=tuple(PAIR.iter_unpack(g[:44]))
        for s,xy in enumerate(coord(g[a[0][0]:a[1][0]],a[0][1],False)):
            if xy in points:points[xy]=None
            else:points[xy]=(p,s)
    proposals=[]; values={}; repeats=0; nearest_skip=1.0; near=None
    small=6356752.3*RAD*3937/1200;large=6378137.0*RAD*3937/1200
    for p in range(len(w.rows)):
        for e,f,o,L,g,a,b in parcel(w,p,checking=True):
            assert L==1 and len(g)==2 and not (f&0x8000)
            flags=f&0x3000
            assert flags!=0x3000
            if flags&0x1000:
                head1=points[g[0]]; assert head1 is not None and head1[0]!=p
            else:head1=p,a
            if flags&0x2000:
                head2=points[g[1]]; assert head2 is not None and head2[0]!=p
            else:head2=p,b
            (x,y),(xx,yy)=g
            unrounded=math.hypot((xx-x)*large*math.cos(((y+yy)//2)*RAD),(yy-y)*small)
            word=math.floor(unrounded+.5)
            assert word>0
            rr=abs((unrounded-math.floor(unrounded))-.5)
            if rr<nearest_skip:
                nearest_skip=rr;near=[p,e,word]
            code=(head1,head2)
            if code in values:
                q,seen=values[code]
                assert word==q and p not in seen
                seen.add(p);repeats+=1
            else:values[code]=(word,{p})
            proposals.append([p,e,word])
    assert all({a[0],b[0]}==seen for (a,b),(word,seen) in values.items())
    digest=hashlib.sha256(json.dumps(proposals,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()
    return dict(scope="H6 exact wire only; independent decoder; no H26 source or native run",
                release="NO_GO",all_length_fields_have_value_1=True,empty_S10=True,
                archive_sha256=ARCHIVE,member_sha256=MEMBER,physical_s5=len(proposals),
                logical_edge_pairs=len(values),confirmed_structural_copy_pairs=repeats,
                matched_candidate_records_sha256=digest,
                candidate_min_word=min(p[2] for p in proposals),candidate_max_word=max(p[2] for p in proposals),
                candidates_equal_to_sentinel=sum(p[2]==1 for p in proposals),
                logical_sum_candidate_units=sum(v[0] for v in values.values()),
                smallest_observed_distance_from_rounding_threshold=nearest_skip,
                smallest_threshold_margin_physical_key_and_proposal=near,
                finalized_mp0=False,canonical_H26_reproduced=False)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("archive");a=p.parse_args()
    print(json.dumps(run(LabWire(a.archive)),sort_keys=True,indent=2))

