"""Independent S5-side audit of the predesignated four original pages from the S4 lane.
No S4 parser, observed head list or decoded S5 rows from another lane are used.
Read only catalogue and ordinary cartographic sections; publish aggregates."""
import argparse,collections,hashlib,json,struct,zlib
from pathlib import Path
LOC={'CD_7183':(19487,19489),'CD_7186':(4237,16953)}
EXPECTED={'CD_7183':'a5ec5f9b24f1dc647bc199bd08d8d0ada75623a26ce367aeb406d718a4fe9736','CD_7186':'d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a'}
def require(v,m):
    if not v:raise ValueError(m)
def points(blob,n,foreign):
    i=0;pts=[]
    while i<len(blob):
        count,x,y=struct.unpack_from('<Hii',blob,i);i+=10;pts.append((x,y))
        for _ in range(count):
            dx,dy=struct.unpack_from('<hh' if foreign else '<Hh',blob,i);i+=4;x+=dx;y+=dy;pts.append((x,y))
    require(i==len(blob) and len(pts)==n,'coordinate extent');return pts
def run(path,locators=None):
    totals=collections.Counter();out={};emitted=set()
    for lab,locs in LOC.items():
        f=path/(lab+'.MP0')
        with f.open('rb') as reader:
            require(hashlib.file_digest(reader,'sha256').hexdigest()==EXPECTED[lab],'unexpected target member')
            reader.seek(86);n=int.from_bytes(reader.read(4),'little');reader.seek(112);require(int.from_bytes(reader.read(2),'little')==n,'parcel count')
            stats=collections.Counter();pages=[]
            for p in locs:
                require(0<=p<n,'parcel out of range')
                reader.seek(114+24*p+16);off,expanded,stored=struct.unpack('<IHH',reader.read(8));reader.seek(off);blob=reader.read(stored)
                require(len(blob)==stored,'source truncated');raw=blob if stored==expanded else zlib.decompress(blob)
                require(len(raw)==expanded,'parcel length')
                t=list(struct.iter_unpack('<HH',raw[:44]));offsets=[i for i,_ in t]+[len(raw)]
                require(len(t)==11 and offsets[0]==46 and all(a<=b for a,b in zip(offsets,offsets[1:])), 'section boundaries')
                sec=[memoryview(raw)[lo:hi] for lo,hi in zip(offsets,offsets[1:])]
                coords=[points(sec[0],t[0][1],False),points(sec[2],t[2][1],True)]
                require(len(sec[5])==14*t[5][1] and len(sec[4])==10*t[4][1] and t[4][1]==t[0][1],'ordinary record extents')
                inc=collections.defaultdict(list);sides=[]
                for e in range(t[5][1]):
                    record=sec[5][14*e:14*e+14];flags=int.from_bytes(record[:2],'little')
                    endpoints=[]
                    for side,start in ((0,6),(1,8)):
                        dom=int(bool(flags&(1<<(12+side))));key=int.from_bytes(record[start:start+2],'little')
                        require(key<len(coords[dom]),'S5 typed endpoint out of range');endpoints.append((dom,key))
                        if dom==0:inc[key].append((e,side))
                    sides.append(endpoints)
                w=collections.Counter(S5_rows_examined=len(sides),distinct_local_heads_examined=len(inc))
                # This subset consists only of local S5 incidences of degree one; no guessed continuation stride.
                for head,claim in inc.items():
                    if len(claim)!=1:continue
                    w['heads_with_one_local_S5_endpoint']+=1;start=10*head;octet=sec[4][start];d=octet&15
                    if d<=1:continue
                    require(2<=d<=4,'another cohort needs independent wide S4 decoding')
                    emitted.add((lab,p,head));w['heads_with_one_local_S5_but_S4_degree_gt_one']+=1
                    w['S4_degree_'+str(d)]+=1
                    parsed=[]
                    for k in range(d):
                        slot=int.from_bytes(sec[4][start+2+2*k:start+4+2*k],'little');side=(octet>>(4+k))&1;parsed.append((slot,side))
                    proper=collections.Counter(claim);extra=collections.Counter(parsed)-proper
                    w['missing_genuine_local_endpoint_claim']+=sum((proper-collections.Counter(parsed)).values())
                    for (slot,sd),mult in extra.items():
                        w['extra_recorded_claims']+=mult
                        if slot>=len(sides):
                            w['extra_slot_outside_this_parcel_S5']+=mult;continue
                        dm,idx=sides[slot][sd];otherdom,other=sides[slot][1-sd]
                        w['extra_designated_side_foreign' if dm else 'extra_designated_side_local']+=mult
                        if (dm,idx)==(0,head): w['extra_duplicate_typed_side_at_head']+=mult
                        elif coords[dm][idx]==coords[0][head]:w['extra_designated_other_typed_key_same_XY']+=mult
                        else:w['extra_designated_other_typed_key_different_XY']+=mult
                        if (otherdom,other)==(0,head):w['extra_would_match_if_reversing_side']+=mult
                pages.append(dict(parcel=p,counts=dict(w)));stats.update(w)
        totals.update(stats);out[lab]=dict(member_sha256=EXPECTED[lab],pages=pages,counts=dict(stats))
    audit={'derived_set_sha256':hashlib.sha256(json.dumps(sorted(emitted),separators=(',',':')).encode()).hexdigest()}
    if locators:
        reference=[(j['edition'],j['parcel'],j['S4_head']) for j in json.loads(locators.read_text())];diff=emitted.symmetric_difference(reference)
        audit.update(posthoc_reference_count=len(reference),posthoc_reference_unique=len(set(reference)),symmetric_difference=len(diff))
        require(not diff and len(reference)==len(set(reference)),'independently observed head list differs')
    return dict(posthoc_locator_identity=audit,scope='Targeted independent audit: exactly the 4 page numbers selected by lane 1, all their physical S5 slots and both decoded endpoint domains, no preselected list of heads. Census denominator is not all originals.',editions=out,totals=dict(totals),conclusion='Local S5 degree-one is not a sufficient construction rule for a recorded one-arm S4 head. A surplus raw arm out of this local S5 namespace need not be a corrupt original; its destination/meaning is unresolved. No permission or extra road inferred. Candidate sidecars stay HELD.',native_acceptance=False)
if __name__=='__main__':
    q=argparse.ArgumentParser();q.add_argument('mp0_dir',type=Path);q.add_argument('output',type=Path);q.add_argument('--external-locators',type=Path);a=q.parse_args();a.output.write_text(json.dumps(run(a.mp0_dir,a.external_locators),sort_keys=True,indent=2)+'\n')
