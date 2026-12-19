#!/usr/bin/env python3
"""Re-run two actual H26 Kosmichna geometry/offset controls on frozen and authored graphs."""
import argparse
import json
from hashlib import sha256
from pathlib import Path
import struct
import sys

from native_author_metric import Native, EDGE, H26, need, hexkey, straight_decimal


def run(before,after,modules,reader,shape,vm,root,standard,after_sha):
    sys.path.insert(0,str(standard))
    from s5_common import layout,sources,load_bound_file
    a=load_bound_file(before,H26)
    b=load_bound_file(after,after_sha)
    need(a!=b and a[64:84]==b[64:84],'wrong metric revision or +64 compatibility changed')
    h=sources(root,reader,shape)
    aa,bb=layout(a,h),layout(b,h)
    need(len(aa)==len(bb)==82,'wrong H26 graph parcel cardinality')
    native=Native(modules,vm,standard)

    def collect(mp,rows,k):
        p,e=k
        a,n,z=rows[p]
        raw=h[1](mp[a:a+z],n)[1]
        at,count,end=struct.unpack_from('<HHH',raw,20)
        need(end-at==count*EDGE.size and end<=len(raw) and 0<=e<count,'wrong S5 extent')
        row=raw[at+14*e:at+14*(e+1)]
        flags,opaque,u,v,L=EDGE.unpack(row)
        parsed=list(h[-1](raw,p,h[-2]))[e]
        need(parsed[:4]==(e,flags,opaque,L) and len(parsed[4])==2,'not the expected ordered straight control')
        norm=native.norm(raw)
        line,_=native.stock_vertices(norm,e,2)
        need(tuple(struct.unpack_from('<ii',line,j) for j in (0,12))==parsed[4],'geometry control differs')
        packed,score=native.pack_score(norm,k,flags,L)
        return raw,row,L,line,packed,score,parsed[4]

    controls=[]
    for k,identity in (
        ((80,24),'H26 KOSMICHNA preserved-source pivot from H23'),
        ((39,21),'H26 stock no-number selected key from prior native street receipt')
    ):
        oldraw,oldrec,oldL,oldline,oldpack,oldcost,oldxy=collect(a,aa,k)
        newraw,newrec,newL,newline,newpack,newcost,newxy=collect(b,bb,k)
        # S7 bytes for each visited parcel are part of the exact graph, not host-generated addresses.
        m7,n7,s8=struct.unpack_from('<HHH',oldraw,28)
        need(oldraw[28:34]==newraw[28:34] and m7+7*n7==s8 and oldraw[m7:s8]==newraw[m7:s8],
             'H26 relevant S7 section changed')
        bindings=[(tag,rd) for edge,tag,rd in struct.iter_unpack('<HBI',newraw[m7:s8])if edge==k[1]]
        need(len(bindings)==1 and bindings[0][1]==1106,'wrong frozen KOSMICHNA source pivot or RD association')
        needed,_=straight_decimal(newxy)
        need(needed==newL and oldL==1 and newL>3 and oldline==newline and oldrec[:10]==newrec[:10],
             'H26 native before/after geometry or field drift')
        qo=native.qoffset(4,oldL)
        qn=native.qoffset(4,newL)
        need(not native.guard(oldpack,qn) and native.guard(newpack,qn),'H26 old/new upper bound did not discriminate')
        A=native.xy(oldline,qo)
        B=native.xy(newline,qn)
        need(A[:8]!=B[:8],'H26 old sentinel/new metric did not discriminate selected XY')
        controls.append(dict(physical_key=hexkey(k),identity=identity,rd_ordinal=bindings[0][1],
          native_geometry_sha256=sha256(oldline).hexdigest(),two_original_S7_sections_preserved=True,
          old_wire_word=oldL,new_wire_word=newL,stock_Q13_chord=native.chord(newline,newxy),
          native_meters_truncated=native.unit(newpack,newL),
          q_class_4_control_offsets_old_new=[qo,qn],old_rejects_new_offset=True,new_accepts_new_offset=True,
          stock_XY_changed=True,stock_old_XY_sha256=sha256(A[:8]).hexdigest(),stock_new_XY_sha256=sha256(B[:8]).hexdigest(),
          local_cost_old=[n.get('cost16_native')for n in oldcost],local_cost_new=[n.get('cost16_native')for n in newcost]))
    return dict(schema='map-factory-002-h26-native-before-after-v1',exact_H26_reference_sha256=H26,
                metric_author_mp0_sha256=after_sha, controls=controls,release='NO_GO',installable=False,drivable=False,
                live_provider=False,native_route=False,native_set_destination=False,
                live_street_search_reexecuted=False, native_ROM_modified=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for x in ('before','after','modules','reader','shape','vm','root','standard'):p.add_argument(x,type=Path)
    p.add_argument('--after-sha',required=True)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))

