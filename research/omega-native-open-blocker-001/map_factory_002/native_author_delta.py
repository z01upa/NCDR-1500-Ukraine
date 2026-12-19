#!/usr/bin/env python3
"""Native before/after controls on identical OSM-derived geometry and real metric wire words."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from native_author_metric import Native, EDGE, need, hexkey

PIN_BEFORE='fe2006c056adb252166116800f22674c4e4912aa76af774e0648041d6b92b6ce'
PIN_AFTER='1ab329df5445cfc69f2a069f141d0f633c73028ab67eb89d7ffe9268961ad672'
CONTROLS=((0,6),(3,15),(7,14))


def run(before,after,modules,reader,shape,vm,root,standard):
    sys.path.insert(0,str(standard))
    from s5_common import sources, layout, load_bound_file
    a=load_bound_file(before,PIN_BEFORE)
    b=load_bound_file(after,PIN_AFTER)
    h=sources(root,reader,shape)
    N=Native(modules,vm,standard)
    aa,bb=layout(a,h),layout(b,h)

    def case(mp,rows,k):
        p,e=k
        at,n,z=rows[p]
        page=h[1](mp[at:at+z],n)[1]
        start,ct,end=struct.unpack_from('<HHH',page,20)
        need(end-start==14*ct and 0<=e<ct,'bad S5 extent')
        beg=start+14*e
        flag,opaque,u,v,word=EDGE.unpack_from(page,beg)
        norm=N.norm(page)
        projection,metrics=N.pack_score(norm,k,flag,word)
        full,_=N.stock_vertices(norm,e,2)
        return word,projection,metrics,full
    rows=[]
    for k in CONTROLS:
        old,op,oc,oxy=case(a,aa,k)
        new,np,nc,nxy=case(b,bb,k)
        need(oxy==nxy and old==1 and new>3,
             'source geometry/domain was not a genuine matching authored control')
        # Other S5 words in the same parcel also update; geometry identity is
        # checked by the executed stock shape getter. Unrelated raw sections
        # are independently checked for every parcel in native_author_metric.
        qo=N.qoffset(4,old)
        qn=N.qoffset(4,new)
        need(qn>old and not N.guard(op,qn) and N.guard(np,qn) and N.guard(op,qo),
             'new midpoint should reject on old genuine wire and pass on new genuine wire')
        left,right=N.xy(oxy,qo)[:8],N.xy(nxy,qn)[:8]
        need(left!=right,'the actual stock XY did not differ')
        rows.append(dict(physical_key=hexkey(k),geometry_sha256=sha256(oxy).hexdigest(),
            old_wire_word=old,new_wire_word=new,local_quantized_control_class=4,
            native_offsets_old_new=[qo,qn],new_offset_rejected_by_original_placeholder=True,
            new_offset_admitted_by_written_word=True,native_xy_changed=True,
            before_xy_sha256=sha256(left).hexdigest(),after_xy_sha256=sha256(right).hexdigest(),
            native_cost16_old=[r['cost16_native']for r in oc],native_cost16_new=[r['cost16_native']for r in nc]))
    need(rows[0]['geometry_sha256']==rows[1]['geometry_sha256'] and
         rows[0]['new_wire_word']==rows[1]['new_wire_word']==263 and
         rows[0]['native_offsets_old_new']==rows[1]['native_offsets_old_new']==[0,131],
         'Kosmichna physical copies diverged')
    return dict(schema='map-factory-002-native-author-before-after-v1',baseline_mp0_sha256=PIN_BEFORE,
                authored_mp0_sha256=PIN_AFTER,real_separate_OSM_control=True,h26_used=False,
                live_provider=False,native_set_destination=False,native_route=False,
                firmware_written=False,installable=False,drivable=False,release='NO_GO',controls=rows)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('before','after','modules','reader','shape','vm','root','standard'):
        p.add_argument(k,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))

