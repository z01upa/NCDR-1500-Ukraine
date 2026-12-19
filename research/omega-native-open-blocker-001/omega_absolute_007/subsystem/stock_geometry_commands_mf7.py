"""Original and authored shape bytes to stock Q2 command data, not graphics execution."""
from __future__ import annotations

from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import struct
import sys

from stock_ddi_pixels_mf7 import (
    BASE,COMMAND,STAGE,canonical,command,need,note,runtime,
)

AUTH_SHA = {
    "Kharkiv":"224b39c0088bb6b4c709cf42473ebe65d948d9d2bc237701d22849cc81a4aee4",
    "Pisochyn":"3676cf95b796e23e41e354efca51dc7d4b7405d5b52dcd3ce88f2d4f1dfde676",
}
BNL="dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b"
DESCRIPTOR=0x15010400


def framing(vm, payload):
    """Execute the original display-list prefix write, stopping before handle lookup."""
    need(8 <= len(payload) <= 260,"bounded list fragment extent")
    at=COMMAND-4
    vm.permitted=None
    def init(v):
        # Two caller-owned cursor fields, not an HDCHQ object or a fabricated vtable.
        v.put(DESCRIPTOR,struct.pack("<II",COMMAND,COMMAND+len(payload)))
        v.put(at,bytes(4)+payload)
        v.permitted=((at,at+4),)
    vm.run(b"",entry=0x1C3430A,stop_at=0x1C34318,allowed=(0x1C3430A,0x1C34316),
           abi={"r8":DESCRIPTOR},setup=init,output_size=0,budget=25)
    got=vm.read(at,4+len(payload))
    expected=struct.pack("<I",len(payload)+4)+payload
    need(got==expected,"Q2 original cursor-to-prefix handling disagrees")
    return dict(prefix_value=len(payload)+4,framed_fragment_sha256=note(got),steps=vm.steps,
                stopped_before_handle_lookup="0x1c34318", paired_surface_or_blt_executed=False)


def paths_to_q2(native, q2vm,q2tool,row,mask_bit):
    from atlas_fea_paths_mf5 import all_projected, stock_xy, stop_before_allocation, runs, SCREEN_BREAK
    proj,start,header_steps=stop_before_allocation(native,row,mask_bit)
    n=struct.unpack_from("<I",proj,4)[0]
    xy,dec=stock_xy(native,row[start:],n,proj)
    sc,steps=all_projected(native,xy)
    split=runs(sc,SCREEN_BREAK)
    need(len(split)>1 and len(split[0])>=2 and sum(map(len,split))<=64 and all(len(x)>=2 for x in split),
         "not a multi-stroke in the bounded Q2 command domain")
    rows=[]
    for pts in split:
        exact=command(q2vm,q2tool,pts,False,True)
        raw=q2vm.read(COMMAND,4*len(pts)+2)
        need(note(raw)==exact["command_payload_sha256"],"no actual native command bytes")
        framed=framing(q2vm,raw)
        rows.append(dict(exact, actual_command_payload_bytes=len(raw),framing_slice=framed))
    bad0=tuple(p for part in split for p in part)
    bad=command(q2vm,q2tool,bad0,False,True)
    total=sum(r["actual_command_payload_bytes"] for r in rows)
    need(total-(4*len(bad0)+2)==2*(len(rows)-1),"negative did not collapse hardware stroke delimiters")
    need(all(q["command_payload_sha256"]!=bad["command_payload_sha256"] for q in rows),
         "line-flattening negative collided with the intended command")
    return dict(row_sha256=note(row),header_steps=header_steps,coordinates=dec,
         used_exact_native_projected_coordinates=True,projection_steps=steps,independent_separation=True,
         command_runs=rows, normal_polyline_tail_controls=bad["arity"],
         concatenation_reference_negative=dict(bad,expected_extra_connecting_segments=len(rows)-1,
                                               not_an_observed_raster=True),
         separate_payload_bytes=total, separate_fragments_not_a_complete_q2_list=True,
         actual_q2_consumer_retired=False)


def run(repo,modules,bnl,archive,image):
    w=repo/STAGE
    sys.path[:0]=[str(w/p) for p in (
        "omega_absolute_006","omega_absolute_005","h14b_factory","h13_factory","h6_factory","map_factory_003")]
    from atlas_fea_paths_mf5 import load,decode_geometry,runs,SLOT_BITS
    from author_fea_vectors_mf5 import prepare,MP0_SHA
    from fea_native_tiles_mf6 import plans,SCALES
    from fea_tiles_mf6 import build
    from fea_verify_mf6 import verify
    from atlas_mf3 import project_keys,IMAGE_SHA
    m3,_,from_iso,cells,raw_records,fea,as_reader,iso_pins=load(repo)
    original=from_iso("7184",bnl)
    need(note(original)==BNL,"wrong original FEA")
    m3vm,_=m3.runtime(repo,modules)
    q,qt=runtime(repo,modules,"gdisub.dll")
    cases={}
    for l,d in enumerate(fea(as_reader(original),len(original))["levels"]):
        if l!=1:
            continue
        for i,_,_,plain,n in cells(original,d):
            for kind,flags,sub,num,ax,ay,mask,begin,z,e in raw_records(plain,n):
                if kind!=190 or flags!=2 or not (5<=num<=20):
                    continue
                parts=runs(decode_geometry(plain[z:e],num).display)
                if len(parts)<2 or any(len(a)<2 for a in parts) or any(a[-1]==b[0] for a,b in zip(parts,parts[1:])):
                    continue
                bit=next((b for b in SLOT_BITS[l] if mask&b),None)
                need(bit is not None, "mask negative in original selection")
                cases["BeNeLux"]=dict(source_fea_sha256=BNL, source_iso_sha256=iso_pins["7184"],
                         level=l,cell=i,**paths_to_q2(m3vm,q,qt,plain[begin:e],bit))
                break
            if "BeNeLux" in cases:
                break
    need("BeNeLux" in cases,"missing original multi-stroke")
    snapshot=image.read_bytes()
    need(note(snapshot)==IMAGE_SHA,"wrong original ROM image")
    rawkeys=project_keys(snapshot)
    keys=[]
    t=0
    for n in SCALES:
        keys.append(list(rawkeys[t:t+n]))
        t+=n
    for city,keys_s5,rds,paths,_,__ in prepare(repo,archive):
        plan=plans(paths,city,keys)
        source,receipt=build(repo,plan)
        need(note(source)==AUTH_SHA[city]==receipt["sha256"],"not exact archived MF006 FEA recipe")
        rows,_,proof=verify(source)
        matches=[x for x in rows if x.level==1 and x.kind==190 and len(x.points)>1]
        need(len(matches)==1,"expected one explicit split author row per city")
        a=matches[0]
        cases[city]=dict(source_fea_sha256=proof["sha256"],source_mf002_mp0_sha256=MP0_SHA,
            named_control_parcel_and_s5_ordinals=list(keys_s5),source_rd_ordinals=rds,
            level=1,cell=a.cell,**paths_to_q2(m3vm,q,qt,a.raw,a.mask & -a.mask))
    need(set(cases)=={"BeNeLux","Kharkiv","Pisochyn"},"missing three geometry origins")
    # Static direct predicates distinguish issuing data from a genuine
    # lookup/Unlock/optional Blt on original DDReleaseDCHQ objects.
    dd=(modules/"gdisub.dll/section_0.bin").read_bytes()
    base=q.base
    def words(pc,fmt):
        return struct.unpack_from(fmt,dd,pc-base)
    need(words(0x1C33032,"<2H") == (0xE700,0x400B) and
         words(0x1C3304C,"<I") == (0x1C337A8,) and
         words(0x1C34382,"<2H") == (0x5115,0x410B),
         "unexpected stock polyline/submit-suffix link")
    return dict(schema="mf7-atlas-shape-to-original-q2-commands-v1",base_commit=BASE,
        cases=cases, proof=dict(complete_live_graphics_service=False,
            actual_ddraw_object=False, real_atlas_frame=False, real_pixels_on_Q2_path=False,
            native_host_caller_buffer_writes=True,native_command_submit=False),
        static_link=dict(polyline_export="0x1c32fbc",line_export="0x1c337a8",
           source_tail="0x1c33b32",release_export="0x1c342fc",
           pending_blt_virtual_call="0x1c34384",pending_blt_vtable_offset=20,
           source_and_destination_surface_binding_observed=False),
        release="BLOCKER 001 / NO_GO")


if __name__=="__main__":
    a=ArgumentParser(description=__doc__)
    for k in ("repo","modules","bnl","archive","image"):
        a.add_argument(k,type=Path)
    print(canonical(run(**vars(a.parse_args()))).decode("ascii"))
