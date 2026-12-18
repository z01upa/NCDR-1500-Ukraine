"""H26 controls against structurally valid but contaminated graph inputs."""
from argparse import ArgumentParser
from copy import deepcopy
import json
from pathlib import Path
from struct import pack_into
import zlib

from h26_accept import ROW, canon, examine, get_reader, graph, need, quantity, sha, strict


def replace_parcel_data(blob, decoded, parcel, mutate):
    """Construct an in-memory *negative fixture*, not a package."""
    count=quantity(blob,86,4)
    records=list(ROW.iter_unpack(blob[114:114 + count*24]))
    base=114 + count*28; data=bytearray()
    changed=mutate(decoded[parcel][0])
    need(len(changed)==len(decoded[parcel][0]),"negative must preserve logical size")
    rows=list(records)
    for p,row in sorted(enumerate(records),key=lambda r:r[1][4]):
        new=changed if p==parcel else None
        packed=blob[row[4]:row[4]+row[6]] if new is None else zlib.compress(new,9)
        if new is not None and len(packed) >= len(new):
            packed=new
        rows[p]=(*row[:4],base+len(data),row[5],len(packed))
        data.extend(packed)
    header=bytearray(blob[:114])
    if quantity(header,90,4):
        pack_into("<I",header,90,len(data))
    return bytes(header)+b"".join(ROW.pack(*r) for r in rows)+blob[114+count*24:base]+bytes(data)


def checks(inputs,read):
    old,geo,full,old_cross,new_cross,typed,rd=inputs
    positive=examine(*inputs,read)
    result={}
    def deny(label,why,*changes):
        candidate=list(inputs)
        for ix,value in changes:
            candidate[ix]=value
        try:
            examine(*candidate,read)
        except ValueError as e:
            need(why in str(e),label+": rejected for unexpected reason "+str(e))
            result[label]=str(e)
        else:
            raise RuntimeError("accepted contaminated variant: "+label)

    # Use valid unchanged pre-H26 data to test rejection of a wrong graph.
    deny("wrong_loaded_mp0_base","catalogue contract",(2,old))
    modified=bytearray(full);modified[64]=1
    deny("changed_version_field","MP0 +64",(2,bytes(modified)))
    deny("stale_crosswalk_after_partition","crosswalk does not bind",(4,old_cross))
    wrong = strict(new_cross)
    row=next(r for r in wrong["records"] if len(r[-1])==2)
    row[-1].pop()
    wrong["summary"]["records_sha256"]=sha(canon(wrong["records"]))
    deny("missing_reciprocal_with_rehashed_crosswalk","reciprocal physical S5",(4,canon(wrong)))
    _,decoded,_=graph(full,read)
    parcel=next(p for p,(_,g) in enumerate(decoded) if g["index"][7][1])
    def change(data):
        v=bytearray(data)
        at=quantity(v,7*4)
        rd_i=quantity(v,at+3,4)
        pack_into("<I",v,at+3,(rd_i+1)%2976)
        return bytes(v)
    unrelated=replace_parcel_data(full,decoded,parcel,change)
    graph(unrelated,read)  # independently confirm structural/extent validity
    deny("wrong_s7_owner_with_valid_zlib_and_descriptors","wrong RD",(2,unrelated))
    return dict(schema="h26-canonical-contamination-rejections-v1",
                final_s7_mp0_sha256=positive["final_s7_mp0_sha256"], negative=result,
                structurally_valid_changed_s7_was_rejected=True,
                no_binary_fixtures_persisted=True, release="NO_GO")


if __name__=="__main__":
    a=ArgumentParser(description=__doc__)
    for key in ("old_graph","geometry_graph","s7_graph","old_crosswalk","new_crosswalk","typed","rd","reader"):
        a.add_argument(key,type=Path)
    o=a.parse_args()
    data=[getattr(o,k).read_bytes() for k in
          ("old_graph","geometry_graph","s7_graph","old_crosswalk","new_crosswalk","typed","rd")]
    print(json.dumps(checks(data,get_reader(o.reader)),indent=2,sort_keys=True))
