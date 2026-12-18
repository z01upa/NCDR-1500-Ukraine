"""Detached provenance for fields of two disabled author resources; never activates them."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from cell_open import audit
from grid_contract import Grid
from map_open import as_reader, fea, mp0, need, profile


def fea_plan(data):
    need(data[:88]==bytes(88),"expected disabled authored prefix")
    get=as_reader(data)
    physical=fea(get,len(data))
    audited=audit(get,len(data))
    D=S=0
    for l in physical["levels"]:
        grid=Grid(*l["bounds"],*l["pitch"],*l["grid"]).validate()
        start=l["directory_offset"]
        raw=get(start,10*(grid.nx*grid.ny+1))
        for i in range(grid.nx*grid.ny):
            a,n,_,z=struct.unpack_from(">IIHI",raw,10*i)
            D=max(D,n)
            S=max(S,z-a)
    values=(len(audited["levels"]),D,S)
    need(values==struct.unpack_from(">III",data,88),"computed author header fields differ")
    return {"sha256":sha256(data).hexdigest(),"computed":{"88":values[0],"92":D,"96":S},
            "stock_marker_rule_not_applied":"first 13 bytes match Siemens marker",
            "stock_major_rule_not_applied":"+64 two bytes 08",
            "unresolved_header_ranges":["[13:64]","[66:80]","[80:88]"],
            "no_native_header_written":True}


def graph_plan(data):
    v=mp0(as_reader(data),len(data))
    return {"sha256":sha256(data).hexdigest(),
            "observed_role_84":v["role"],"original_role_84_control":7,
            "observed_extent_90":v["declared_payload_extent"],
            "computed_structural_extent_90":v["computed_payload_extent"],
            "version_64_empty":not any(data[64:80]),"build_48_empty":not any(data[48:64]),
            "required_for_native_acceptance_84_90":"not proved",
            "disabled_prefix_unchanged":True}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile",action="append",required=True)
    a=p.parse_args()
    reports={}
    for item in a.profile:
        k,name=item.split("=",1)
        graph,data=profile(k,Path(name))
        reports[k]={"FEA":fea_plan(data),"MP0":graph_plan(graph)}
    print(json.dumps({"release":"NO_GO","reports":reports},indent=2,sort_keys=True))


if __name__=="__main__":
    main()
