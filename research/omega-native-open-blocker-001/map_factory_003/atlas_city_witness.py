"""Bind FEA witnesses to both actual MF002 city domains, not synthetic viewports."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
import json
from pathlib import Path
from struct import unpack_from

from atlas_mf3 import (CROSS_SHA, FEA_SHA, MP0_SHA, digest, exact_payload, get_reader,
                       levels, need, pinned)
from native_atlas_mf3 import runtime, stock_coords, symbol_branch

RD_SHA="21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108"
CTY_SHA="9ca79b4ecf9405c38b3b022f9e4469b9bfc4aa1f69b4f9c920360cf4a22dd836"
CTY_LOGICAL_SHA="4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3"


def run(repo, modules, tx):
    d=tx/"disabled"
    mp=pinned(d/"H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab",MP0_SHA)
    rd=pinned(d/"DUAL.NON_DRIVABLE.rdlogical",RD_SHA)
    fea=pinned(d/"DUAL.NON_DRIVABLE.fealab",FEA_SHA)
    cty=pinned(d/"DUAL.NON_DRIVABLE.cty.zip1lab",CTY_SHA)
    cross=pinned(tx/"private/FINAL-CROSSWALK.private.json",CROSS_SHA)
    need(unpack_from("<4s5I",cty)==(b"zip\1",3072,450,51,24,75),"unexpected one-member CTY layout")
    plain=exact_payload(cty[24:75],450)
    need(digest(plain)==CTY_LOGICAL_SHA and len(rd)==94+60*2976,"unexpected city or street layout")
    labels=[]
    for i in range(2):
        at=94+178*i
        need(unpack_from("<H",plain,at)[0]==i,"city ordinal not independent")
        labels.append(plain[at+34:at+70].partition(b"\0")[0].decode("ascii"))
    need(labels==["KHARKIV","PISOCHYN"],"unexpected city domains")
    reader=get_reader(repo)
    graph=reader.parse_mp0(mp,2976)
    cw=reader.strict_json(cross)
    need(cw["summary"]["mp0_sha256"]==MP0_SHA,"wrong crosswalk graph")
    _d,l0,_counts=next(levels(fea))
    by_xy=defaultdict(list)
    for f in l0:
        by_xy[f.unordered].append(f)
    logical=Counter(); physical=Counter(); coverage=Counter()
    controls={}; exact_seen=set()
    for item in cw["records"]:
        copies=item[-1]
        records=[]
        for pn,index,*_ in copies:
            p=graph.parcels[pn]; rid=p.names.get(index)
            if rid is None:
                continue
            need((pn,index) not in exact_seen and 0<=rid<2976,"why stale or duplicated S7")
            exact_seen.add((pn,index))
            city=unpack_from("<I",rd,94+60*rid)[0]
            ge=tuple(sorted((p.foreign if ext else p.positions)[rr]
                            for ext,rr in p.edges[index].ends))
            need(city in (0,1) and ge in by_xy,"S7 city or coordinate not present")
            records.append((city,rid,pn,index,ge))
        if not records:
            continue
        need(len(records)==len(copies) and len({(c,r,x) for c,r,*_,x in records})==1,
             "reciprocal road changes named city or geometry")
        city,rid,pn,index,ge=records[0]
        logical[city]+=1
        physical[city]+=len(records)
        coverage[city]+=int(len(by_xy[ge])==1)
        if (city==0 and (rid,pn,index)==(1106,80,24)) or (city==1 and city not in controls and len(by_xy[ge])==1):
            need(len(by_xy[ge])==1,"ambiguous geometry control")
            controls[city]=(rid,pn,index,by_xy[ge][0])
    need(logical.total()==43374 and physical.total()==44204
         and set(logical)==set(physical)==set(controls)=={0,1},"named domain completeness")
    vm,_=runtime(repo,modules)
    cities={}
    for c,(rid,pn,index,f) in sorted(controls.items()):
        result=stock_coords(vm,f)
        classification=symbol_branch(vm,f.raw[0])
        cities[labels[c]]=dict(logical_s7_associations=logical[c],physical_s7_associations=physical[c],
            matched_l0_unique_coordinate_pair=coverage[c],coverage_scope="coordinate coverage, not identity when coincident",
            cty_ordinal=c,rd_row=rid,s5_key=f"0x{(pn<<12)|index:08x}",
            fea_level=0,fea_cell=f.owner,fea_feature=f.ordinal,fea_feature_sha256=digest(f.raw),
            local_stock_coords=result,local_symbol_branch=classification)
    return dict(inputs_sha256=dict(mp0=MP0_SHA,fea=FEA_SHA,rd=RD_SHA,cty=CTY_SHA,crosswalk=CROSS_SHA),
                evidence="offline coverage plus two isolated native FEA geometry slices",
                cities=cities,live_provider=False,native_frame=False,release="NO_GO")


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for name in ("repo","modules","transaction"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(run(a.repo,a.modules,a.transaction),indent=2,sort_keys=True))
