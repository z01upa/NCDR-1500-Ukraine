"""Independent native local checks of the actual complete held FEA produced by the 007 compiler."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys
import zlib

from graph_lod_mf7 import BASE,HELD_FEA,HELD_MP0,PROOF,STAGE,frozen_module,h,need

HELP={
  "omega_absolute_005/atlas_fea_paths_mf5.py":"20492768da61cd5aa47d2f8d3a2e5df2159c98a39ef9046d863b9bd884315bf7",
  "map_factory_003/native_atlas_mf3.py":"ae95622aee552b2c8070793fbb492b90b5c733f61a28e4873a6c729ca5d9e66d",
  "map_factory_004/atlas_graph_lane_mf4.py":"029f699a01e9e210936a4a1e702c665de89503a4e41ef96f358fe72af609d80b",
  "h22_process/author_bitstream.py":"bda62747dc5d3762126f6b7f8ef51e3af70f71d52b1b603aabacedb45fdc7b86",
  "h13_factory/cell_open.py":"1d54abf809720308be8421802a5669239124e750757fc5f4cbdfc32e2328389b",
}
LAYOUT=(4,3,2,4)
MP0="d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"


def witnesses(rows,blob):
    """Select the first bounded exact predeclared shape of each kind per level."""
    out={}
    for level in (1,2,3):
        local=[r for r in rows if r.level==level]
        west,south,east,north,dx,dy,nx,ny,_,_=struct.unpack_from(">10i",blob,100+76*level)
        # Locate source-independent *internal* seams using the physical level
        # descriptor, not merely the declared bounding box of the row.
        seam=lambda p: ((west<p[0]<east and (p[0]-west)%dx==0) or
                        (south<p[1]<north and (p[1]-south)%dy==0))
        for name,rule in (
            ("singleton_stroke",lambda r:len(r.points)==1),
            ("retained_turn",lambda r:any(len(t)>2 for t in r.points)),
            ("pen_up_multi_stroke",lambda r:2<=len(r.points)<=16),
            ("internal_cell_seam",lambda r:any(seam(t[0]) or seam(t[-1]) for t in r.points)),
        ):
            matches=[r for r in local if rule(r) and sum(map(len,r.points))<=100]
            if matches:
                out[level,name]=matches[0]
    return out


def run(repo, modules, held):
    need(held.is_dir() and not held.is_symlink(),"missing private disabled FEA output")
    meta=json.loads((held/PROOF).read_bytes())
    blob=(held/HELD_FEA).read_bytes()
    mp0=(held/HELD_MP0).read_bytes()
    need(meta["status"]=="BLOCKER 001 / NO_GO" and meta["source_release"]==BASE and
         meta["schema"]=="omega007-integrated-pinned-graph-and-typed-lod-v1" and
         h(mp0)==MP0==meta["artifacts"][HELD_MP0]["sha256"] and
         h(blob)==meta["artifacts"][HELD_FEA]["sha256"] and
         not any(blob[:88]),"unexpected output, wrong digest, or enabled FEA")
    decode=frozen_module(repo,"omega_absolute_006/fea_verify_mf6.py")
    rows,spans,wire=decode.verify(blob)
    root=repo/STAGE
    for rel,want in HELP.items():
        need(h((root/rel).read_bytes())==want,"supporting native harness changed: "+rel)
    sys.path[:0]=[str(root/x) for x in ("omega_absolute_005","h22_process","h21_process")]
    from atlas_fea_paths_mf5 import load,observe_original
    m3,choose,*_=load(repo)
    from cell_open import audit,stock_parser
    from map_open import as_reader
    from author_bitstream import unpack_zmember
    vm,_=m3.runtime(repo,modules)
    fp={"native_context":"isolated SH-4 instructions under pinned PyPcode 3.3.3",
        "harness_sha256":m3.VM_SHA,
        "rom_sections":[{"module":name,"section":i,"sha256":pin} for name,i,_,_,pin in m3.SIZES]}
    norr=(modules/"NavigationRem.dll"/"section_0.bin").read_bytes()
    nav_data=(modules/"NavigationRem.dll"/"section_2.bin").read_bytes()
    decoder=stock_parser(type(vm).__base__,norr)
    gates=m3.header_gate(vm,blob[:92])
    need(gates["decision"]=="MAGIC_MISMATCH","held FEA must remain disabled")
    selectors=choose(m3,vm,blob)
    need(selectors["mapping_count"]==39 and selectors["graph_lane_eligible_count"]==12,
         "scope selection differs on compiled FEA")
    bad=bytearray(blob)
    struct.pack_into(">I",bad,140,49_999_999)
    miss=m3.select(vm,bad)
    need(miss["valid_assignments"]==36 and all(row[0] is None for row in miss["as_levels"]),
         "negative one-key selector did not discriminate")
    rings=audit(as_reader(blob),len(blob),decoder)
    specimens=witnesses(rows,blob)
    need({key[0] for key in specimens}=={1,2,3} and any(k[1]=="internal_cell_seam" for k in specimens),
         "expected bounded real patterns missing")
    material=[]
    test_bits=Counter()
    mask_first=(0,4,7,9)
    for (level,name),r in sorted(specimens.items()):
        bits=m3.mask_slots(vm,r.raw,nav_data)
        starts=mask_first[level]
        valid=bits["tested_all_profile_slots"][starts:starts+LAYOUT[level]]
        need(valid==[bool(r.mask&(1<<i)) for i in range(LAYOUT[level])],"wrong stock mask bit at reached scale")
        bit=r.mask & -r.mask
        ev=observe_original(vm,r.raw,bit)
        need([q["count"] for q in ev["stock_run_slices"]]==[len(t) for t in r.points],
             "native draw argument slices differ from actual FEA source strokes")
        material.append({"level":level,"cell":r.cell,"row":r.index,"case":name,
                         "actual_shape_mask":r.mask,"active_slots":valid,"native":ev})
        test_bits["eligible"]+=sum(valid);test_bits["ineligible"]+=len(valid)-sum(valid)
    need(test_bits["ineligible"]>0,"all descriptor routes cannot stand in for a negative mask filter")
    mapped=tuple((at,at+size) for _,_,at,size,_ in m3.SIZES)
    class Guard(type(vm)):
        def put(self,at,data):
            need(not any(at<y and x<at+len(data) for x,y in mapped),"touch original mapped ROM")
            super().put(at,data)
    def new():
        x=Guard(vm.rom)
        x.base=m3.NAV
        return x
    inflated=[]; held_large=[]; raw=[]
    for level,i,a,b,n,count in spans:
        if not n:
            continue
        cell=blob[a:b]
        if len(cell)==n:
            raw.append({"level":level,"cell":i,"bytes":n,"sha256":h(cell)})
        elif n>65535 or len(cell)>65535:
            plain=zlib.decompress(cell)
            need(len(plain)==n,"independent large output extent")
            held_large.append({"level":level,"cell":i,"bytes":n,"packed":len(cell),
                               "wire_sha256":h(cell),"independent_plain_sha256":h(plain),
                               "reason":"exceeds inherited native direct-ABI harness extent; not a Siemens size limit"})
        else:
            got=unpack_zmember(new,m3.OUT,m3.STACK,cell,n)
            need(got["output_sha256"]==h(zlib.decompress(cell)),"native read/decompress differs")
            inflated.append({"level":level,"cell":i,"record_count":count,**got})
    need(inflated and held_large and raw,"expected exercised compressed/large/raw domains")
    return {"schema":"omega007-full-held-lod-native-local-v1","status":"BLOCKER 001 / NO_GO",
            "base_commit":BASE,"full_mp0_sha256":h(mp0),"disabled_fea_sha256":h(blob),
            "received_context_sha256":meta["candidate_context_sha256"],
            "stock_runtime":fp,"stock_header_gate":gates,"actual_local_selector":selectors,
            "negative_single_scale_key_valid_assignments":miss["valid_assignments"],
            "native_stock_directory_probes":rings,"scale_visibility_mask_slot_branch_counts":dict(test_bits),
            "actual_geometry_argv_only":material,"actual_native_inflate_leaves":inflated,
            "actual_larger_cells_independent_only":held_large,"actual_raw_cells":raw,
            "native_full_file_provider_and_renderer":False,"native_draws_or_pixels":False,
            "no_oem_auth_or_headers_changed":True,"iso_created":False}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for f in ("repo","modules","held"):
        p.add_argument("--"+f,type=Path,required=True)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
