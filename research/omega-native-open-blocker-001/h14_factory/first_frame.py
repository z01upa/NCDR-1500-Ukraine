"""Build a detached author preview and test independent first-frame boundaries."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from atlas_visibility import load_module, readback, stock_masks, update_layers
from dispatch_contract import replay as dispatch
from grid_contract import Grid, compare, stock_replay
from header_plan import fea_plan, graph_plan
from map_open import as_reader, fea, native_scale_keys, need, profile, scale_overlay
from native_points import decode_native, samples
from replay_selector import pinned, public_vm

WRITER_SHA="8d10b450be07bc9748020e86198fe808b6255be606791c4ddc1ff10c4cef227d"


def run(args):
    need(sha256(args.cell_writer.read_bytes()).hexdigest()==WRITER_SHA,"wrong cell writer")
    compiler=load_module(args.cell_writer,"pinned_fea_cells")
    text=pinned(args.modules,"NavigationRem.dll",0,"91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9")
    data=pinned(args.modules,"NavigationRem.dll",2,"f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3")
    masks=stock_masks(data)
    keys=native_scale_keys(args.rom.read_bytes())
    coordinates=stock_replay(args.modules,args.vm)
    points=decode_native(public_vm(args.vm),text)
    kinds=dispatch(args.modules,args.vm)
    report={}
    names=[arg.split("=",1)[0] for arg in args.profile]
    need(sorted(names)==["greater","kharkiv"],"both distinct authored profiles required")
    for spec in args.profile:
        ident,name=spec.split("=",1)
        graph,raw=profile(ident,Path(name))
        scaled=scale_overlay(raw,keys)
        def build():
            return update_layers(scaled,masks,compiler.emit_cells,compiler.Cell)
        built,counts=build()
        need((built,counts)==build(),"two fresh builds differ")
        readback(scaled,built,[15,1,1,1])
        hdr=fea_plan(built)
        views=[compare(Grid(*l["bounds"],*l["pitch"],*l["grid"]),coordinates)
               for l in fea(as_reader(built),len(built))["levels"]]
        decoded=samples(built,points)
        report[ident]={"FEA":hdr,"MP0":graph_plan(graph),"two_rebuilds_match":True,
                       "viewport_checks":sum(map(len,views)),"geometry_samples":decoded,
                       "authored_type20_by_layer":counts,"native_open":False,
                       "native_optical_read":False,"native_inflate":False,
                       "render_dispatch_requires_correct_geometry_kind":True,
                       "display_submitted":False,"first_frame":False}
        if args.output_lab:
            with (args.output_lab/(ident+".FIRST-FRAME.NON_DRIVABLE.fealab")).open("xb") as f:
                f.write(built)
    return {"release":"NO_GO","profiles":report,"stock_kind_switch":kinds}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("modules","rom","vm","cell-writer"):
        p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--profile",action="append",required=True)
    p.add_argument("--output-lab",type=Path,help="existing directory, disabled .fealab only")
    print(json.dumps(run(p.parse_args()),indent=2,sort_keys=True))
