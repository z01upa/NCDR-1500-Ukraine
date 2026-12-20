#!/usr/bin/env python3
"""Join exact private FNT to acceptance-neutral frames of the real held map.

Reads the prior immutable published generation under the held store. Emits
only a statistics/lineage receipt. Font bytes and raster bytes stay private.
Neither glyph reading nor the diagnostic camera exercises the OEM runtime.
"""
from argparse import ArgumentParser
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"integration"))

from lab_build_018 import Store,SCOPE,encode,parse,read,read_outputs,require,sha
from map_factory_018 import context
import road_stages_018 as road
import resource_stages_018 as addresses


def run(base17,base16,held,font):
    a,b,gfx=context(base17,base16)
    from atlas_scene_017 import compile_scene,font_oracle
    from compose_017 import compose
    from scene_read_017 import FEA_NAME, LINEAGE_NAME, read_fea
    blob=read(font,6663)
    oracle,args=font_oracle(b,blob)
    generation,root,receipt=Store(held,create=False).current()
    parts=root/"stages"
    def stage(name):
        return read_outputs(parts/name,receipt["stages"][name]["files"])
    raw_route=stage("route")[gfx.ROUTE_PLAN]
    route=parse(raw_route)
    result={}
    for lay in ("a","b"):
        r=road.open_road(a,stage("mp0-"+lay))
        n=addresses.names_read(r,stage("names-"+lay))
        prior=stage("fea-"+lay)
        proof,lineage=gfx.verify(r,n,prior)
        src,rendered=compile_scene(b,r,n,font_blob=blob,label_policy=proof["label_policy"])
        require(rendered[FEA_NAME]==prior[FEA_NAME] and parse(rendered[LINEAGE_NAME])==lineage and
                src["font"]==oracle,"font application modified wire FEA or source binding")
        comparisons=[]
        for x,y in zip(src["frame_proofs"],proof["frames"],strict=True):
            keys=("scale","level","slot_bit","turn_degrees","camera","preview_extent","road_pixels","line_fragments")
            require(all(x[k]==y[k] for k in keys),"font substitution changed geometry/camera")
            require([(t["text"],t["secondary_anchor"],t["pixel_anchor"]) for t in x["labels"]]==
                    [(t["text"],t["secondary_anchor"],t["pixel_anchor"]) for t in y["labels"]],
                    "font substitution changed type195 text anchors")
            if x["scale"]==200000:
                require(x["text_pixels"]>y["text_pixels"]>0 and x["sha256"]!=y["sha256"],
                        "private FNT did not actually contribute to visible labels")
            else:
                require(x["text_pixels"]==y["text_pixels"]==0 and x["sha256"]==y["sha256"],
                        "font created pixels outside proven label scales")
            comparisons.append({**{k:x[k] for k in keys},
                                "diagnostic_3x5_text_pixels":y["text_pixels"],
                                "exact_FNT_text_pixels":x["text_pixels"],
                                "exact_FNT_frame_sha256":x["sha256"]})
        f,camera,w=gfx.overlay_witness(r,n,prior,route,lay.upper())
        require(camera is not None and w is not None,"not the qualified shared-route diagnostic")
        bitmap,style=compose(f,scale=200000,turn=0,center=tuple(camera["camera"]),
                             extent=camera["preview_extent"],route_strokes=w["strokes"],**args)
        base_overlay=parse(stage("overlay")[gfx.OVERLAY])["layouts"][lay]
        require(style["route_pixels"]==base_overlay["pixels"] and
                style["endpoint_marker_pixels"]==base_overlay["endpoint_marker_pixels"] and
                style["text_pixels"]>camera["text_pixels"] and sha(bitmap)==style["sha256"] and
                style["sha256"]!=base_overlay["image_sha256"],
                "actual typed route overlay geometry changed during font test")
        result[lay]={"edition_sha256":r["edition_sha256"],"road_revision_sha256":r["revision_sha256"],
                     "source_lineage_rows":len(lineage["features"]),
                     "unchanged_FEA_sha256":sha(rendered[FEA_NAME]),"cameras":comparisons,
                     "overlay":{"map_sha256":sha(bitmap),"labels_pixel_count":style["text_pixels"],
                                "route_pixel_count":style["route_pixels"],
                                "endpoint_pixel_count":style["endpoint_marker_pixels"],
                                "clipped_stored_metric_units":w["clipped_stored_metric_units"]}}
    require(result["a"]["cameras"]==result["b"]["cameras"] and
            result["a"]["overlay"]==result["b"]["overlay"],"display font varied with physical layout")
    return {"schema":"omega018-held-fnt-route-render-compare-v1","status":SCOPE,
            "actual_factory_generation":generation,"font":oracle,"layouts":result,
            "font_bytes_exported":False,"raster_bytes_exported":False,"live_atlas":False,
            "native_font_selection":False,"physical_frame":False,"gates_promoted":[]}


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    for name in ("base17","base16","store","font"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args(argv)
    try:
        r=run(a.base17,a.base16,a.store,a.font)
    except (OSError, ValueError, TypeError, KeyError, ImportError, subprocess.SubprocessError) as exc:
        p.exit(2,"held font proof refused: "+str(exc)+"\n")
    sys.stdout.buffer.write(encode(r))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
