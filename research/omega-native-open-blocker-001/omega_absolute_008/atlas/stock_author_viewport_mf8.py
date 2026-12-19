"""Actual 007 held dual-city FEA: new viewport modes to stock line commands, not pixels."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys

from stock_fea_polygon_mf8 import BASE, TREE, PINS, View, digest, hx, need

FEA = "26f07286a00963867ea1ed057cc3c73ca1532f47c7c5ea0a9b22136ed78b8119"
MP0 = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"

def live_test(repo,modules,held):
    root=repo/TREE
    for name,pin in PINS.items():
        need(hx((root/name).read_bytes())==pin,"wrong stock replay helper")
    sys.path[:0]=[str(root/x) for x in ('omega_absolute_005','omega_absolute_006','omega_absolute_007/subsystem')]
    from atlas_fea_paths_mf5 import (load,stop_before_allocation,stock_xy,display_prefix,style,consume_runs,
                                     runs, SCREEN_BREAK, PEN_UP)
    from stock_geometry_commands_mf7 import framing
    from stock_ddi_pixels_mf7 import runtime, command, COMMAND
    from fea_verify_mf6 import verify
    m3,*_=load(repo)
    data=(held/"GRAPH-DISPLAY.NON_DRIVABLE.fealab").read_bytes()
    mp0=(held/"GEO-BASIS.NON_DRIVABLE.mp0lab").read_bytes()
    proof=json.loads((held/"GRAPH-DISPLAY-RECEIPT.json").read_bytes())
    need(hx(data)==FEA and hx(mp0)==MP0 and proof['status']=='BLOCKER 001 / NO_GO'
         and proof['artifacts']['GRAPH-DISPLAY.NON_DRIVABLE.fealab']['sha256']==FEA
         and proof['artifacts']['GEO-BASIS.NON_DRIVABLE.mp0lab']['sha256']==MP0
         and not proof['any_navigation_permission'], "foreigner or enabled input rejected")
    rows,_,_=verify(data)
    vm,_=m3.runtime(repo,modules)
    q,qt=runtime(repo,modules,'gdisub.dll')
    positive={}
    for level in (1,2,3):
        # First bounded multistroke row, stable physical reader order; no coordinate-only graft.
        r=next(r for r in rows if r.level==level and r.kind==190 and
               2<=len(r.points)<=4 and sum(map(len,r.points))<=12)
        h,off,hsteps=stop_before_allocation(vm,r.raw,r.mask & -r.mask)
        n=struct.unpack_from('<I',h,4)[0]
        xy,dec=stock_xy(vm,r.raw[off:],n,h)
        need(runs(xy)==r.points,"native stroke boundaries disagree with full FEA readback")
        only=tuple(x for x in xy if x!=PEN_UP)
        dx=max(x for x,y in only)-min(x for x,y in only)
        dy=max(y for x,y in only)-min(y for x,y in only)
        span=max(dx,dy)
        need(span>0,"degenerate witness")
        obj=display_prefix(vm,h)
        sty,steps=style(vm,h,obj)
        geom={}
        for mode,shift,magn,turn in (
            ("normal",(0,0),1,0),("pan",(max(1,span//8),-max(1,span//6)),1,0),
            ("double_scale",(0,0),2,0),("quarter_turn",(0,0),1,1),
            ("half_turn",(0,0),1,2),("three_quarter_turn",(0,0),1,3),
        ):
            view=View(only,pan=shift,magnification=magn,quarters=turn)
            projected,project_steps=view.vertices(vm,only)
            it=iter(projected)
            wire=tuple(SCREEN_BREAK if p==PEN_UP else next(it) for p in xy)
            need(next(it,None) is None,"lost projected point")
            sl=runs(wire,SCREEN_BREAK)
            need(tuple(map(len,sl))==tuple(map(len,r.points)),"pan or rotate merged a stroke")
            boundary=consume_runs(vm,obj,sty,wire)
            bounds=[]
            for part in sl:
                out=command(q,qt,part,False,True)
                wire_bytes=q.read(COMMAND,4*len(part)+2)
                need(hx(wire_bytes)==out['command_payload_sha256'],"observed Q2 stores not exact coordinates")
                bounds.append(dict(bytes_written=len(wire_bytes),command_sha256=hx(wire_bytes),
                                   frame_prefix=framing(q,wire_bytes)))
            merged=tuple(t for part in sl for t in part)
            wrong=command(q,qt,merged,False,True)
            wrong_n=4*len(merged)+2
            need(sum(x["bytes_written"] for x in bounds)-wrong_n==2*(len(bounds)-1),
                 "flattening did not remove real stroke terminators")
            geom[mode]=dict(actual_projection_sha256=digest(projected),native_projection_steps=project_steps,
                            native_line_wrapper=boundary,stock_q2_command_fragments=bounds,
                            flattened_control=dict(bytes_written=wrong_n,sha256=wrong["command_payload_sha256"],
                                                   lost_native_stroke_terminators=len(bounds)-1),
                            actual_pixels=False)
        need(len(set(x['actual_projection_sha256'] for x in geom.values()))==len(geom),
             "viewport controls did not discriminate")
        positive[str(level)]=dict(cell=r.cell,record=r.index,mask=r.mask,kind=r.kind,record_sha256=hx(r.raw),
                                  original_header_steps=hsteps,stock_coordinates=dec,style_steps=steps,
                                  modes=geom)
    return dict(schema="mf8-held-author-fea-viewport-q2-v1",base_commit=BASE,held_fea_sha256=FEA,
                held_mp0_sha256=MP0,source_candidate_context=proof["candidate_context_sha256"],
                profiles=positive,mode_case_count=sum(len(v["modes"]) for v in positive.values()),
                backend_submit_observed=False,backend_pixels_observed=False,
                stock_atlas_or_cid_frame=False,actual_native_open=False,
                release="BLOCKER 001 / NO_GO")

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('repo','modules','held'):
        p.add_argument(name,type=Path)
    print(json.dumps(live_test(**vars(p.parse_args())),sort_keys=True))
