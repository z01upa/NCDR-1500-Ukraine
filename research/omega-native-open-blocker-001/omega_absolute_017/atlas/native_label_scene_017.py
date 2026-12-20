#!/usr/bin/env python3
"""Check actual emitted, valid 017 label rows through unchanged numeric leaves.

The private native test object is ordinary scratch, never an OEM provider,
live window, authentic graphics surface or W32A substitute. All inputs except
the published toy scene remain private; stdout has hashes and normal operands.
"""
from argparse import ArgumentParser
from pathlib import Path
import subprocess
import struct
import sys

from atlas_scene_017 import exact_repo, load_exact, road_roles
from scene_read_017 import BASE,TREE,NO_GO,encoded,require,open_compiled,sha

OLD=Path(TREE)/"omega_absolute_015/atlas/atlas_l15.py"
PIN="b20a6197062e600db13720ec8571b4f3d535edb651c97a05192a53d7174593e2"


def component(repo, r14, original, modules, road, pack, scene):
    exact_repo(repo)
    r,p=road_roles(road,pack)
    receipt,_,rows=open_compiled(scene,road=r,pack=p)
    l15=load_exact(repo/OLD,PIN,"_atlas17_frozen_label_leaf")
    f5,tl,v,controls=l15.load_inputs(r14,modules,original)
    emitted=[]
    for f in rows:
        if f.kind!=195:
            continue
        for turn in (0,1):
            vport=l15.viewport(f.b,1024,turn,f5)
            queue,obs,_=l15.source_packet(v,f5,tl,f.raw,vport)
            too_long=len(f.label)>6
            require((queue is None)==too_long,"label queue differs from known reviewed numeric branch")
            if not too_long:
                require(queue[-1]==f.label and queue[:2]==vport[1](f.b)
                        and queue[:2]!=vport[1](f.a) and obs["native_queue_intake"]["text_intake_prefix"],
                        "actual emitted short two-absolute-anchor row rejected by numeric intake")
            else:
                require(obs["native_queue_intake"] is None and not obs["native_layout"]["queue_called"],
                        "overlength title reached unconfirmed queue")
            emitted.append({"wire_sha256":sha(f.raw),"type195":True,"level":f.level,"cell":f.cell,
                            "name":f.label.decode("ascii"),"turn_degrees":turn*90,
                            "host_view_anchor_from_second_point":list(queue[:2]) if queue else None,
                            "numeric_style":queue[2] if queue else None,"first_projection_different":True,
                            "native_queue_prefix_observed":not too_long,"overlength_normal_rejected":too_long})
    _,_,_,normal,_=controls[0]
    expected=struct.unpack_from(">2i",normal,len(normal)-8)
    packet, obs, _=l15.source_packet(v,f5,tl,normal,l15.viewport(expected,1024,0,f5))
    require(packet is not None and obs["native_queue_intake"]["text_intake_prefix"],
            "separate exact original ordinary type195 positive control must pass")
    require(len(emitted)==receipt["type195_titles"]*2,"wrong actual title count")
    return dict(schema="omega017-ordinary-local-numeric-label-intake-v1",release=NO_GO,base_commit=BASE,
                edition_sha256=r["edition_sha256"],revision_sha256=r["revision_sha256"],
                source_fea_sha256=receipt["files"]["SCENE.NON_DRIVABLE.fealab"]["sha256"],
                label_policy=receipt["label_policy"],typed_label_checks=emitted,original_component_control=True,original_wire_sha256=sha(normal),
                live_graphics_provider=False,live_atlas=False,native_glyph_pixels=0,
                media_created=False,physical_acceptance=False,gates_promoted=[])


def verify_pair(repo,r14,original,modules,road,pack,long_scene,short_scene):
    r,p=road_roles(road,pack)
    a,_,long=open_compiled(long_scene,road=r,pack=p)
    b,_,short=open_compiled(short_scene,road=r,pack=p)
    require(a["label_policy"]=="full-name" and b["label_policy"]=="reviewed-first-word",
            "need the paired author label policies")
    require(len(long)==len(short) and a["edition_sha256"]==b["edition_sha256"],
            "template label change mixed graphs")
    for u,v in zip(long,short,strict=True):
        if u.kind==190:
            require(u==v,"short labels changed a stroke")
        else:
            require(u.raw[:17]==v.raw[:17] and u.raw[-16:]==v.raw[-16:]
                    and u.label.split()[0]==v.label and len(u.label)>6 and len(v.label)<=6,
                    "not a normal title-only paired intervention")
    p1=component(repo,r14,original,modules,road,pack,long_scene)
    p2=component(repo,r14,original,modules,road,pack,short_scene)
    longs=p1["typed_label_checks"]
    shorts=p2["typed_label_checks"]
    require(len(longs)==len(shorts)>0 and all(x["overlength_normal_rejected"] and
            y["native_queue_prefix_observed"] and x["turn_degrees"]==y["turn_degrees"] and
            x["name"].split()[0]==y["name"] for x,y in zip(longs,shorts,strict=True)),
            "title-only visibility difference not reproduced")
    return {"schema":"omega017-paired-title-normal-leaf-v1","release":NO_GO,
            "base_commit":BASE,"same_typed_geometry":True,"line_count_preserved":sum(f.kind==190 for f in long),
            "only_title_payload_varies":True,"gates_promoted":[],"live_atlas":False,"media_created":False,
            "long_title_rejected_cases":len(longs),"short_title_queue_prefix_cases":len(shorts),
            "complete_native_glyph_or_surface":False,"full_title_control":p1,"short_title_control":p2}


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    for k in ("repo","repo-014","original","modules","road-layout","resource-pack","scene"):
        p.add_argument("--"+k,required=True,type=Path)
    p.add_argument("--paired-scene",type=Path,help="private short-title positive alongside full-title negative")
    a=p.parse_args(argv)
    try:
        args=(a.repo,a.repo_014,a.original,a.modules,a.road_layout,a.resource_pack,a.scene)
        d=verify_pair(*args,a.paired_scene) if a.paired_scene else component(*args)
        sys.stdout.buffer.write(encoded(d))
    except (OSError,ValueError,TypeError,KeyError,ImportError,subprocess.SubprocessError) as e:
        p.exit(2,"OMEGA 017 LABEL COMPONENT HOLD: "+str(e)+"\n")


if __name__=="__main__":
    main()
