#!/usr/bin/env python3
"""Run positive and negative client controls on actual freshly generated OMEGA 014 bytes."""
from argparse import ArgumentParser
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

import map_factory_014 as mf


def exercise(root, original):
    root = mf.plain(root)
    got = mf.held_report(root)
    mf.need(got["profile"] == "campaign", "full private campaign needed for controls")
    w = root / mf.PRIVATE
    road = mf.strict_load((w / "typed-rebinding" / mf.REMAP).read_bytes())
    addresses = mf.strict_load((w / "resources" / mf.ADDRESS_QUERIES).read_bytes())
    corners = mf.strict_load((w / "typed-rebinding" / mf.CORNERS).read_bytes())
    a,b = road["layout_a_sha256"],road["layout_b_sha256"]
    ag = addresses["fictional_graph_sha256"]
    cg = corners["fictional_corner_graph_sha256"]
    h,e,s,x,y = next(row for row in road["slots"] if row[3] != row[4])

    def execute(action, expected=0, where=root, *args):
        p = subprocess.run([sys.executable,"-B",str(mf.HERE / "map_factory_014.py"),
                            action,"--output",str(where),*map(str,args)],
                           capture_output=True, timeout=45)
        mf.need(p.returncode == expected, f"{action} failed control: {p.stderr.decode()}")
        return p

    def query(mode, src, expected=0, *args, where=root):
        return execute("query-binding",expected,where,"--binding",mode,"--source-sha256",src,*args)

    def key(other, which_slot, which_head=h):
        return ("--target-sha256",other,"--head",which_head,"--edge",e,
                "--side",s,"--slot",which_slot)

    def check_reject(p, why):
        mf.need(not p.stdout and why.encode("ascii") in p.stderr, "wrong rejection boundary")
        return {"exit":p.returncode,"reason":why}

    fwd = mf.strict_load(query("road-slot",a,0,*key(b,x)).stdout)
    bwd = mf.strict_load(query("road-slot",b,0,*key(a,y)).stdout)
    mf.need((fwd["destination_slot"], bwd["destination_slot"]) == (y,x) and
            fwd["licenses_access"] is bwd["licenses_access"] is False,
            "bidirectional physical slot consumer disagrees with actual typed fixture")
    stale_slot = check_reject(query("road-slot",a,2,*key(b,y)),
                              "physical key or source slot belongs to a different layout")
    wrong_graph = check_reject(query("road-slot",mf.GRAPH,2,*key(b,x)),
                                "exact source/target fictional page identities required")
    addr = mf.strict_load(query("address-fixture",ag).stdout)
    mf.need(addr["exact_offline_queries"] == addresses and len(addr["pages"]) == 2,
            "materialized S8 body contains different address evidence")
    addr_wrong = check_reject(query("address-fixture",mf.GRAPH,2),
                               "address graph is absent, ambiguous or belongs to another profile")
    def corner(o,t,src=cg,expected=0):
        return query("corner-fixture",src,expected,"--owner",o,"--target-owner",t)
    cpos = mf.strict_load(corner(0,2).stdout)
    cneg = mf.strict_load(corner(2,0).stdout)
    cok, cback = (mf.strict_load(corner(o,t).stdout) for o,t in ((0,1),(1,0)))
    mf.need(cpos["record"] is not None and cneg["record"] is None
            and cok["record"][1] != cback["record"][1],
            "explicit directed corner consumer invented reverse visibility or reused a head")
    cwrong = check_reject(corner(0,2,ag,2), "corner query requires exact separate graph")
    hpair = mf.strict_load(query("held",mf.GRAPH).stdout)
    vpair = mf.strict_load(query("preview-200k",mf.GRAPH).stdout)
    mf.need(hpair["members"][mf.PAIR_MP0] == vpair["members"][mf.PAIR_MP0]
            and hpair["members"][mf.PAIR_FEA] != vpair["members"][mf.COARSE_FEA]
            and hpair["held_navigation_resource_replaced"] is vpair["held_navigation_resource_replaced"] is False,
            "separate graphic output substituted a role")
    visual_wrong = check_reject(query("preview-200k",mf.prior.OLD_GRAPH,2),
                                 "visual binding requires exact strict MP0")
    with TemporaryDirectory(prefix="omega014-actual-controls-",dir=root.parent) as tmp:
        copy = Path(tmp) / "tampered.NON_DRIVABLE"
        shutil.copytree(root, copy)
        f = copy / mf.PRIVATE / "road" / mf.ROAD_OUT / mf.ROAD_PAGES["B"]
        raw = f.read_bytes()
        f.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        tampered = check_reject(query("road-slot",a,2,*key(b,x),where=copy),
                                 "actual completed stage bytes differ: road")
        never = Path(tmp) / "never-published.NON_DRIVABLE"
        cannot = mf.strict_load(execute("release-guard",3,never).stdout)
        mf.need(cannot["release"] == mf.NO_GO and not never.exists(), "held fixture exposed a release path")
    p = execute("compare",2,root,"--other",root)
    same = check_reject(p, "two independently created private outputs required")
    forged = None
    if original is not None:
        iso=mf.plain(original)
        _, digest = mf.INPUT_FILES["benelux"]
        mf.pinned(iso,digest,mf.INPUT_FILES["benelux"][0])
        stor = mf.strict_load((w/"storage"/"exact-stdout.receipt.json").read_bytes())
        nav = mf.strict_load((w/"navigation"/"exact-stdout.receipt.json").read_bytes())
        stor["versions"][1]["snapshots"][1]["mp0_window"]["sha256"] = "0" * 64
        try:
            mf.original_binding(iso,stor,nav)
        except ValueError as ex:
            mf.need(str(ex) == "pre/post remount guest data did not match exact original bytes", str(ex))
            forged = {"rejected":True,"wrong_guest_digest_replaced_in_private_object_only":True}
        else:
            raise ValueError("forged post-remount window passed")
    return {"schema":"omega014-observed-compiler-controls-v1","road_roundtrip":[fwd,bwd],
            "stale_slot":stale_slot,"foreign_road_graph":wrong_graph,"address_foreign_graph":addr_wrong,
            "asymmetric_corner":[cpos,cneg,cok,cback],"corner_foreign_graph":cwrong,
            "old_visual_graph":visual_wrong,"tampered_actual_road":tampered,
            "same_output_rejected":same,"negative_optical_receipt":forged,
            "release_guard_exit":3,"gates_promoted":[],"release":mf.NO_GO}


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--original",type=Path)
    args=parser.parse_args()
    try:
        sys.stdout.buffer.write(mf.obj_bytes(exercise(args.output,args.original)))
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as ex:
        parser.exit(2,f"OMEGA 014 HOLD control: {ex}\n")
