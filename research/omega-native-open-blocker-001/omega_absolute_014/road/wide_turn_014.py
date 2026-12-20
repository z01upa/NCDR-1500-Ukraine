#!/usr/bin/env python3
"""Supplementary degree-eight continuation witness for the same detached compiler."""
from argparse import ArgumentParser
import json
from pathlib import Path
import subprocess
import sys

import author_turn_014 as author

FIXTURE = "AUTHOR-WIDE-FIXTURE-014.json"
PIN = "906e216712e36a054013890e4786890ae643f1215ec8451d38abbd76534ee8a2"
EXPECTED = {
    ("HUB","E7","E3"),("HUB","E0","E7"),("HUB","E6","E0"),("HUB","E6","E1"),
    ("HUB","E6","E2"),("HUB","E6","E3"),("HUB","E6","E4"),("HUB","E6","E5"),
}


def new_object():
    b=Path(__file__).with_name(FIXTURE).read_bytes()
    author.need(author.sha(b)==PIN,"wrong wide fictional fixture")
    return json.loads(b)


def run(repo,modules):
    A=author
    A.need(subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                   text=True,timeout=30).strip()== A.BASE,"expected exact OMEGA 013 checkout")
    g=A.compile_graph(new_object())
    A.need(set(g.pairs)==EXPECTED,"wide explicit expected relation set changed")
    A.need(g.physical_rows("A")==("HUB",None,
                                  "END0","END1","END2","END3","END4","END5","END6","END7"),
           "continued 10-byte row incorrectly counted as a physical head")
    typ=A.exact_helper(repo,"omega_absolute_012/road/typed_incidence_012.py","omega014_wide_typ")
    succ=A.exact_helper(repo,"omega_absolute_011/navigation/native_successor_011.py","omega014_wide_succ")
    delta=A.exact_helper(repo,"omega_absolute_013/road/turn_delta_013.py","omega014_wide_delta")
    rt=A.helper_runtime(succ.load_turn(repo),succ,repo,modules)
    base={}; variants={}; plans={}
    initial=A.body_baseline(g,"A")
    expected=A.readback(g,"A",initial,initial,())
    control=A.native_case(g,"A",initial,expected,rt,succ,delta,typ,same_xy=False)
    for order in ("A","B"):
        raw=base[order]=A.body_baseline(g,order)
        plan=plans[order]=A.bind_plan(g,order,raw)
        made=A.edit(g,order,raw,plan)
        old=A.u16(made,16)
        s4=made[old:old+20]
        A.need(s4[0]==8 and s4[1]==(0xaa if order=="A" else 0x55),
               "wide S4 degree or physical reversed-side byte differs")
        A.need(sum(bool((old ^ new)&0x80) for _,old,new in plan.changes)==1,
               "bit 7 was omitted or applied to the wrong candidate")
        expected=A.readback(g,order,made,raw,EXPECTED)
        native=A.native_case(g,order,made,expected,rt,succ,delta,typ,same_xy=False)
        inc=typ.parse_page(made)
        A.need(0 in inc.heads and not 1 in inc.heads and inc.counts[4]==10 and len(inc.heads)==9,
               "independent reader changed wide continuation extent")
        variants[order]={"baseline_sha256":A.sha(raw),"authored_sha256":A.sha(made),
                         "wide_head_side_byte":s4[1],"physical_rows_S4":inc.counts[4],
                         "real_heads_S4":len(inc.heads),"byte_edits":plan.changes,"native":native}
    A.need(variants["A"]["native"]["forward_excluded"]==variants["B"]["native"]["forward_excluded"]
           and variants["A"]["native"]["reverse_excluded"]==variants["B"]["native"]["reverse_excluded"],
           "wide fixture exclusions changed under slot permutation")
    wrong=bytearray(base["A"])
    # Bit 7 from HUB cannot be applied to the other end of E3, END3's singleton.
    wrong[A.u16(wrong,20)+14*3+4] |= 0x80
    negatives={
        "other_end_bit_7":A.check_rejected(lambda:A.readback(g,"A",bytes(wrong),base["A"],EXPECTED),
                                          "local mask contains out-of-scope slot"),
        "stale_order_across_wide_continuation":A.check_rejected(
            lambda:A.edit(g,"B",base["B"],plans["A"]),"stale ordering or baseline SHA for physical edits"),
    }
    return {"schema":"omega014-wide-author-turn-receipt-v1","scope":A.SYNTHETIC,"status":A.HOLD,
            "base_git":A.BASE,"fixture_sha256":PIN,"baseline":control,"variants":variants,
            "negative":negatives,"live_route_or_permissions_proven":False}


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--repo",required=True,type=Path)
    parser.add_argument("--modules",required=True,type=Path)
    a=parser.parse_args()
    try:
        report=run(a.repo.resolve(),a.modules.resolve())
    except (OSError,ValueError) as e:
        parser.exit(2,"wide_turn_014: "+str(e)+"\n")
    sys.stdout.buffer.write(author.wire_json(report))


if __name__=="__main__":
    main()
