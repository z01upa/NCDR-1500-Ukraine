"""Compile held BRIDGES/TERRACE/SWITCHBACK A/B and compare actual resource bytes."""
from argparse import ArgumentParser
from pathlib import Path
import json
import sys

import region_pack_019 as r
import zone_dependency_019 as zone


def roles_report(base18,base17,base16,*,modules=None):
    r.context(base18,base17)
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"road"))
    from profile_019 import make_region
    from mp0_container_018 import compile_profile
    import osm_bridge_018 as bridge
    a=base18/r.TREE/"omega_absolute_018/road"
    bridge_source,_=bridge.reviewed_fictional(bridge.parse_osm((a/"FICTIONAL-BRIDGES-018.osm").read_bytes()),
                     json.loads((a/"FICTIONAL-BRIDGES-018.json").read_bytes()))
    candidates = (("BRIDGES",bridge_source,r.bridge_spec), *(
        (f"{variant.upper()}{count}",make_region(count,variant,base18=base18)[3],
         lambda road, variant=variant:r.terrace_spec(road,variant=variant))
        for count,variant in ((2,"terrace"),(3,"terrace"),(4,"switchback"))))
    reports={}
    opaque=lambda h:r.old_reader().sha(r.old_reader().encode(h))
    for name,src,plan in candidates:
        receipts={}
        builds={}
        natives={}
        for layout in "AB":
            _,_,mp=compile_profile(base17,base16,src,layout)
            spec=plan(mp)
            wires,first=r.compile_pack(base16,mp,spec)
            d,receipt=r.read_pack(mp,spec,wires)
            r.need(first==receipt,"write and independent readback report differ")
            builds[layout]=(mp,spec,wires,d)
            receipts[layout]=receipt
            if modules and name=="TERRACE3":
                import native_search_018 as ns
                import author_pack_017 as old
                n=ns.controls(base17,base16,modules,mp,wires,d,d["search"])
                io,il=(d["logical"][k][94:] for k in ("IOF","IL"))
                cw=old.helpers(base16)[2]
                typed=cw.native(base16,modules,io,il+bytes(60),d["corners"])
                r.need(typed==cw.native(base16,modules,io,il+b"\x55"*60,d["corners"]),
                   "independent caller padding influences ordinary IL projection")
                natives[layout]={"search":n,"directed_corners":typed}
        ma,pa,wa,da=builds["A"]; mb,pb,wb,db=builds["B"]
        def semantic(d):
            rows=[]
            for cat,*q in ((c,*v) for c,v in sorted(d["pdx"]["categories"].items())):
                for j,deck in enumerate(q[-2:]):
                    for _,rs in deck:
                        for row in rs:
                            cols=list(row[:-1]); key=cols.pop(8); o=d["edges"][key]
                            rows.append((cat,j,cols,o["edge"],o["part"],tuple(
                                (e["node"],tuple(e["typed_xyz"])) for e in o["ends"])))
            c=d["corners"] or {}
            return (rows,[(owner,t,d["heads"][key]["node"],tuple(d["heads"][key]["xyz"]),msg.decode("ascii"))
                          for owner,rows in c.items() for t,key,msg in rows])
        r.need(pa==pb and ma["edition_sha256"]!=mb["edition_sha256"] and semantic(da)==semantic(db),
               "logical civic or directed corner support changed during physical remap")
        wrong=0
        for mx,px,wx,wy in ((ma,pa,wa,wb),(mb,pb,wb,wa)):
            for role in sorted(wx):
                try:
                    r.read_pack(mx,px,{**wx,role:wy[role]})
                except ValueError:
                    wrong+=1
                else:
                    raise ValueError("cross-edition role accepted: "+role)
        reports[name]={"layouts":receipts,
                       "typed_semantic_readback_sha256":opaque(semantic(da)),
                       "individual_foreign_roles_rejected":wrong,
                       "ordinary_component_only":natives or None}
    return dict(schema="omega019-address-multiprofile-proof-v1",status="BLOCKER 001 / NO_GO",
                profiles=reports,real_addresses_emitted=0,author_ZONE_created=False,
                provider_open=False,iso_created=False,accepted_gates=[])


def main():
    p=ArgumentParser(description=__doc__)
    for n in ("repo18","repo17","repo16"):
        p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--original",type=Path)
    p.add_argument("--modules",type=Path)
    a=p.parse_args()
    d=roles_report(a.repo18,a.repo17,a.repo16,modules=a.modules)
    d["original_zone"]=zone.run(a.repo18,a.original) if a.original else None
    sys.stdout.buffer.write(r.old_reader().encode(d))


if __name__=="__main__":
    main()
