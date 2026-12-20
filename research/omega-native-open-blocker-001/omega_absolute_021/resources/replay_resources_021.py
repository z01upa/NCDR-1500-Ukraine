"""Build/reopen disabled resource transactions, and reproduce their receipts."""
import argparse
from importlib import import_module
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"road"))
from resource_factory_021 import (canonical, compile_profile_resources, configure, corner_coverage,
                                  HOLD, modules, require, sha, terrace_spec, verify_profile_resources)
from zone_projection_021 import historical, projection


def setup(base20,base18,base17):
    configure(base20)
    p,_,_,_=modules()
    p.context(base18,base17)


def bridge_road(base18,base17,base16,layout):
    from osm_bridge_018 import parse_osm, read_config, reviewed_fictional
    from mp0_container_018 import compile_profile, read_profile
    from resource_factory_021 import TREE
    root=base18/TREE/"omega_absolute_018/road"
    source,_=reviewed_fictional(parse_osm((root/"FICTIONAL-BRIDGES-018.osm").read_bytes()),
                               read_config(root/"FICTIONAL-BRIDGES-018.json"))
    blob,receipt,_=compile_profile(base17,base16,source,layout)
    return blob,read_profile(blob,receipt,base17=base17)


def logical_fingerprint(decoded):
    """Unbind edition-specific S5/S4 ordinals only after verified readback."""
    pdx=[]
    for cat,row in sorted(decoded["pdx"]["categories"].items()):
        for j,deck in enumerate(row[-2:]):
            for block,records in deck:
                for record in records:
                    val=record[:-1]
                    edge=decoded["edges"][val[8]]
                    ends=tuple((e["node"],tuple(e["typed_xyz"])) for e in edge["ends"])
                    pdx.append([cat,j,block[0],list(val[:8]),list(val[9:]),edge["part"],edge["edge"],ends])
    corners=[]
    for i,rows in sorted((decoded["corners"] or {}).items()):
        for target,key,label in rows:
            h=decoded["heads"][key]
            corners.append([i,target,h["node"],h["xyz"],label.decode("ascii")])
    f=decoded["search"].source
    return dict(pdx=pdx,corners=corners,cty=f.cities,
                visits=[list(k) for k in f.source_keys_by_rd],roads=f.names)


def exact_civic_hash(d):
    meaning=logical_fingerprint(d)
    meaning["cty"]=[s.decode("ascii") for s in meaning["cty"]]
    meaning["roads"]=[s.decode("ascii") for s in meaning["roads"]]
    return sha(canonical(meaning))


def native_components(base17,base16,private,road,wires,dec):
    """Confirm two largest profiles' actual wire with unchanged ordinary leaves."""
    from native_search_018 import controls
    import author_pack_017 as a
    from mp0_container_018 import library
    res=controls(base17,base16,private,road,wires,dec,dec["search"])
    cw=a.helpers(base16)[2]
    io,il=(dec["logical"][k][94:] for k in ("IOF","IL"))
    corners=cw.native(base16,private,io,il+bytes(60),dec["corners"])
    require(corners==cw.native(base16,private,io,il+b"\x55"*60,dec["corners"]),
            "ordinary IL reader depends on unrelated caller padding")
    # Actual O21 page/index -> ordinary S8 leaf functions. Deliberately no
    # Data Manager, filesystem, or route state assembled around these calls.
    _,_,writer=library(base17,author=True)
    _,s8=writer.helpers(base16)
    s8.helper(base16,"turn")
    address=s8.helper(base16,"address")
    _,functions=s8.helper(base16,"runtime").lab(base16,private)
    helpers=functions[2]
    claims=[]
    for x in sorted(road["addresses"],key=lambda c:c["claim"]):
        parcel,key,ei,rd,num=(x[t] for t in ("parcel","s5_key","ordinal","rd","number"))
        raw=road["pages"][parcel]
        require(road["catalog_by_part"][x["part"]]==parcel and key==(parcel<<12)|ei,
                "ordinary S8 location outside exact compiled MP0")
        table,rows,_=s8.native_collect(functions,raw,parcel,rd,address)
        selected,proof=address.candidate_choice(functions,table,rows,num)
        require(selected is not None and selected[1:]==(key,x["side"]) and
                proof["eligible_candidate_sides"]==1,"ordinary S8 exact query did not resolve")
        cls,_=address.quantizer(functions,table,rows,selected,num,True)
        geom,point,h=address.geometry(functions,raw,ei,cls)
        require(list(helpers["points"](point)[0])==x["xy"] and
                cls==x["position_class"] and h["accumulated_offset_word"]==x["offset"] and
                geom["length_word"]==2*x["offset"],"ordinary S8 physical point mismatched")
        missing,neg=address.candidate_choice(functions,table,rows,num+3)
        none=s8.reframe(raw,b"")
        t2,r2,_=s8.native_collect(functions,none,parcel,rd,address)
        missing2,neg2=address.candidate_choice(functions,t2,r2,num)
        require(missing is None and missing2 is None and neg["key_untouched"] and neg2["key_untouched"]
                and set(r2)==set(rows),"unmatched/absent S8 yielded a false ordinary key")
        claims.append(dict(claim=x["claim"],fixture_position_class=cls,offset=x["offset"],
               section_sha256=sha(raw),physical_s5_key=key,side=x["side"],
               wrong_number_refused=True,absent_s8_refused=True))
    return dict(search=dict(zip1=res["zip1"],exact_queries=len(res["cases"]),
                            positive_queries=sum(x["matched"] for x in res["cases"]),
                            leaf_calls=res["leaf_calls"]),
                corners=corners,claims=claims,full_native_read=False,native_oem_open=False)


def run(base20,base18,base17,base16,*,original=None,private=None):
    setup(base20,base18,base17)
    from scale_021 import build, read
    p,_,_,_=modules()
    history=historical(base20)
    rows={}
    for n in [None,12,32,64,96]:
        name=f"TERRACE-{n}" if n else "BRIDGES"
        layouts={}; receipts={}; native={}
        for a in "AB":
            if n:
                blob,m,_=build(base20,n,a)
                road=read(base20,blob,m)
                spec=terrace_spec(road,n)
            else:
                blob,road=bridge_road(base18,base17,base16,a)
                spec=p.bridge_spec(road)
            wires,receipt=compile_profile_resources(base16,road,spec)
            dec,check=verify_profile_resources(road,spec,wires)
            require(check==receipt,"fresh resource readback receipt differs")
            expected_count=9 if n else 7
            require(receipt["cartographic_roles_emitted"]==expected_count and receipt["pdx_rows"]==(2,2),
                    "fixture resource coverage")
            if n is None or n==12:
                before,_=p.compile_pack(base16,road,spec)
                require(before==wires,"previous smaller ordinary output drifted")
            if n and n>16:
                try:
                    p.compile_pack(base16,road,spec)
                except ValueError as e:
                    require(str(e)=="bounded physical road pages required","other predecessor limit")
                else:
                    raise ValueError("missing intended bounded incumbent negative control")
            if private is not None and n==96:
                native[a]=native_components(base17,base16,private,road,wires,dec)
            layouts[a]=(road,spec,wires,dec)
            receipts[a]=dict(resources=receipt,mp0_sha256=sha(blob),
                             known_ordinary_zone_projection=projection(wires,history),
                             corner_coverage=corner_coverage(road,spec))
        ax,bx=layouts.values()
        require(ax[1]==bx[1] and exact_civic_hash(ax[3])==exact_civic_hash(bx[3]) and
                ax[0]["edition_sha256"]!=bx[0]["edition_sha256"], "civic meaning changed between A/B")
        negatives=0
        for host,foreign in ((ax,bx),(bx,ax)):
            for k in host[2]:
                try:
                    verify_profile_resources(host[0],host[1],{**host[2],k:foreign[2][k]})
                except ValueError:
                    negatives+=1
                else:
                    raise ValueError("accepted foreign edition member")
        akeys={v["claim"]:v["s5_key"] for v in ax[0]["addresses"]}
        bkeys={v["claim"]:v["s5_key"] for v in bx[0]["addresses"]}
        rows[name]=dict(layouts=receipts,semantic_sha256=exact_civic_hash(ax[3]),
                        addresses_rebound=sum(akeys[k]!=bkeys[k] for k in akeys),
                        foreign_members_rejected=negatives,
                        bounded_prior_negative=(n is not None and n>16),
                        ordinary_bytes_equal_prior=n in (None,12),
                        detached_OEM_components=native)
    zone=import_module("zone_dependency_019")
    return dict(schema="omega021-resource-factory-replay-v1",status=HOLD,profiles=rows,
                original_ordinary_zone=zone.run(base20,original) if original else None,
                historical_zone_dependency=history,
                iso_created=False,live_provider=False,real_address_claims=0,accepted_gates=[])


def cli(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("base20","base18","base17","base16"):
        p.add_argument("--"+k,type=Path,required=True)
    actions=p.add_subparsers(dest="action",required=True)
    replay=actions.add_parser("replay")
    replay.add_argument("--original",type=Path)
    replay.add_argument("--modules",type=Path)
    build=actions.add_parser("compile")
    build.add_argument("--parcels",type=int,required=True)
    build.add_argument("--layout",choices=["A","B"],default="A")
    build.add_argument("--output",type=Path,required=True)
    a=p.parse_args(argv)
    try:
        if a.action=="replay":
            result=run(a.base20,a.base18,a.base17,a.base16,original=a.original,private=a.modules)
        else:
            setup(a.base20,a.base18,a.base17)
            import scale_021
            legacy_pack,_,_,_=modules()
            blob,binding,_=scale_021.build(a.base20,a.parcels,a.layout)
            road=scale_021.read(a.base20,blob,binding)
            spec=terrace_spec(road,a.parcels)
            wires,result=compile_profile_resources(a.base16,road,spec)
            legacy_pack.save(a.output,wires,result)
        sys.stdout.buffer.write(canonical(result))
    except (ValueError,OSError,ImportError) as e:
        p.error(str(e))


if __name__=="__main__":
    cli()
