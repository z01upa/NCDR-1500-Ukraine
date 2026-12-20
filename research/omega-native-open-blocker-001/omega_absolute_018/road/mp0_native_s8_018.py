#!/usr/bin/env python3
"""Unchanged documented lab address-component chain on valid held MP0 parcel data.

Inputs are only the two pre-reviewed fictional controls. Invalid-wire tests
stay in independent host readers. This is NOT a live OEM component provider.
"""
from __future__ import annotations

from argparse import ArgumentParser
from pathlib import Path
import subprocess
import sys

from mp0_container_018 import (canonical, digest, exact_source, library, source_file,
                               open_profile, FIXTURE_SHA, BASE16, HOLD)
from osm_bridge_018 import parse_osm, reviewed_fictional, read_config

HOME=Path(__file__).resolve().parent


def need(ok,why):
    if not ok:
        raise ValueError(why)


def native(base17,base16,modules,profiles):
    import pypcode
    need(sys.version_info[:2]==(3,12) and pypcode.__version__=="3.3.3" and not sys.flags.optimize,
         "pinned CPython3.12 and PyPCode3.3.3 required")
    base16=exact_source(base16,BASE16)
    _, rb, writer=library(base17,author=True)
    bridge, _ = reviewed_fictional(parse_osm(source_file(HOME/"FICTIONAL-BRIDGES-018.osm",16000)),
                                   read_config(HOME/"FICTIONAL-BRIDGES-018.json"))
    reviewed_source={FIXTURE_SHA,digest(rb.canonical(bridge))}
    _,s8=writer.helpers(base16)
    s8.helper(base16,"turn")
    address=s8.helper(base16,"address")
    _,functions=s8.helper(base16,"runtime").lab(base16,modules)
    helpers=functions[2]
    results=[]
    for path in profiles:
        road=open_profile(path,base17=base17)
        need(road["source_sha256"] in reviewed_source,"not a reviewed fictional control source")
        actual=[]
        for claim in road["addresses"]:
            p,key,ord_,owner,number=(claim[x] for x in ("parcel","s5_key","ordinal","rd","number"))
            raw=road["pages"][p]
            need(road["catalog_by_part"][claim["part"]]==p and key==(p<<12)|ord_,
                 "address operands not derived from actual container row and page")
            table,rows,collect=s8.native_collect(functions,raw,p,owner,address)
            chosen,selection=address.candidate_choice(functions,table,rows,number)
            need(chosen is not None and chosen[1:]==(key,claim["side"]) and
                 selection["eligible_candidate_sides"]==1,
                 "unchanged local candidate selection differs from independent key/slot")
            cls,q=address.quantizer(functions,table,rows,chosen,number,True)
            geom,point,h=address.geometry(functions,raw,ord_,cls)
            xy=list(helpers["points"](point)[0])
            need((xy,cls,h["accumulated_offset_word"],geom["length_word"])==
                 (claim["xy"],claim["position_class"],claim["offset"],2*claim["offset"]),
                 "unchanged local point/offset differs from signed approach evidence")
            wrong_number=number+3
            miss,neg=address.candidate_choice(functions,table,rows,wrong_number)
            need(miss is None and neg["key_untouched"],"different number selected a false local key")
            # Valid geometry and street sections remain, only the reviewed optional S8 section is absent.
            without=s8.reframe(raw,b"")
            a, b, _ = s8.native_collect(functions,without,p,owner,address)
            need(set(b)==set(rows), "S8 comparison lost the established S7 candidate identity")
            old,neg2=address.candidate_choice(functions,a,b,number)
            need(old is None and neg2["key_untouched"],"absent S8 selected a false local key")
            actual.append(dict(claim=claim["claim"],part=claim["part"],catalogue_ordinal=p,s5_key=key,
                page_sha256=digest(raw),number=number,side=claim["side"],xy=xy,
                stock_position_class=cls,stock_offset_word=h["accumulated_offset_word"],
                geometry_component_sha256=h["geometry_sha256"],wrong_number=wrong_number,
                wrong_number_key_untouched=True,absent_S8_key_untouched=True,collector_steps=collect,
                selection_steps=selection["stock_steps"],quantizer_steps=q["stock_steps"]))
        results.append(dict(container_sha256=road["container_sha256"],edition_sha256=road["edition_sha256"],
                            layout=road["layout"],source_sha256=road["source_sha256"],claims=actual))
    results.sort(key=lambda r:(r["source_sha256"],r["layout"]))
    commands=[c for r in results for c in r["claims"]]
    need(len({r["container_sha256"] for r in results})==len(results),"repeated container is not an independent control")
    return dict(schema="omega018-actual-catalogue-address-prefix-v1",release=HOLD,
                native_component_only=True,profiles=results,stock_positive_address_cases=len(commands),
                stock_key_zero_cases=sum(c["s5_key"]==0 for c in commands),
                stock_ordinary_misses=2*len(commands),full_MP0_opened_by_OEM=False,
                live_provider=False,full_RouteCalculation=False,acceptance_gates_promoted=[])


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    p.add_argument("--base17",required=True,type=Path)
    p.add_argument("--base16",required=True,type=Path)
    p.add_argument("--modules",required=True,type=Path)
    p.add_argument("profiles",nargs="+",type=Path)
    try:
        a=p.parse_args(argv)
        need(1<=len(a.profiles)<=4,"only the four bounded controls")
        sys.stdout.buffer.write(canonical(native(a.base17,a.base16,a.modules,a.profiles)))
        return 0
    except (OSError,ValueError,TypeError,IndexError,KeyError,AttributeError,subprocess.SubprocessError) as e:
        print("refused:", e,file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
