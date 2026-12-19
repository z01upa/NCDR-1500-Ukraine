"""Bounded stock S10 parser/selector controls, including independent author wire."""
from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import sys

from s10_shape_factory import encode, verify_bounded

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
ORIGINALS = {
    7178: ('6018955b273fb83966e38937f7b5eb84c37072b5e16fb21f62c5335774800811', 'CD_7178', 'GALLZ.MP0', '1f3ba7e51c099bfc54841b5b48c13e7fa62fe8fdab84d2b28e08b15c2cedb6cf'),
    7182: ('7e12d7e15ea10bcd82391eb4367f0e6a9861cdc200557c8d80fa099fdae83a28', 'cd_7182', 'FALLZ.MP0', '34271e55f107398f237703a10f4f9c2a453910d0200e46915ff74fd1745aacdd'),
    7183: ('f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6', 'CD_7183', 'CEZ.MP0', 'a5ec5f9b24f1dc647bc199bd08d8d0ada75623a26ce367aeb406d718a4fe9736'),
    7184: ('0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd', 'CD_7184', 'BNLZ.MP0', '5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'),
    7185: ('ac013b7717698b96147b6c339ef7d75ae61738be0d366a5bd9baf5f8f22ab119', 'CD_7185', 'IZ.MP0', '6532140353fb3ec5a0776df9c0115bb00fe46be2c9c8e46041789884320cbf22'),
    7186: ('58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c', 'CD_7186', 'SCZ.MP0', 'd80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a'),
    7187: ('9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7', 'CD_7187', 'SPZ.MP0', '9ab8777254e751521e408610c218b1c1085e5b9f71b289c0fdbaafc1c678cf2f'),
    7188: ('295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb', 'CD_7188', 'UKZ.MP0', '5af3e6d52e4125d99a3e01113a97764ab333418373db3eddc27a5eb77f72ebbf'),
}
HELPERS = {
    "map_factory_002/native_author_metric.py":"810695711feb098aaaab3777902b2d27136c5b6a8837dfc1267ae6a40f17d21f",
    "map_factory_001/s5_common.py":"5f91f1852e1cf702f8b2ce3e6cba3a9d6f75c76c280ef1b82844f6b0b201682e",
    "map_factory_001/s5_stock_distance.py":"b3aad2d9b7870bc2b6e6a6545bd184a80d25ef6f8e6b26dc54ac9b99ca7809a4",
    "map_factory_001/native_s5_consumers.py":"15e0722365b6783561efdda699fa3ba565c5e7e9523c82b1f06150394997ba66",
    "genesis_001/physical_witness.py":"63174e10b182ef332abff5437722f5fb9e59f57ba7fdbe06171da08130abe3c5",
    "one_road/s4_field_291.py":"9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
}
LAB_LINES = (
    ((3100010,4980040),(3100030,4980060),(3100024,4980070),(3100054,4980090)),
    ((3100160,4980020),(3100170,4980001),(3100190,4980071),(3100200,4980080)),
    ((3200000,5000000),(3232767,4967232),(3233000,4967500)),
    ((3100090,4980010),(3100120,4980040)),
)


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(blob):
    return sha256(blob).hexdigest()


def lines(raw):
    return tuple((x,y) for x,y,_ in iter_unpack("<iiI",raw))


def carrier(q13, fixture=LAB_LINES, unsafe_gap_negative=False):
    """Generate a complete test parcel, not an MP0, with no real-world map claims."""
    node = sorted({p for g in fixture for p in (g[0],g[-1])})
    shape = {k:g for k,g in enumerate(fixture) if len(g)>2}
    edge = tuple((node.index(g[0]),node.index(g[-1])) for g in fixture)
    inc = [[] for _ in node]
    for k,ix in enumerate(edge):
        for end,h in enumerate(ix):
            inc[h].append((k,end))
    s0 = b"".join(pack("<Hii",0,*p) for p in node)
    s4 = b"".join(pack("<BB4H",len(xs)|sum(end<<(4+j) for j,(_,end) in enumerate(xs)),
                       0,*([k for k,_ in xs]+[0]*(4-len(xs)))) for xs in inc)
    words = tuple(sum(q13(x,y) for x,y in zip(g,g[1:])) for g in fixture)
    need(min(words)>=2 and max(words)<2**31,"synthetic word domain")
    s5 = b"".join(pack("<HIHHI",0x8000 if k in shape else 0,0xffff0000,*ab,words[k])
                  for k,ab in enumerate(edge))
    # The negative is only a deliberately misplaced test input. Its directory
    # spans remain valid and evaluated ordinal 2 stays in bounds. No such
    # carrier is emitted by the writer, even to a disabled MP0.
    wire_shapes = dict(enumerate(shape.values())) if unsafe_gap_negative else shape
    sec = encode(wire_shapes, bytes_before_s10=46+len(s0)+len(s4)+len(s5))
    need(verify_bounded(sec.wire,sec.shaped_ordinals,{k:(g[0],g[-1]) for k,g in wire_shapes.items()})==wire_shapes,
         "pure readback of author S10 bytes")
    sections = (s0,b"",b"",b"",s4,s5,b"",b"",b"",b"",sec.wire)
    counts = (len(node),0,0,0,len(node),len(edge),0,0,0,0,len(shape))
    pos = 46
    directory = bytearray()
    for count, table in zip(counts,sections,strict=True):
        directory += pack("<HH", pos,count)
        pos += len(table)
    directory += pack("<H",len(sec.wire))
    page = bytes(directory)+b"".join(sections)
    need(pos == len(page), "geometry carrier extent")
    return page,words,sec


def stock_select(engine,line,dists,offset,reverse):
    n = len(dists)+1
    OUT, STACK, NODE = engine.OUT,engine.STACK,engine.NODE
    def setup(vm):
        vm.put(STACK+0x10,pack("<i",-1 if reverse else 1))
        vm.put(STACK+0x3c,pack("<I",offset))
        vm.put(STACK+0x44,pack("<I",OUT+4))
        vm.put(OUT,b"\xa5"*64)
    raw,v,_ = engine.leaf(line,(0x101f34a,0x101f3dc),
                          dict(r8=OUT,r9=OUT+8,r10=NODE,r11=n,r12=n-1,r13=n-1 if reverse else 1),
                          64,stop=0x101f3de,setup=setup,allowed=engine.metric,budget=n*1800)
    acc = 0
    order = list(reversed(range(n-1))) if reverse else list(range(n-1))
    for k,j in enumerate(order):
        if k == n-2 or offset <= acc+dists[j]:
            break
        acc += dists[j]
    pair = line[j*12:j*12+24]
    need(unpack_from("<II",raw)==(k,acc) and raw[36:60]==pair,
         "stock chord picker differs from independent ordered walk")
    if reverse:
        pair = pair[12:]+pair[:12]
    return k,j,acc,pair,v.steps


def authored(engine, decimal, xy_reference):
    q13=lambda a,b:engine.model(a,b,engine.cos_table)
    page,words,sec=carrier(q13)
    norm=engine.norm(page)
    outcome=[]
    for e,g in enumerate(LAB_LINES):
        line,shapes = engine.stock_vertices(norm,e,len(g))
        need(lines(line)==g and unpack_from("<I",norm[2],16*e+12)[0]==words[e],
             "native author wire vertices or word readback")
        dists=[engine.chord(line[j*12:j*12+24],g[j:j+2]) for j in range(len(g)-1)]
        empirical=sum(decimal(pair)[0] for pair in zip(g,g[1:]))
        need(min(dists)>0 and sum(dists)==words[e],"Q13 test carrier word not proof of wire interpolation")
        cases=[]
        if len(g)>2:
            for reverse in (False,True):
                order=dists[::-1] if reverse else dists
                k=0
                cuts={0,words[e],words[e]//2}
                for d in order[:-1]:
                    k+=d
                    cuts.update((k-1,k,k+1))
                for offset in sorted(cuts):
                    walk,chord,prior,pair,step=stock_select(engine,line,dists,offset,reverse)
                    selected=engine.xy(pair,offset-prior)
                    expected=xy_reference(lines(pair),offset-prior,dists[chord])
                    need(lines(selected)==(expected,), "stock position deviates in synthetic test")
                    if offset in (0,words[e]):
                        end=g[-1 if ((offset==words[e]) ^ reverse) else 0]
                        need(lines(selected)==(end,), "native local offset endpoint not traversable")
                    cases.append({"reverse_numerical_operand":reverse,"offset":offset,
                                  "walk_ordinal":walk,"physical_chord":chord,"local_residual":offset-prior,
                                  "stock_steps":step,"selected_position_sha256":sha(selected)})
        outcome.append({"local_edge":e,"vertex_count":len(g),"shape_leaf_steps":shapes,
                        "stock_q13_chord_words":dists,"synthetic_wire_s5_word":words[e],
                        "separately_rounded_mf001_candidate_word_not_written":empirical,
                        "vertex_sha256":sha(line),"stock_local_position_cases":cases})
    need(any(x["synthetic_wire_s5_word"]!=x["separately_rounded_mf001_candidate_word_not_written"]
             for x in outcome),"synthetic model separation not observed")
    wrong=(LAB_LINES[0],LAB_LINES[3],LAB_LINES[1],LAB_LINES[2])
    wrong_page, _, _=carrier(q13,wrong,unsafe_gap_negative=True)
    neg=engine.norm(wrong_page)
    neg_line,neg_steps=engine.stock_vertices(neg,2,len(wrong[3]))
    start, node1, end=lines(neg_line)
    wrong_vertex=tuple(a+b-c for a,b,c in zip(start,wrong[3][1],wrong[3][0],strict=True))
    need(start==wrong[2][0] and end==wrong[2][-1] and node1==wrong_vertex
         and lines(neg_line)!=wrong[2],"native S5-prefix negative did not discriminate")
    return {"carrier_sha256":sha(page),"shape_section_sha256":sha(sec.wire),
            "shape_ordinals":sec.shaped_ordinals,"normalization_steps":norm[3],"controls":outcome,
            "in_bounds_gap_negative":{"edge":2,"codec_rejects_this_arrangement":True,
              "expected_geometry_vertex_count":len(wrong[2]),"observed_vertex_count":len(lines(neg_line)),
              "consumed_displacement_from_wrong_shape_slot":True,
              "stock_steps":neg_steps,"sha256":sha(neg_line)}}


def original(edition,iso,common,helpers,engine):
    common.MEDIA[str(edition)] = ORIGINALS[edition]
    mp0 = common.disc_member(iso,str(edition),helpers)
    table = common.layout(mp0,helpers)
    n = len(table)
    sample = sorted({((n-1)*k)//16 for k in range(17)}|
                    ({5527} if edition==7184 else set()))
    counts = Counter({"shorter_than_local_chord_walk":0,"equal_to_local_chord_walk":0,
                      "longer_than_local_chord_walk":0})
    stock_witness = None
    for p in sample:
        off,size,stored=table[p]
        page = helpers[1](mp0[off:off+stored],size)[1]
        k0, n10, nbytes = unpack_from("<HHH",page,40)
        wire = page[k0:]
        need(len(wire)==nbytes,"S10 byte extent")
        model=tuple(helpers[6](page,p,helpers[5]))
        all_shaped=tuple(v for v in model if v[1]&0x8000)
        need(tuple(v[0] for v in all_shaped)==tuple(range(n10)),"S10 shaped prefix of S5")
        offsets=unpack_from(f"<{n10+1}H",wire) if n10 else ()
        for k,(e,f,op,recorded,path,_) in enumerate(all_shaped):
            counts["shaped_rows"] += 1
            try:
                isolated=encode({0:path},bytes_before_s10=k0)
            except ValueError:
                counts["outside_conservative_author_wire_domain"]+=1
                continue
            need(isolated.wire[4:]==wire[offsets[k]:offsets[k+1]],
                 "author signed-delta encoder failed wire recovery on genuine inputs")
            counts["eligible_original_wire_roundtrips"]+=1
            dists=[engine.model(a,b,engine.cos_table) for a,b in zip(path,path[1:])]
            rel="shorter" if recorded<sum(dists) else "longer" if recorded>sum(dists) else "equal"
            counts[rel+("_to_local_chord_walk" if rel=="equal" else "_than_local_chord_walk")]+=1
            if stock_witness is None and not f&0x3000 and 3<=len(path)<=8 and min(dists)>0:
                norm=engine.norm(page)
                line, steps=engine.stock_vertices(norm,e,len(path))
                need(lines(line)==path,"stock genuine S10 geometry not equal to independent reader")
                local=[engine.chord(line[j*12:j*12+24],path[j:j+2])
                       for j in range(len(path)-1)]
                need(local==dists and unpack_from("<I",norm[2],16*e+12)[0]==recorded,
                     "genuine shape or normalized S5 metric mismatch")
                stock_witness={"parcel":p,"edge":e,"vertices":len(path),"shape_leaf_steps":steps,
                               "stock_wire_s5_word":recorded,"local_walk_total":sum(local),
                               "same_as_independent_q13":True,"geometry_sha256":sha(line)}
    need(stock_witness is not None and counts["eligible_original_wire_roundtrips"]>0,
         "missing genuine edition shape control")
    return {"original_iso_sha256":ORIGINALS[edition][0],"resource_sha256":ORIGINALS[edition][3],
            "sampling":"17 stratified catalogued parcels; BeNeLux adds H24 witness",
            "sample_parcels":sample,"counts":dict(counts),"unchanged_native_control":stock_witness}


def run(repo, modules, media_dir):
    base=repo/"research/omega-native-open-blocker-001"
    for rel,pin in HELPERS.items():
        need(sha((base/rel).read_bytes())==pin,"unverified native replay helper")
    import pypcode
    need(pypcode.__version__=="3.3.3","unexpected stock replay tool")
    sys.path[:0]=[str(base/x) for x in ("map_factory_001","map_factory_002")]
    import s5_common
    from native_author_metric import Native, straight_decimal, xy_reference
    fixture=s5_common.sources(base,repo/"research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py",
                              base/"genesis_003/map_factory_length.py")
    engine=Native(modules,base/"one_road/s4_field_291.py",base/"map_factory_001")
    synthetic=authored(engine,straight_decimal,xy_reference)
    cases={str(i):original(i,media_dir/f"CD_{i}.iso",s5_common,fixture,engine) for i in ORIGINALS}
    return {"schema":"mf005-detached-s10-native-shape-and-metric-boundary-v1","base_commit":BASE,
            "release":"NO_GO","stock_fingerprints":engine.stock_fingerprints,
            "authored_synthetic_local_geometry":synthetic,"originals":cases,
            "scope":"isolated unchanged normalization, geometry expansion, and selection/position leaves",
            "s5_metric_choice_for_curved_oem_data_established":False,
            "s10_encoded_into_mf005_complete_mp0":False,"stock_route_observed":False,
            "actual_native_provider":False,"firmware_modified":False}


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("repo","modules","media_dir"):
        p.add_argument(name,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True,allow_nan=False))
