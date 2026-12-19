#!/usr/bin/env python3
"""Read actual 010 MP0 bytes with the independent parcel parser and OSM atoms."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
from struct import unpack_from
import zlib

from s10_common_010 import (
    ATOMS, FLAGS, MANIFEST, OUTPUT, PROFILE, bound_shape, canonical, digest, need, source_inputs,
)


@dataclass
class Page:
    raw: bytes
    pos: list
    foreign: list
    arms: dict
    edges: list
    street: dict
    paths: dict
    s2_bytes: bytes


def load_page(decoder, raw, box):
    read = decoder.read(raw)
    ids = read["index"]
    s = read["sections"]
    need(not any(s[k] or ids[k][1] for k in (1,3,6,8,9)), "unexpected semantic partition")
    pos = read["coordinates"]
    need(box == (min(x for x,y in pos),min(y for x,y in pos),
                 max(x for x,y in pos),max(y for x,y in pos)), "changed spatial box")
    incidence = {}
    for i, row in read["nodes"].items():
        pr, tail, refs = row["prefix"], row["suffix"], row["refs"]
        shorter = len(pr) == 2
        bits = pr[0] >> 4 if shorter else pr[1]
        need(not any(pr[1:] if shorter else pr[2:]) and not any(tail) and bits>>len(refs)==0,
             "unknown S4 controls or changed incidence width")
        incidence[i] = [(e,(bits>>k)&1) for k,e in enumerate(refs)]
        need(len(refs)==len(set(refs)), "duplicate outgoing record")
        for e, side in incidence[i]:
            need(read["edges"][e]["ends"][side] == (False,i), "S4 arm-side mapping")
    count = ids[10][1]
    edges = read["edges"]
    shapes = {}
    need(1<=len(edges)<=4096 and [i for i,e in enumerate(edges) if e["flags"] & 0x8000] == list(range(count)),
         "S10 is not the shaped S5 prefix")
    section = s[10]
    if count:
        cursor = 2*(count+1)
        need(len(section)==cursor+4*count, "expected exactly one signed delta per shape")
        for i,e in enumerate(edges[:count]):
            a = int.from_bytes(section[2*i:2*i+2],"little")
            b = int.from_bytes(section[2*i+2:2*i+4],"little")
            need(a==cursor and b==a+4 and e["flags"]==0x8000,
                 "invalid offset or forbidden transport/locality field on S10")
            (nonlocal0,j),(nonlocal1,k)=e["ends"]
            need(not nonlocal0 and not nonlocal1 and j!=k, "invalid physical S10 anchors")
            x,y = pos[j]
            dx,dy = unpack_from("<hh",section,a)
            shapes[i] = (pos[j],(x+dx,y+dy),pos[k])
            need(len(set(shapes[i]))==3, "coincident shape vertices")
            cursor = b
    else:
        need(not section, "extra shape bytes")
    names = {}
    expect_n = ids[7][1]
    need(len(s[7])==7*expect_n, "wrong S7 bytes")
    prev = -1
    for a in range(0,len(s[7]),7):
        i,t,r = unpack_from("<HBI",s[7],a)
        need(prev < i < len(edges) and t==0 and r<2976 and i>=count,
             "stale/unsorted S7 or moved name to a curve")
        names[i] = r
        prev = i
    return Page(raw, pos, read["secondary"], incidence, edges, names, shapes, s[2])


def pages(source, blob):
    n = len(source.catalogue)
    start = 114 + n*28
    need(len(blob)>start and blob[:114]==source.donor[:114] and
         blob[114+24*n:start]==source.donor[114+24*n:start], "different MP0 control/auxiliary header")
    descriptors = [unpack_from("<iiiiIHH",blob,114+24*i) for i in range(n)]
    cursor = start
    result = {}
    base = source.donor
    for p in source.order:
        row,old = descriptors[p],source.catalogue[p]
        a,size,stored = row[4:]
        need(row[:4] == old[:4] and a==cursor and 0<stored<=size<=65535 and a+stored<=len(blob),
             "catalogue data or physical order not preserved")
        wire = blob[a:a+stored]
        if stored < size:
            obj = zlib.decompressobj()
            raw = obj.decompress(wire,size+1)
            need(len(raw)==size and obj.eof and not obj.unused_data and not obj.unconsumed_tail,
                 "parcel stream extends expected range")
        else:
            raw = wire
        result[p] = load_page(source.independent_reader,raw,row[:4])
        o,l,c = old[4:]
        initial = source.wire.inflate(base[o:o+c],l)
        old_s2,_,old_s3 = unpack_from("<HHH",initial,8)
        need(result[p].s2_bytes==initial[old_s2:old_s3] and result[p].foreign==source.parcels[p].foreign,
             "changed external S2 mapping")
        cursor += stored
    need(cursor==len(blob), "MP0 trailing payload")
    return result, descriptors


def witness_rows(source, blob, witness):
    lines = witness.splitlines(keepends=True)
    need(len(lines)==len(source.records)+1 and witness.endswith(b"\n"), "incomplete atom inventory")
    expected = {"schema":PROFILE,"source_osm_sha256":source.pins["source_h26_osm_sha256"],
                "base_mp0_sha256":source.pins["base_mp0_sha256"],"mp0_sha256":digest(blob)}
    need(lines[0] == canonical(expected)+b"\n", "mixed edition keys or source in private atom contract")
    for raw,old in zip(lines[1:],source.records,strict=True):
        row = json.loads(raw)
        w,ordinal,a,b,_,_,_,copies = old
        need(type(row) is list and len(row)==6 and raw==canonical(row)+b"\n" and
             all(type(x) is int for x in row[:5]) and row[:5]==[w,source.ways[w][0],ordinal,a,b] and
             type(row[5]) is list and len(row[5])==len(copies), "foreign source atom")
        yield old,row[5]


def align(source, result, blob, witness):
    seen_physical = set()
    mapping = {}
    historical_heads = {}
    shaped = defaultdict(list)
    local_rekey = {}
    changed_ordinals = 0
    straight_or_curve_groups = set()
    counts = Counter()
    for old,copies in witness_rows(source,blob,witness):
        w,i,a,b,ascending,h0,h1,old_copies = old
        homes = {a:tuple(h0 if ascending else h1),b:tuple(h1 if ascending else h0)}
        for cp,ocp in zip(copies,old_copies,strict=True):
            need(type(cp) is list and len(cp)==5, "invalid physical atom row")
            p,new,j,d,word = cp
            op,oi = ocp[:2]
            need(type(p) is type(new) is type(j) is type(word) is int and type(d) is bool and
                 p==op and 0 <= new < len(result[p].edges) and (p,new,j) not in seen_physical,
                 "wrong/new physical key, owner or duplicate chord")
            seen_physical.add((p,new,j))
            straight_or_curve_groups.add((p,new))
            old_flag,old_op,old_ends,old_word = source.parcels[p].edge[oi]
            old_rd = source.parcels[p].street.get(oi)
            page = result[p]
            edge = page.edges[new]
            changed_ordinals += new!=oi
            local_rekey[p,oi] = (new,j,d)
            need(word==old_word and page.street.get(new)==old_rd and edge["opaque"]==old_op,
                 "lost donor S5 word, S7 RD, or edge descriptor")
            if new in page.paths:
                need(d is True and j in (0,1) and old_rd is None, "invalid shape piece orientation or S7")
                pts = page.paths[new]
                q = source.model(pts[j],pts[j+1],source.cosine)
                need(pts[j:j+2]==(source.coords[a],source.coords[b]) and q==word,
                     "actual S10 vertex or native chord model differs from donor atom")
                # One area of geometric compaction. A prior real head cannot be
                # quietly replaced by a coordinate elsewhere in this revision.
                outer_src = a if j==0 else b
                expect_side = j
                foreign,slot = edge["ends"][expect_side]
                need(not foreign, "foreign S10 endpoints are not qualified")
                key = p,slot
                old_home = homes[outer_src]
                need(old_home[0]==p and mapping.setdefault(key,outer_src)==outer_src and
                     historical_heads.setdefault(old_home,key)==key, "wrong contracted S4 identity")
                shaped[p,new].append((j,old,word))
                counts["covered_s10_atoms"] += 1
            else:
                need(j==0 and d is ascending and edge["flags"]==old_flag and edge["length_word"]==word,
                     "changed straight edge semantic word/direction")
                for node,(old_remote,old_idx),(remote,idx) in zip(
                        (a,b) if d else (b,a),old_ends,edge["ends"],strict=True):
                    need(remote is old_remote, "changed typed endpoint role")
                    if remote:
                        need(idx==old_idx and page.foreign[idx]==source.coords[node],
                             "changed external endpoint identity")
                    else:
                        key = (p,idx)
                        old_home = homes[node]
                        need(page.pos[idx]==source.coords[node] and
                             mapping.setdefault(key,node)==node and historical_heads.setdefault(old_home,key)==key,
                             "typed local endpoint changed")
                counts["straight_physical_s5"] += 1
                counts["straight_nonlocal_copies"] += bool(old_flag&0x3000)
            counts["named_physical_s7"] += old_rd is not None
        counts["original_source_atoms"] += 1
    need(len(seen_physical)==116090 and counts["original_source_atoms"]==114653 and
         counts["named_physical_s7"]==44204 and counts["straight_nonlocal_copies"]==2874 and
         len(shaped)==sum(len(page.paths) for page in result.values()), "lost graph census")
    need(len({*mapping.values()})==len(mapping) and len(set(historical_heads.values()))==len(mapping),
         "multiple source nodes mapped to one head or duplicated head")
    need(straight_or_curve_groups=={(p,e) for p,page in result.items() for e in range(len(page.edges))} and
         mapping.keys()=={(p,i) for p,page in result.items() for i in page.arms},
         "wire keys not completely accounted")
    aliases_count = Counter(source.coords.values())
    aliases = {n:aliases_count[xy] for n,xy in source.coords.items()}
    base_pairs = {tuple(sorted(r[2:4])) for r in source.records}
    removed = set()
    for (p,e),r in sorted(shaped.items()):
        r.sort()
        need(len(r)==2 and [v[0] for v in r]==[0,1], "shape does not cover exactly two original atoms")
        pair,reason = bound_shape(source,r[0][1],r[1][1],aliases,base_pairs)
        need(pair is not None and pair[0]==p and pair[4]==result[p].paths[e],
             "unsafe S10 contraction: " + reason)
        _,_,_,old_mid,_,amounts = pair
        need((p,old_mid) not in removed and (p,old_mid) not in historical_heads and
             sum(amounts)==result[p].edges[e]["length_word"] and list(amounts)==[v[2] for v in r],
             "lost shape metric, duplicate/retained mid-S4 or changed source path")
        removed.add((p,old_mid))
        base_pairs.add(tuple(sorted((r[0][1][2],r[1][1][3]))))
    need(historical_heads.keys() | removed == {(p,i) for p,v in enumerate(source.parcels) for i in v.heads},
         "a donor local head was lost without an explicit substituted interior chord")
    # Every S4 head keeps the exact original incidence slot order after substituting
    # the new S5 ordinals and reorienting two OSM-directed shape arms.
    for (p,old_h),(_,new_h) in historical_heads.items():
        expect = []
        for old_i,side in source.parcels[p].heads[old_h].items():
            new_i,chord,_ = local_rekey[p,old_i]
            expect.append((new_i,chord if new_i in result[p].paths else side))
        need(expect==result[p].arms[new_h], "native S4 incidence order/side changed")
    new_control,_,_ = local_rekey[80,24]
    need(result[80].street.get(new_control)==1106 and result[80].edges[new_control]["length_word"]==60,
         "named Kosmichna control not preserved in new revision")
    return {**counts, "changed_ordinals_from_old_physical_keys":changed_ordinals,
            "curves":len(shaped),"retained_source_s4_heads":len(mapping),"replaced_degree_two_s4":len(removed),
            "kosmichna":{"old_key":"0x00050018","new_key":f"0x{(80<<12)|new_control:08x}",
                         "rd":1106,"word":60}, "physical_s5_records":len(straight_or_curve_groups),
            "s4_order_with_exact_new_keys_matches":True,
            "interparcel_pairs_preserved":counts["straight_nonlocal_copies"]//2}


def independent(source, root):
    need(root.is_dir() and not root.is_symlink() and root.name.endswith(".NON_DRIVABLE") and
         {p.name for p in root.iterdir()}=={OUTPUT,ATOMS,MANIFEST},"unexpected output inventory")
    paths = [root/name for name in (OUTPUT,ATOMS,MANIFEST)]
    caps = (2*1024*1024,32*1024*1024,16*1024)
    # Unlike the Git source pin, the output manifest may be caller-edited.
    blobs = []
    for path,lim in zip(paths,caps,strict=True):
        need(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=lim,"wrong output type/extent")
        blob, _ = source.wire.regular(path,path.stat().st_size)
        blobs.append(blob)
    mp0,witness,claim=blobs
    alleged = source.wire.json_strict(claim)
    need(claim==canonical(alleged)+b"\n" and alleged["schema"]==PROFILE and
         all(type(alleged[k]) is type(v) and alleged[k]==v for k,v in {**FLAGS,**source.pins}.items()) and
         alleged["mp0_sha256"]==digest(mp0) and alleged["atom_bindings_sha256"]==digest(witness) and
         alleged["mp0_sha256"]!=source.pins["base_mp0_sha256"], "unacceptable release flag or stale/mixed revision")
    decoded,rows = pages(source,mp0)
    proof = align(source,decoded,mp0,witness)
    expected = {"max_logical_parcel":max(r[5] for r in rows), "max_stored_parcel":max(r[6] for r in rows),
                "parcels":len(rows), "shaped_s5":proof["curves"], "straight_s5":proof["straight_physical_s5"],
                "logical_source_atoms":proof["original_source_atoms"], "mp0_bytes":len(mp0),
                "expanded_physical_atom_copies":proof["covered_s10_atoms"]+proof["straight_physical_s5"],
                "source_atom_copies_represented_by_a_chord_in_s10":proof["covered_s10_atoms"],
                "old_physical_atom_copies_with_changed_ordinal":proof["changed_ordinals_from_old_physical_keys"],
                "changed_parcels":sum(digest(page.raw)!=source.parcels[p].raw_hash for p,page in decoded.items())}
    need(all(type(alleged[k]) is int and alleged[k]==v for k,v in expected.items()),
         "build counters disagree with independent readback")
    return dict(**FLAGS, **proof, **expected, mp0_sha256=digest(mp0),
                build_manifest_sha256=digest(claim), atom_bindings_sha256=digest(witness)),decoded


def replay_native(repo,modules,decoded,cohort):
    # Pinned MF006 helper verifies all relevant immutable ABI modules and LUT.
    from s10_common_010 import ROOT,inspect,load_module
    base = repo/ROOT
    p = base/"omega_absolute_006/s10_author_atoms_mf6.py"
    inspect(p,"f98ba9e54dfff125a949899864b5f36913cbb1bac5f0bfac0d7b353df98af3ee")
    import sys
    sys.path.insert(0,str(p.parent))
    prev = load_module("_s10_native_carrier_010",p)
    engine,_,pick,xy_lines,xy_ref = prev.helpers(repo,modules)
    # A stock normalizer interprets the entire parcel, so cover six physical
    # scales and four local ordinals each, while normalizing each page just once.
    if cohort == "parcels":
        distinct = [(p,e) for p,page in sorted(decoded.items()) for e in page.paths]
        need(len(distinct)>=24,"not enough shapes for a stock sample across local ordinals")
        selected = [distinct[(len(distinct)-1)*i//23] for i in range(24)]
    else:
        need(cohort=="size","unknown stock replay cohort")
        ranked = sorted((len(page.raw),p) for p,page in decoded.items() if len(page.paths)>=4)
        need(len(ranked)>=6,"not enough multi-curve parcels for a stock sample")
        sample = [ranked[(len(ranked)-1)*i//5][1] for i in range(6)]
        selected = []
        for p in sample:
            edges = sorted(decoded[p].paths)
            selected.extend((p,edges[(len(edges)-1)*i//3]) for i in range(4))
    controls = []
    grid = 0
    cache = {}
    for p,e in selected:
        page = decoded[p]
        if p not in cache:
            cache[p] = engine.norm(page.raw)
        norm = cache[p]
        path = page.paths[e]
        line, steps = engine.stock_vertices(norm,e,3)
        need(xy_lines(line)==path,"native S10 geometry differs in actual compiled parcel")
        words=tuple(engine.chord(line[k*12:(k+2)*12],path[k:k+2]) for k in (0,1))
        total=page.edges[e]["length_word"]
        need(unpack_from("<I",norm[2],16*e+12)[0]==total and total==sum(words),
             "actual compiled S5 rounded word differs from native walk")
        for reverse in (False,True):
            bound = words[1 if reverse else 0]
            cuts = (0,bound-1,bound,bound+1,total)
            for offset in cuts:
                walk,chord,prior,segment,units = pick(engine,line,words,offset,reverse)
                point = xy_lines(engine.xy(segment,offset-prior))
                need(point==(xy_ref(xy_lines(segment),offset-prior,words[chord]),),
                     "native selected position differs from independent binary32 arithmetic")
                if offset==bound:
                    need(point==(path[1],),"new actual S10 missed source interior node")
                if offset==(total if not reverse else 0):
                    need(point==(path[2],),"S10 lost last source endpoint")
                if offset==(0 if not reverse else total):
                    need(point==(path[0],),"S10 lost first source endpoint")
                controls.append([p,e,chord,walk,reverse,offset,prior,units,steps,digest(canonical(point))])
                grid += 1
    return {"s10_geometry_cases":len(selected),"s10_parcels":len(cache),"native_xy_cases":grid,
            "trace_fingerprint":digest(canonical(controls)),"normalized_from_actual_new_container":True,
            "native_provider_used":False,"stock_fingerprints":engine.stock_fingerprints}


def main():
    p = ArgumentParser(description=__doc__)
    for name in ("repo","exact-h26","archive","modules","output","candidate"):
        p.add_argument("--"+name, type=Path, required=name!="candidate")
    p.add_argument("--native",action="store_true")
    p.add_argument("--native-cohort",choices=("size","parcels"))
    a = p.parse_args()
    try:
        need(a.native_cohort is None or a.native,"--native-cohort requires --native")
        source = source_inputs(a.repo,a.exact_h26,a.archive,a.modules,a.candidate)
        proof,decoded = independent(source,a.output)
        if a.native:
            proof["native_component_replay"] = replay_native(a.repo.resolve(),a.modules,decoded,a.native_cohort or "size")
        print(canonical(proof).decode())
    except (ValueError,OSError,IndexError,KeyError) as e:
        p.exit(2,f"BLOCKED: {e}\n")


if __name__=="__main__":
    main()
