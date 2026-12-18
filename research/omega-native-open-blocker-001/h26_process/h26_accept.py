"""H26 independent acceptance: exact H23 origins, repartitioned S5, S7-only MP0.

No factory writer imports. Use only read-only lab data and the pinned independent
parcel reader. A receipt describes structure and source continuity, not stock
registration, media compatibility, or destination selection.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
from struct import Struct, unpack_from
import zlib


BASE = "ac8f15c97ded9b0adc4e5e8726d182858b004df7"
OLD_GRAPH = "87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"
OLD_CROSS = "b5c33848cc1284677ed8aa92a865cf809724907443210173f219526c00eb822f"
OLD_TYPED = "fb8288caf7622014e08b8ddb869cf1961db269fa83353eec3860b603ced0177e"
READER = "773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c"
SOURCE = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
RD = "21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108"
CONTROL_ID = "8f93b19215c11ecc4ce1a0bad9870dc2aefb1b721c4c492aeebf3bfa8df3d966"
ROW = Struct("<4iI2H")
MARKER = b"(*$SIEMENS&^)NO_GO"
S7 = Struct("<HBI")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return sha256(b).hexdigest()


def canon(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def strict(blob):
    def pairs(items):
        d = dict(items)
        need(len(d) == len(items), "duplicate json property")
        return d
    return json.loads(blob, object_pairs_hook=pairs)


def get_reader(path):
    need(sha(path.read_bytes()) == READER, "independent reader mismatch")
    spec = importlib.util.spec_from_file_location("h26_independent_parcel_read", path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod.read


def quantity(b, at, stride=2):
    return int.from_bytes(b[at:at + stride], "little")


def graph(blob, read):
    need(len(blob) >= 114 and blob[:len(MARKER)] == MARKER and
         blob[len(MARKER):86] == bytes(86 - len(MARKER)), "unexpected or active MP0 header")
    count = quantity(blob,86,4); offset = 114 + 28 * count
    need(1 <= count <= 128 and count == quantity(blob,112) and offset < len(blob),
         "invalid MP0 catalogue count")
    need(blob[114 + 24 * count:offset] == bytes(4 * count), "unexpected MP0 catalogue trailer")
    rows, decoded, sizes = [], [], []
    catalogue = list(ROW.iter_unpack(blob[114:114 + count * 24]))
    need(quantity(blob,90,4) in (0,len(blob)-offset), "MP0 +90 physical data span wrong")
    for _,_,_,_,at,raw,stored in sorted(catalogue,key=lambda row:row[4]):
        need(at == offset and 46 <= raw <= 65535 and 0 < stored <= raw and at + stored <= len(blob),
             "MP0 physically overlaps, gaps, wraps, or overruns")
        offset += stored
    for w,s,e,n,at,raw,stored in catalogue:
        packed = blob[at:at + stored]
        if raw == stored:
            data = packed
        else:
            d = zlib.decompressobj()
            try:
                data = d.decompress(packed, raw + 1)
            except zlib.error as exc:
                raise ValueError("MP0 parcel zlib stream invalid") from exc
            need(len(data) == raw and d.eof and not d.unused_data and not d.unconsumed_tail,
                 "MP0 zlib stream ambiguous or wrong extent")
        g = read(data)
        x,y = zip(*g["coordinates"])
        box = (w,s,e,n)
        need(box == (min(x),min(y),max(x),max(y)), "MP0 parcel bounds mismatch")
        need(not any(max(w,c[0]) <= min(e,c[2]) and max(s,c[1]) <= min(n,c[3]) for c in rows),
             "MP0 parcel boxes overlap")
        need(len(g["edges"]) <= 4096, "S5 exceeds twelve-bit parcel edge index")
        rows.append(box); decoded.append((data,g)); sizes.append((raw,stored))
    need(offset == len(blob) and unpack_from("<4i",blob,94) ==
         (min(c[0] for c in rows),min(c[1] for c in rows),max(c[2] for c in rows),max(c[3] for c in rows)),
         "MP0 root envelope or EOF mismatch")
    return rows, decoded, sizes


def check_wire_sections(g, empty):
    for i in (8,9) if not empty else (7,8,9):
        need(not g["sections"][i] and g["index"][i][1] == 0, "unexpected address section")


def validate_cross(cross, blob, decoded):
    src = cross["summary"]; rows = cross["records"]
    need(src["schema"] == "mp0-physical-crosswalk-v1" and src["release"] == "NO_GO" and
         src["address_inference"] is False and src["source_sha256"] == SOURCE and
         src["mp0_sha256"] == sha(blob) and src["records_sha256"] == sha(canon(rows)),
         "crosswalk does not bind the exact source and graph")
    need(len(rows) == src["logical_edges"] == 114653, "wrong source occurrence cardinality")
    scope, owners, physical, local = {}, {}, {}, {}
    coordinate_heads, foreign_points = defaultdict(set), set()
    for w,o,a,b,forward,h0,h1,copies in rows:
        ident = (w,o,a,b,forward)
        need(all(type(k) is int for k in (w,o,a,b)) and min(w,a,b)>0 and o>=0 and
             type(forward) is bool and forward == (a < b) and ident not in scope,
             "crosswalk identity/orientation duplicate")
        ordered = (a,b) if forward else (b,a)
        heads = (tuple(h0),tuple(h1))
        for node,(p,k) in zip(ordered,heads,strict=True):
            need(type(p) is int and type(k) is int and 0 <= p < len(decoded), "wrong S4 parcel")
            g = decoded[p][1]
            need(k in g["nodes"], "crosswalk resolves S4 continuation or absent slot")
            state = (p,k,g["coordinates"][k])
            coordinate_heads[state[2]].add((p,k))
            need(owners.setdefault(node,state) == state and local.setdefault((p,k),node) == node,
                 "one source node has multiple physical S4 heads, or heads alias")
        want_parcels = {h[0] for h in heads}
        need(h0 != h1 and len(copies) == len(want_parcels) and {c[0] for c in copies} == want_parcels,
             "missing or extra reciprocal physical S5")
        keys, attrs = [], []
        for p,e,x,y in copies:
            g = decoded[p][1]; ref = (p,e)
            need(type(e) is int and 0 <= e < len(g["edges"]) and ref not in physical, "wrong or repeated S5 key")
            info = g["edges"][e]; wire = (x,y)
            need(tuple(map(tuple,wire)) == tuple(info["ends"]), "serialized S5 disagrees with crosswalk")
            for side,((foreign,slot),head,node) in enumerate(zip(wire,heads,ordered,strict=True)):
                need(type(foreign) is bool and foreign == (head[0] != p), "wrong S5 endpoint locality")
                if foreign:
                    xy = g["secondary"][slot]
                    need(xy == owners[node][2], "reciprocal S2 points to another source coordinate")
                    foreign_points.add(xy)
                else:
                    need(head == (p,slot), "S5 local reference does not hit the bound S4 head")
                    node_data=g["nodes"][slot]
                    lane=node_data["refs"].index(e)
                    prefix = node_data["prefix"]
                    mask = prefix[1] if len(prefix)==4 else prefix[0]>>4
                    need(((mask>>lane)&1) == side, "S4 encoded endpoint side differs from directed S5")
            attr = (info["flags"] & ~0x3000,info["opaque"],info["length_word"])
            attrs.append(attr); keys.append(ref); physical[ref] = ident
        need(len(set(attrs)) == 1, "pair differs in non-locality S5 attributes")
        scope[ident] = (sorted(keys), attrs[0])
    need(all(len({p for p,_ in hs}) == 1 for hs in coordinate_heads.values()),
         "coincident source heads were moved into different parcels")
    need(all(len(coordinate_heads[x]) == 1 for x in foreign_points),
         "S2 reference targets an ambiguous coincident group")
    need(len(physical) == src["physical_s5"] == sum(len(g["edges"]) for _,g in decoded) and
         len(physical) - len(scope) == src["reciprocal_pairs"] and
         len(owners) == src["source_heads"] == sum(len(g["nodes"]) for _,g in decoded),
         "crosswalk missed physical S4 or S5")
    return scope,owners,physical


def rd_owners(rd, typed, old, physical):
    need(sha(rd) == RD and len(rd) == 94 + 60 * 2976 and
         unpack_from("<HII",rd,84) == (4,2976,len(rd)), "wrong canonical RD")
    need(sha(canon(typed)) == OLD_TYPED and typed["graph_sha256"] == OLD_GRAPH and
         typed["rd_sha256"] == RD and typed["release"] == "NO_GO" and typed["native_accepted"] is False,
         "stale or modified canonical typed H23 evidence")
    rds, covered = {}, set()
    for ident,(city,ri,refs) in typed["records"].items():
        need(type(ri) is int and 0 <= ri < 2976 and quantity(rd,94+60*ri,4) == city,
             "RD city domain mismatch")
        keys = [(p,e) for k,p,e in refs if k == "S5_EDGE"]
        need(len(keys) == len(refs) and all(k in physical for k in keys), "not a pinned old S5")
        owners = {physical[k] for k in keys}
        need(len(owners) == 1, "typed RD spans multiple source occurrences")
        v = owners.pop()
        need(v not in rds and sorted(keys) == old[v][0], "an old named occurrence lost a physical copy")
        rds[v] = ri; covered.add(ri)
    need(len(rds) == 43374 and len(covered) == 2976, "missing RD association domain")
    c = typed["records"][CONTROL_ID]
    need(c == [0,1106,[["S5_EDGE",19,24]]], "H23 Kosmichna control drift")
    return rds, physical[(19,24)]


def examine(old_graph,new_graph,final_graph,old_cross_blob,new_cross_blob,typed_blob,rd,read):
    need(sha(old_graph) == OLD_GRAPH and sha(old_cross_blob) == OLD_CROSS, "frozen H23 graph/crosswalk mismatch")
    need(old_graph[64:84] == new_graph[64:84] == final_graph[64:84], "unsupported change to MP0 +64")
    ob,od,oz = graph(old_graph,read)
    nb,nd,nz = graph(new_graph,read)
    fb,fd,fz = graph(final_graph,read)
    need(nb == fb and new_graph[:90] == final_graph[:90] and new_graph[94:114] == final_graph[94:114],
         "S7 packing changed the no-address partition/catalogue contract")
    # Author formats can preserve a separately unresolved +90. Equality is
    # accepted without assigning meaning; if changed it must equal physical
    # post-catalogue span. Do not assign an OEM version or reader semantics.
    p90=lambda b: quantity(b,90,4)
    extent=lambda b,boxes: len(b) - (114 + len(boxes)*28)
    if p90(final_graph) != p90(new_graph):
        need(p90(final_graph) == extent(final_graph,fb), "MP0 +90 change is not physical data extent")
    for _,g in od+nd:
        check_wire_sections(g,True)
    a,heads_a,physical_old = validate_cross(strict(old_cross_blob),old_graph,od)
    b,heads_b,physical_new = validate_cross(strict(new_cross_blob),new_graph,nd)
    need(a.keys() == b.keys() and heads_a.keys() == heads_b.keys(),
         "old/new source occurrence or S4 node identity domain changed")
    parent = {}
    for node,(bp,bk,bxy) in heads_b.items():
        ap,ak,axy = heads_a[node]
        need(axy == bxy and parent.setdefault(bp,ap) == ap, "a new parcel mixes old parcels or moves a source point")
    need(set(parent.values()) == set(range(len(od))), "an old parcel has no refined successor")
    rds, control = rd_owners(rd,strict(typed_blob),a,physical_old)
    want = defaultdict(dict); old_need = Counter(); copy_transitions = Counter(); names = Counter()
    for occurrence,(prev,attrs) in a.items():
        curr,after = b[occurrence]
        need(attrs == after, "S5 non-locality geometry attributes changed")
        need(len(curr) >= len(prev) and {parent[p] for p,_ in curr} == {p for p,_ in prev},
             "lost previously existing reciprocal copy/parent")
        copy_transitions[f"{len(prev)}_to_{len(curr)}"] += 1
        ordinal = rds.get(occurrence)
        if ordinal is None:
            continue
        names[f"{len(prev)}_to_{len(curr)}"] += 1
        for pp,_ in prev:
            old_need[pp] += 7
        for pp,ee in curr:
            need(ee not in want[pp], "two author RD references use the same S5")
            want[pp][ee] = ordinal
    need(names["2_to_2"] == 812 and copy_transitions["2_to_2"] == 1397,
         "historical reciprocal occurrence coverage drift")
    old_over=[(p,oz[p][0]+v) for p,v in old_need.items() if oz[p][0]+v > 65535]
    need(len(old_over) == 2, "old capacity control differs")
    total = 0
    for p,((raw,geo),(final,g)) in enumerate(zip(nd,fd,strict=True)):
        check_wire_sections(g,False)
        data = g["sections"][7]
        count = g["index"][7][1]
        need(count*7 == len(data) == 7*len(want.get(p,{})) and
             fz[p][0] == nz[p][0] + len(data), "S7 count/raw size or capacity mismatch")
        found=[]
        for e,tag,rd in S7.iter_unpack(data):
            need(tag == 0 and want[p].get(e) == rd, "stale S5 or wrong RD in actual S7 bytes")
            found.append(e)
        need(found == sorted(want.get(p,{})), "S7 not complete, sorted, and unique")
        need(all(g["sections"][i] == geo["sections"][i] for i in range(11) if i != 7),
             "a non-S7 section changed")
        at = g["index"][7][0]
        need(geo["index"][7][0] == at and raw[:28] == final[:28] and
             all(g["index"][i][1] == geo["index"][i][1] for i in range(11) if i != 7) and
             all(g["index"][i][0] == geo["index"][i][0] + (len(data) if i > 7 else 0)
                 for i in range(11)) and
             raw[46:] == final[46:at]+final[at+len(data):] and raw[44:46] == final[44:46],
             "logical inverse S7 removal does not reproduce the retained parcel")
        total += count
    keys = [f"0x{((p<<12)|e):08x}" for p,e in b[control][0]]
    return dict(schema="h26-independent-transaction-proof-v1", base_commit=BASE, release="NO_GO",
                drivable=False, stock_accepted=False, live_provider_claim=False, set_destination_claim=False,
                iso_created=False, old_mp0_sha256=OLD_GRAPH, source_sha256=SOURCE, rd_sha256=RD,
                geometry_mp0_sha256=sha(new_graph), final_s7_mp0_sha256=sha(final_graph),
                old_crosswalk_sha256=OLD_CROSS,new_crosswalk_sha256=sha(new_cross_blob),
                graph_identity_count=len(a), source_node_count=len(heads_b), old_parcels=len(ob),
                final_parcels=len(fb), s5_old=len(physical_old), s5_final=len(physical_new),
                old_capacity_overflows=sorted(old_over), final_capacity_overflows=0,
                final_max_raw_bytes=max(v[0] for v in fz), final_min_raw_headroom=65535-max(v[0] for v in fz),
                final_max_packed_bytes=max(v[1] for v in fz), all_old_reciprocal_owners_preserved=True,
                logical_copy_transitions=dict(sorted(copy_transitions.items())),
                named_copy_transitions=dict(sorted(names.items())),
                s7_associations_read_back=total, s7_changed_parcels=sum(bool(x) for x in want.values()),
                field_plus64_unchanged=True, plus90_unchanged=p90(new_graph)==p90(final_graph),
                stock_header_versions_asserted=False, original_kosmichna_key="0x00013018",
                original_kharkiv_only_key_not_replaced="0x00028012", current_kosmichna_source_keys=keys,
                none_of_s8_s9_emitted=True)


def main():
    a=argparse.ArgumentParser(description=__doc__)
    for key in ("old_graph","geometry_graph","s7_graph","old_crosswalk","new_crosswalk","typed","rd","reader"):
        a.add_argument(key,type=Path)
    a.add_argument("--repeat-final",type=Path,help="second independently rebuilt lab graph, if available")
    o=a.parse_args()
    data=[getattr(o,k).read_bytes() for k in
          ("old_graph","geometry_graph","s7_graph","old_crosswalk","new_crosswalk","typed","rd")]
    result=examine(*data,get_reader(o.reader))
    if o.repeat_final is not None:
        need(o.repeat_final.read_bytes() == data[2],"separate final builds differ")
        result["separate_final_graph_bytes_equal"] = True
    print(json.dumps(result,indent=2,sort_keys=True))


if __name__ == "__main__":
    main()
