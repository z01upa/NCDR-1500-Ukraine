"""Connect unchanged Siemens junction projection to its original local arm filter.

Original BeNeLux MP0 only; no media services, live route context, device
transport, road permissions or map writing. A local incoming arm ordinal is a
scalar test stimulus. All link/side/mask/flag arrays must come from exact MP0.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
from hashlib import file_digest, sha256
from importlib.util import spec_from_file_location, module_from_spec
import json
from pathlib import Path
import struct
import sys

BASE = "8768613593da0e81b8aa71d5d656eb06712d28c3"
TREE = Path("research/omega-native-open-blocker-001")
IMG = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
VM_PIN = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
STAGE_PIN = {
    "omega_absolute_005/native_junction.py": "fbc0f1543ab36b3fdaed0d1809a16bd030c1d4f67d37e97ce3ad758f9ca69719",
    "map_factory_002/native_author_metric.py": "810695711feb098aaaab3777902b2d27136c5b6a8837dfc1267ae6a40f17d21f",
    "map_factory_001/s5_common.py": "5f91f1852e1cf702f8b2ce3e6cba3a9d6f75c76c280ef1b82844f6b0b201682e",
    "map_factory_001/s5_stock_distance.py": "b3aad2d9b7870bc2b6e6a6545bd184a80d25ef6f8e6b26dc54ac9b99ca7809a4",
    "map_factory_001/native_s5_consumers.py": "15e0722365b6783561efdda699fa3ba565c5e7e9523c82b1f06150394997ba66",
    "genesis_001/physical_witness.py": "63174e10b182ef332abff5437722f5fb9e59f57ba7fdbe06171da08130abe3c5",
    "one_road/s4_field_291.py": VM_PIN,
}
SIZE = 52
NODE_META = 0x18004000
NEIGHBORS = 0x010F6D60
GUARD = bytes([0xC1]) * 16
S5 = struct.Struct("<HIHHI")
CASE_LABELS = (
    "long_mixed_orientation", "short_mixed_orientation",
    "foreign_far_endpoint", "nonself_excluded_by_mask",
    "nonself_excluded_by_direction", "nonself_both_reasons",
    "nonself_allowed", "wrong_side_changes_matrix",
    "wrong_slot_changes_matrix", "mask_only_changes_matrix",
    "direction_only_changes_matrix", "both_directions_present",
    "last_arm_has_matrix_bit",
)


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(raw):
    return sha256(raw).hexdigest()


def filehash(path):
    with path.open("rb") as source:
        return file_digest(source, "sha256").hexdigest()


def pinned(path, value):
    data = path.read_bytes()
    need(digest(data) == value, "wrong pinned source: " + path.name)
    return data


def load(path, value, name=None):
    code = pinned(path, value)
    spec = spec_from_file_location(name or path.stem, path)
    mod = module_from_spec(spec)
    sys.modules[spec.name] = mod
    exec(compile(code, str(path), "exec"), vars(mod))
    return mod


def p32(n):
    return struct.pack("<I", n)


def w32(b, at):
    return struct.unpack_from("<I", b, at)[0]


def source_arms(arms, edges):
    """Wire-only roles: (edge ordinal, node end, two mask bytes, flag word)."""
    return [(e, side, ((edges[e][1] >> 16) & 255, (edges[e][1] >> 24) & 255), edges[e][0])
            for e, side in arms]


def oracle(wire, anchor, *, reverse_mask_side=False, only_mask=False, only_direction=False):
    need(1 <= len(wire) <= 8 and 0 <= anchor < len(wire), "anchor not a physical S4 slot")
    need(not (only_mask and only_direction), "ambiguous oracle comparison")
    excluded, rows = 0, []
    for slot, (edge, side, masks, flags) in enumerate(wire):
        need(side in (0, 1), "not a physical S5 endpoint side")
        raw_mask = masks[side ^ bool(reverse_mask_side)]
        pair = bool(raw_mask & (1 << anchor))
        opposite_marker = bool(flags & (0x0100 << (1 - side)))
        # Locally excluded: exact matrix bit or required marker missing.
        # Neither this model nor its complement is a road-access oracle.
        blocked = pair and not only_direction or not opposite_marker and not only_mask
        excluded |= int(blocked) << slot
        rows.append((pair, opposite_marker))
    return excluded, rows


def labels(wire, anchor):
    n = len(wire)
    result, reasons = oracle(wire, anchor)
    lab = set()
    if {v[1] for v in wire} == {0, 1}:
        lab.add("long_mixed_orientation" if n > 4 else "short_mixed_orientation")
    if any(a[3] & (0x1000 << (1 - a[1])) for a in wire):
        lab.add("foreign_far_endpoint")
    for i, (pair, marker) in enumerate(reasons):
        if i == anchor:
            continue
        lab.add({(True, True): "nonself_excluded_by_mask",
                 (True, False): "nonself_both_reasons",
                 (False, False): "nonself_excluded_by_direction",
                 (False, True): "nonself_allowed"}[(pair, marker)])
    if oracle(wire, anchor, reverse_mask_side=True)[0] != result:
        lab.add("wrong_side_changes_matrix")
    if n > 1 and oracle(wire, (anchor+1) % n)[0] != result:
        lab.add("wrong_slot_changes_matrix")
    if oracle(wire, anchor, only_mask=True)[0] != result:
        lab.add("mask_only_changes_matrix")
    if oracle(wire, anchor, only_direction=True)[0] != result:
        lab.add("direction_only_changes_matrix")
    if any((flags & 0x0300) == 0x0300 for e, side, masks, flags in wire):
        lab.add("both_directions_present")
    if n > 4 and anchor == n-1 and any(pair for pair, _ in reasons):
        lab.add("last_arm_has_matrix_bit")
    return lab


def static_binding(native):
    """Check the untouched callers, not just the leaf's numerical behavior."""
    import pypcode
    text = native.nav
    def source(pc, size):
        at = pc - 0xFD1000
        return text[at:at+size]
    ctx = pypcode.Context("SuperH4:LE:32:default")
    def ins(pc, name, body):
        cmds = ctx.disassemble(source(pc,2),base_address=pc).instructions
        need(len(cmds) == 1 and cmds[0].mnem.lower() == name and
             cmds[0].body.replace(" ", "").lower() == body.replace(" ", "").lower(),
             f"stock routing instruction at {pc:x} differs")
    for at,a,b in (
        (0x10AB54C,"mov.l","0x10ab640,r6"),
        (0x10AB552,"bsr","0x10ac04c"),
        (0x10AC05E,"mov","r6,r13"),
        (0x10AC108,"mov.l","0x10ac240,r0"),
        (0x10AC10C,"jsr","@r0"),
        (0x10AC10E,"mov","r13,r6"),
        (0x10688CC,"bsr","0x10688e8"),
        (0x10688CE,"mov","#0x2,r7"),
        (0x1068A30,"bsr","0x106886c"),
        (0x106887C,"mov.b","r0,@(0x11,GBR)"),
        (0x1068880,"mov.b","r0,@(0x10,GBR)"),
        (0x10AC148,"bsr","0x10ac5ac"),
        (0x10AC16C,"mov.l","0x10ac250,r12"),
        (0x10AC182,"mov.b","@(r0,r2),r2"),
        (0x10AC188,"mov.l","0x10ac250,r12"),
        (0x10AC18E,"bsr","0x10ac72c"),
        (0x10AC190,"mov","r12,r5"),
        (0x10AC200,"tst","r13,r11"),
        (0x10AC202,"bf","0x10ac1de"),
    ):
        ins(at,a,b)
    need(int.from_bytes(source(0x10AB640,4),"little")==NEIGHBORS==
         int.from_bytes(source(0x10AC250,4),"little") and
         source(0x10AC240,4)==p32(0x10688C8), "real source buffer/callee identity not established")
    return {"successor_caller": "0x010AC04C", "mode2_projection_entry": "0x010688C8",
            "original_provider_call_not_executed_at": "0x01068930",
            "local_arm_projector_post_provider": "0x01068942",
            "s5_mask_copy": "0x0106886C",
            "production_neighbor_buffer": "0x010F6D60",
            "side_bits_writer_before_diagnostics": "0x010AC5AC..0x010AC5D8",
            "mask_caller_cut": "0x010AC188..0x010AC192",
            "mask_leaf": "0x010AC72C",
            "other_direction_raw_mask_cut": "0x010AC16A..0x010AC19A",
            "mask_test_by_successor_loop_static_only": "0x010AC200",
            "proof": "unchanged instruction bytes and actual PC-relative literals"}


def choose_cases(j, native, mp, order_reader, *, start=0):
    found = {}
    table = native.tables[0][1]
    scan = Counter()
    for p, (a, raw, count) in enumerate(order_reader[0]):
        if p < start:
            continue
        page = order_reader[1](mp[a:a+count], raw)[1]
        s4, edges = j.wire_rows(page)
        scan["parcels"] += 1
        for n, arms in j.heads(s4, edges):
            scan["s4_heads"] += 1
            if len(arms) < 2:
                continue
            rows = [edges[i] for i, _ in arms]
            if any(not 0 < w[4] <= 0x100000 or not table[(w[0]>>3)&15]
                   or ((w[0]>>3)&15) == 5 and (w[0]&7) > 4 for w in rows):
                continue
            scan["eligible_native_projector_heads"] += 1
            wire = source_arms(arms, edges)
            for anchor in range(len(wire)):
                for label in sorted(labels(wire, anchor)):
                    if label not in found:
                        found[label] = p, n, anchor, page, arms
        if found.keys() >= set(CASE_LABELS):
            break
        if p >= start + 255:
            break
    need({"long_mixed_orientation", "short_mixed_orientation", "foreign_far_endpoint",
          "nonself_excluded_by_mask", "nonself_excluded_by_direction", "nonself_allowed",
          "wrong_side_changes_matrix", "wrong_slot_changes_matrix",
          "mask_only_changes_matrix", "direction_only_changes_matrix"} <= found.keys(),
         "independent original diversity not established")
    groups = {}
    for label, (p,n,a,page,arms) in sorted(found.items()):
        key = p,n
        if key not in groups:
            groups[key] = [page, arms, {}]
        groups[key][2][label] = a
    return groups, scan, sorted(set(CASE_LABELS) - found.keys())


def ensure_projected(projected, p, n, arms, edges, normalization):
    meta, _, norm_rows, _ = normalization
    need(len(projected)==SIZE*len(arms), "incorrect projected arm extent")
    for i, (edge, side) in enumerate(arms):
        b = projected[i*SIZE:(1+i)*SIZE]
        f, d, u, v, length = edges[edge]
        want = norm_rows[16*edge:16*(edge+1)]
        need(w32(b,0)==(p<<12)|edge and b[4:8]==want[:4]
             and w32(b,8)==length and b[16:18]==want[4:6]==d.to_bytes(4,"little")[2:]
             and w32(b,20+4*side)==(p<<12)|n
             and (w32(b,20)==w32(b,24)) is False,
             "stock projected arm mismatch or ambiguous local side")
        expected_far = 0xfffffffe if f & (0x1000 << (1-side)) else (p<<12)|(v,u)[side]
        need(w32(b,20+4*(1-side))==expected_far and w32(meta,0x38)==len(edges),
             "stock projected endpoint sentinel/identity mismatch")


def side_word(native, projected, p, n, arms):
    """Run the stock +0x38 writer, stopping before route-diagnostic globals."""
    def setup(v):
        v.put(NODE_META+4,p32((p<<12)|n))
        v.put(NEIGHBORS, projected)
    _, v, log = native.leaf(b"", (0x10AC5AC,0x10AC5D8),
        {"r4":NODE_META,"r5":NEIGHBORS,"r6":len(arms)}, 0, stop=0x10AC5DA,
        setup=setup, budget=170, watch=((NODE_META+0x38,NODE_META+0x3a,"side output"),
            (NEIGHBORS,NEIGHBORS+len(projected),"actual native projected arms")))
    block = v.read(NODE_META+0x38,2)
    need(int.from_bytes(block,"little")==sum(side<<i for i,(_,side) in enumerate(arms)),
         "native orientation word is not derived from local S4 sides")
    reads = [e for e in log if e["pc"]=="0x010AC5C0" and e["kind"]=="READ"]
    need([e["addr"] for e in reads]==[NEIGHBORS+24+i*SIZE for i in range(len(arms))],
         "stock side stitch did not read real arm endpoint words")
    return block,v.steps


def filter_call(native, projected, sidebytes, wire, anchor):
    """Enter the actual stock call sequence at the local mask leaf boundary."""
    count=len(wire)
    def setup(v):
        v.put(NEIGHBORS,projected)
        v.put(NEIGHBORS+len(projected),GUARD)
        v.put(NODE_META+0x38,sidebytes+struct.pack("<H",anchor))
        v.put(native.STACK+0x14,p32(count))
    _, v, log = native.leaf(b"", (0x10AC188,0x10AC190),
        {"r10":NODE_META}, 0, stop=0x10AC192,
        allowed=((0x10AC72C,0x10AC79C),), setup=setup, budget=55*count+60,
        watch=((NEIGHBORS,NEIGHBORS+len(projected)+len(GUARD),"unaltered projected arms"),))
    expect, reasons = oracle(wire,anchor)
    actual=v.regs()["r0"]
    need(actual==expect, "actual Siemens exclusion bits differ from S5/S4 oracle")
    reads=[e for e in log if e["kind"]=="READ"]
    need(len(log)==len(reads), "native mask unexpectedly wrote project data")
    mask_reads=[e for e in reads if e["pc"]=="0x010AC75E"]
    expected_byte_addresses=[NEIGHBORS+i*SIZE+16+side for i,(_,side,_,_) in enumerate(wire)]
    need([(e["addr"],e["size"],e["value"]) for e in mask_reads]
        == [(addr,1,wire[i][2][wire[i][1]]) for i,addr in enumerate(expected_byte_addresses)],
        "mask reader not bound to both actual stored endpoint mask bytes")
    flag_reads=[e for e in reads if e["pc"]=="0x010AC774"]
    need([e["addr"] for e in flag_reads]
        == [NEIGHBORS+i*SIZE+4 for i,(pair,_) in enumerate(reasons) if not pair]
         and v.read(NEIGHBORS,len(projected)+len(GUARD))==projected+GUARD,
         "native short-circuit branch/address or read-only postcondition differs")
    return {"input_incoming_arm_ordinal":anchor,
            "stock_exclusion_bits":actual,
            "stock_steps":v.steps, "stock_mask_byte_reads":len(mask_reads),
            "stock_direction_loads":len(flag_reads),
            "wrong_side_oracle_mismatch":oracle(wire,anchor,reverse_mask_side=True)[0]!=actual,
            "next_anchor_oracle_mismatch":oracle(wire,(anchor+1)%count)[0]!=actual,
            "mask_only_oracle_mismatch":oracle(wire,anchor,only_mask=True)[0]!=actual,
            "direction_only_oracle_mismatch":oracle(wire,anchor,only_direction=True)[0]!=actual,
            "reason_counts_nonself":dict(sorted(Counter(
                {(True, True):"mask_only", (True, False):"mask_and_missing_marker",
                 (False, False):"missing_marker_only", (False, True):"not_excluded_here"}[(pair,marker)]
                for i,(pair,marker) in enumerate(reasons) if i!=anchor).items())),
           }


def alternate_mask_cut(native, projected, sidebytes, wire, anchor):
    """The other static SX branch loads the anchor mask row, not the forward column."""
    def setup_slot(v):
        v.put(NODE_META+0x38,sidebytes)
    # This genuine tail writes the selected physical slot and extracts the
    # matching side from the native orientation word. Stop before route flags.
    _,v,_=native.leaf(b"", (0x10AC6C6,0x10AC6DA),{"r8":NODE_META,"r11":anchor},0,
                      stop=0x10AC6DC,setup=setup_slot,budget=40)
    slot_state=v.read(NODE_META+0x38,6)
    side=wire[anchor][1]
    need(struct.unpack("<HHH",slot_state)==(int.from_bytes(sidebytes,"little"),anchor,side),
         "stock selected S4 anchor/side extraction mismatch")
    def setup(vv):
        vv.put(NODE_META+0x38,slot_state)
        vv.put(NEIGHBORS,projected)
    _,w,log=native.leaf(b"", (0x10AC16A,0x10AC186),{"r10":NODE_META},0,
             stop=0x10AC19A,setup=setup,budget=45,watch=((NEIGHBORS,NEIGHBORS+len(projected),"unchanged projected arms"),))
    row_raw=wire[anchor][2][side]
    need(w.regs()["r11"]==row_raw and
         [(z["pc"],z["kind"],z["addr"],z["size"],z["value"]) for z in log]
         ==[("0x010AC182","READ",NEIGHBORS+anchor*SIZE+16+side,1,row_raw)],
         "other branch read is not from the actual original anchor mask byte")
    relevant=(1<<len(wire))-1
    only_forward_mask_bits=oracle(wire,anchor,only_mask=True)[0]
    return {"stock_anchor_slot_and_side_steps":v.steps,"stock_other_direction_read_steps":w.steps,
            "stock_raw_mask_low_arm_bits":row_raw & relevant,
            "raw_row_differs_from_forward_mask_column":(row_raw & relevant)!=only_forward_mask_bits,
            "later_mode_and_policy_filters_not_run":True}


def turn_runtime(repo, modules):
    for name,value in STAGE_PIN.items():
        pinned(repo/TREE/name,value)
    for folder in ("one_road","genesis_001","map_factory_001","map_factory_002"):
        if str(repo/TREE/folder) not in sys.path:
            sys.path.insert(0,str(repo/TREE/folder))
    j=load(repo/TREE/"omega_absolute_005/native_junction.py",
             STAGE_PIN["omega_absolute_005/native_junction.py"])
    from native_author_metric import Native
    from s5_common import sources, disc_member, MEDIA
    root=repo/TREE
    helpers=sources(root,repo/"research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py",
                    root/"genesis_003/map_factory_length.py")
    return (j, Native(modules,root/"one_road/s4_field_291.py",root/"map_factory_001"),
            helpers, disc_member, MEDIA)


def execute_groups(j, native, controls):
    results=[]
    norm_cache={}
    totals=Counter()
    for (p,n),(page,arms,categories) in sorted(controls.items()):
        s4,edges=j.wire_rows(page)
        if p not in norm_cache:
            norm_cache[p] = native.norm(page)
        norm=norm_cache[p]
        data,count,nsteps,_=j.project(native,norm,p,n,2,0)
        need(count==len(arms), "mode2 arm count drift")
        projected=data[:SIZE*count]
        ensure_projected(projected,p,n,arms,edges,norm)
        sidebytes, sides_steps=side_word(native,projected,p,n,arms)
        wire=source_arms(arms,edges)
        lanes=[filter_call(native,projected,sidebytes,wire,a) for a in range(count)]
        for a,report in enumerate(lanes):
            report["alternate_raw_mask_path_only"]=alternate_mask_cut(native,projected,sidebytes,wire,a)
            totals.update(report["reason_counts_nonself"])
        totals["all_anchor_arm_pairs_with_self"] += len(arms)**2
        totals["native_anchor_executions"] += len(arms)
        totals["native_wrong_side_differentials"] += sum(x["wrong_side_oracle_mismatch"] for x in lanes)
        totals["native_wrong_anchor_differentials"] += sum(x["next_anchor_oracle_mismatch"] for x in lanes)
        totals["native_mask_only_differentials"] += sum(x["mask_only_oracle_mismatch"] for x in lanes)
        totals["native_alternate_raw_mask_reads"] += len(lanes)
        totals["native_raw_row_and_forward_mask_column_differentials"] += sum(
            x["alternate_raw_mask_path_only"]["raw_row_differs_from_forward_mask_column"] for x in lanes)
        totals["native_direction_only_differentials"] += sum(x["direction_only_oracle_mismatch"] for x in lanes)
        results.append({"parcel":p,"S4_head":n,"wire_and_normalized_sides_count":len(arms),
             "parcel_sha256":digest(page),"S4_and_S5_arm_sequence_sha256":digest(
                 b"".join(struct.pack("<HB",e,side)+S5.pack(*edges[e]) for e,side in arms)),
             "native_projected_arms_sha256":digest(projected),"anchor_categories":categories,
             "native_parcel_normalization_steps":norm[3],"native_mode2_projection_steps":nsteps,
             "native_side_word_steps":sides_steps,"anchors":lanes})
    return results, dict(sorted(totals.items()))


def run_turns(repo, modules, original):
    j,native,helpers,disc_member,media=turn_runtime(repo,modules)
    from s5_common import layout
    mp=disc_member(original,"BNL",helpers)
    bindings=static_binding(native)
    original_layout=layout(mp,helpers),helpers[1]
    camps=[]
    summary=Counter()
    for start in (0,80):
        controls,counts,absent=choose_cases(j,native,mp,original_layout,start=start)
        results,totals=execute_groups(j,native,controls)
        summary.update(totals)
        camps.append({"minimum_parcel":start,"original_census_selection":dict(counts),
                      "not_observed_in_bounded_prefix":absent,"native_controls":results,
                      "counts":totals})
    need(not (set(x["parcel"] for x in camps[0]["native_controls"]) &
              set(x["parcel"] for x in camps[1]["native_controls"])), "folds overlap")
    return {"schema":"omega-absolute-010-original-turn-filter-v1","base_commit":BASE,
            "input_original_BeNeLux_iso_sha256":media["BNL"][0],"MP0_sha256":digest(mp),
            "stock_pins":native.stock_fingerprints,"pinned_source_dependencies":STAGE_PIN,
            "real_code_edges_and_buffer_handoff":bindings,"original_disjoint_folds":camps,
            "native_component_counts":dict(sorted(summary.items())),
            "scope":"offline original parcel→mode2 post-provider projector→local orientation→local exclusion; "
                    "host carries exact buffers, incoming arm ordinal is scalar test input",
            "no_native_provider_or_thread":True,"bounded_local_branches_of_sx_expansion_only":True,
            "native_route":False,"native_writer_rules_or_access_proof":False,
            "release":"BLOCKER 001 / NO_GO"}


def main():
    import pypcode
    if sys.flags.optimize or sys.version_info[:2]!=(3,12) or pypcode.__version__!="3.3.3":
        raise SystemExit("Use Python 3.12 with PyPcode 3.3.3 without -O")
    p=ArgumentParser(description=__doc__)
    for name in ("repo","decoded","modules","original"):
        p.add_argument("--"+name,required=True,type=Path)
    a=p.parse_args()
    need(filehash(a.decoded/"addressed_image.bin")==IMG, "wrong exact addressed ROM image")
    print(json.dumps(run_turns(a.repo,a.modules,a.original),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
