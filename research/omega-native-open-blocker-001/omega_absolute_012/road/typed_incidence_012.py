#!/usr/bin/env python3
"""Edition-bound S4->S5 incidence reader and typed handoff compiler.

Reads only exact original map resources or the frozen strict laboratory MP0.
Unknown roles remain explicit and no arm lists, graph bytes, routing masks or
services are changed. Native observation runs only on a fully in-range page
from the original medium, never on a held source extent with unresolved bounds.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import ctypes
from functools import lru_cache
import os
import tempfile
from pathlib import Path
import stat
import struct
import subprocess
import sys

BASE = "f3811485a3f76977114d70ed045037f89980812b"
TREE = Path("research/omega-native-open-blocker-001")
ISO_HELPER = "map_factory_001/s5_endpoint_audit.py"
ISO_HELPER_SHA = "d94b805acbad99c3604687d45e07d6ea762212db16d7d0ed9d2e35cf09cc3a98"
NATIVE = "omega_absolute_010/navigation/turn_filter_010.py"
NATIVE_SHA = "f042061e17e1dd9f67e4c6eaf9c39e1fb604e292b2f65bb594cbaae818be5593"
H26 = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
SC_NATIVE_P = 4237
SC_NATIVE_SHA = "47ff70bdc3eb35deb1e484cae759835e32fb832954b0c10c0db9b8fc15f6ea27"
TAG_CONTROLS = {
    "7184": {1109:"37cc770fb567f3a66c0fa9351ce261314543226aae257a696e1e02c1b4b4b90b",
             4403:"8b0911192a279482cc88106117495d5bce5d4e87d477ac5bcbef2a67cb032d7c"},
    "7186": {5348:"b0ba18cf98e2361fbbb507f12d081c9ce334604b7574eac238446a3ca1bd535e"},
}
SIDE = (0x1000, 0x2000)
ENDPOINT_MARKER = (0x0100, 0x0200)
EDITION_IDS = ("7178", "7182", "7183", "7184", "7185", "7186", "7187", "7188")
EDGE = struct.Struct("<H4BHHI")
SECTION = struct.Struct("<23H")
DEGREES = tuple(struct.Struct("<" + d*"H") for d in range(9))
PLAN_MAGIC = b"OMP0-INCIDENCE-012\x00"
LOOKUP_HEAD = struct.Struct("<IHBB")  # parcel, nominal local head, slot count, flags
LOOKUP_SLOT = struct.Struct("<HBB")  # authentic ordinal, advertised side, relation disposition
REL = {"exact": 0, "different_local_head": 1, "advertised_external": 2, "outside_S5": 3}
HOLD = "BLOCKER 001 / NO_GO"


def need(test, why):
    if not test:
        raise ValueError(why)


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(v):
    return (json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def load_pinned(p, pin, name):
    src = p.read_bytes()
    need(digest(src) == pin, "immutable dependency differs: " + p.name)
    spec = spec_from_file_location(name, p)
    mod = module_from_spec(spec)
    sys.modules[name] = mod
    exec(compile(src, str(p), "exec"), vars(mod))
    return mod


def pinned_repo(repo):
    need(subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), "rev-parse", "HEAD"],
                                 text=True, timeout=30).strip() == BASE,
         "expected the exact OMEGA 011 base checkout")


def stable_stat(p):
    st = p.stat(follow_symlinks=False)
    need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 1 << 30, "expected a plain bounded input file")
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def u16(p, off):
    return struct.unpack_from("<H", p, off)[0]


def u32(p, off):
    return struct.unpack_from("<I", p, off)[0]


@dataclass(slots=True)
class Parcel:
    raw: bytes
    offsets: tuple
    counts: tuple
    edges: tuple
    heads: dict
    issues: list
    good: list
    blocked: set
    role_occurrences: dict

    def typed_slot_flags(self):
        # Two separate flags: slot membership as stored, and whether the entire
        # ordered head is safe to hand to a typed consumer. A held head is never
        # compacted; the S5 mask bits are in the original slot order.
        for h, arms in self.heads.items():
            yield h, (h in self.blocked), tuple(
                (e, s, REL[status]) for e, s, status in arms)


def parse_page(raw):
    d = SECTION.unpack_from(raw)
    offsets = d[:22:2] + (len(raw),)
    counts = d[1:22:2]
    need(offsets[0] == 46 and offsets == tuple(sorted(offsets)) and
         offsets[10] + d[22] == offsets[11] and
         offsets[5]-offsets[4] == 10*counts[4] and
         offsets[6]-offsets[5] == 14*counts[5], "unsupported S4/S5 section extents")
    view = memoryview(raw)
    edges = tuple(EDGE.iter_unpack(view[offsets[5]:offsets[6]]))
    heads = {}
    issues = []
    blocked = set()
    side_seen = [[0, 0] for _ in edges]
    occurrences = defaultdict(list)
    h = 0
    while h < counts[4]:
        at = offsets[4] + 10*h
        degree = raw[at] & 15
        need(1 <= degree <= 8, "unsupported S4 head degree")
        wide = degree > 4
        need(h + int(wide) < counts[4], "continued S4 head crosses its extent")
        layout = DEGREES[degree].unpack_from(raw, at+(4 if wide else 2))
        mask = raw[at+1] if wide else raw[at] >> 4
        arms = []
        for slot, edge in enumerate(layout):
            side = (mask>>slot)&1
            status = "exact"
            if edge >= len(edges):
                status = "outside_S5"
            elif edges[edge][0]&SIDE[side]:
                status = "advertised_external"
            elif edges[edge][5+side] != h:
                status = "different_local_head"
            else:
                side_seen[edge][side] += 1
            if status != "exact":
                issues.append((h, slot, edge, side, status))
                blocked.add(h)
            occurrences[edge, side].append(h)
            arms.append((edge, side, status))
        # Never coalesce two slots to one edge, even when both are in range.
        if len(set(layout)) != degree:
            issues.append((h, -1, -1, -1, "repeated_S5_in_one_head"))
            blocked.add(h)
        heads[h] = tuple(arms)
        h += 1 + int(wide)
    need(h == counts[4], "S4 continuation count drift")
    good = [0, 0]
    for e,row in enumerate(edges):
        for side in (0,1):
            idx = row[5+side]
            if row[0]&SIDE[side]:
                if idx >= counts[2]:
                    issues.append((-1, -1, e, side, "foreign_endpoint_outside_S2"))
            elif idx >= counts[0] or idx not in heads:
                issues.append((idx, -1, e, side, "local_endpoint_without_physical_S4_head"))
            elif side_seen[e][side] != 1:
                kind = "unlisted_local_side" if not side_seen[e][side] else "multiply_listed_exact_side"
                issues.append((idx, -1, e, side, kind))
                blocked.add(idx)
            else:
                good[side] += 1
    # Even if canonical data exists, a second unrelated reference to that same
    # (S5,side) is not a license to repoint or renumber an arm. Store the
    # canonical endpoint but hold every local head touching that edge.
    disputed = {e for _h,_j,e,_s,status in issues if 0 <= e < len(edges)}
    for e in disputed:
        for side in (0,1):
            f = edges[e][0]
            if not f&SIDE[side] and edges[e][5+side] in heads:
                blocked.add(edges[e][5+side])
    return Parcel(raw, offsets, counts, edges, heads, issues, good, blocked, occurrences)


def parcel_record(p, result):
    """Publish only input hashes and counters, not original numeric geography."""
    issue_counts = Counter(v[-1] for v in result.issues)
    affected = {h for h,j,e,s,status in result.issues if h in result.heads and j >= 0}
    rows, bad = result.edges, result.issues
    reasons = Counter()
    for h,j,e,s,name in bad:
        if j < 0 or e >= len(rows):
            continue
        r = rows[e]
        near, far = r[5+s], r[6-s]
        reasons["in_range_advertised_side_"+str(s)] += 1
        localboth = not bool(r[0]&sum(SIDE))
        reasons["in_range_both_physical_ends_local"] += localboth
        reasons["in_range_opposite_side_would_match"] += not bool(r[0]&SIDE[1-s]) and far == h
        reasons["in_range_exact_canonical_advertisement_also_present"] += (
            not bool(r[0]&SIDE[s]) and any(
                ee == e and ss == s and z == "exact" for ee,ss,z in result.heads.get(near, ())))
    return {"parcel_fingerprint_sha256":digest(canonical(p)),
            "raw_parcel_sha256":digest(result.raw),
            "physical_S5":len(rows),"S4_heads":len(result.heads),
            "overlapping_heads_never_called_routes":len(result.blocked),
            "directly_affected_advertising_heads":len(affected),
            "all_original_S4_slot_count":sum(len(v) for v in result.heads.values()),
            "canonical_unique_local_sides":sum(result.good),
            "unresolved_source_roles":dict(sorted(issue_counts.items())),
            "in_range_controls":dict(sorted(reasons.items())),
            "distinct_in_range_disputed_S5":len({e for _h,j,e,_s,x in bad if j>=0 and e<len(rows)}),
            "native_projection_ok_to_attempt_only_for_pinned_eligible_controls":
                not any(c in issue_counts for c in ("outside_S5", "advertised_external",
                    "foreign_endpoint_outside_S2", "local_endpoint_without_physical_S4_head"))}


def update(st, page):
    st["scanned_parcels"] += 1
    st["typed_S4_heads"] += len(page.heads)
    st["physical_S5"] += len(page.edges)
    st["catalogued_S7"] += page.counts[7]
    st["canonical_unique_local_sides"] += sum(page.good)
    st["all_S4_slots_in_complete_sections"] += sum(len(a) for a in page.heads.values())
    for f,_,__,ma,mb,x,y,l in page.edges:
        st["raw_FF_FF"] += ma == mb == 255
        st["raw_no_direction_marker"] += not bool(f & 0x300)
        st["raw_unequal_end_masks"] += ma != mb
    st["held_parcels"] += bool(page.issues)
    st["held_heads_for_ordered_slot_handoff"] += len(page.blocked)
    st["unresolved_incidence_records"] += len(page.issues)
    st.update({f"reason_{name}":n for name,n in Counter(z[-1] for z in page.issues).items()})


def write_plan_record(f, parcel, flags, page_spec):
    for head, blocked, arms in page_spec.typed_slot_flags():
        f.write(LOOKUP_HEAD.pack(parcel, head, len(arms), flags | int(blocked)))
        for e,side,status in arms:
            f.write(LOOKUP_SLOT.pack(e,side,status))


def materialize_plan_segment(p, page, fp):
    """Materialize a private, edition-bound wire-role handoff, not route data."""
    # Parcel trust is independently encoded; no consumer may run a putative
    # route on a partially held original or transport this artifact to a unit.
    write_plan_record(fp, p, 2*bool(page.issues), page)


@lru_cache(maxsize=1)
def native_runtime(repo, modules):
    support=load_pinned(repo/TREE/NATIVE,NATIVE_SHA,"_omega012_graph_stock_turn")
    j,vm,_,_,_=support.turn_runtime(repo,modules)
    return j,vm


def tag_holdout(p, page, input_sha, helper, repo, modules):
    need(digest(page.raw)==input_sha and not page.issues,
         "tag control is not an exact clean original parcel")
    _,vm=native_runtime(repo,modules)
    meta,buffs,_,steps=vm.norm(page.raw)
    bs=dict(buffs)
    expected,unsigned=in_page_coordinates(page,helper)
    diff=Counter()
    seen=0
    for j,offset in enumerate((0x1c,0x24)):
        raw=bs.get(u32(meta,offset),b"")
        need(len(raw)==12*len(expected[j]),"wrong normalized point table extent")
        for i,t in enumerate(expected[j]):
            actual=struct.unpack_from("<iiH",raw,12*i)
            need(actual==t,"holdout stock S1/S3 word differs from signed-byte oracle")
            if unsigned[j][i]!=t:
                diff[f"S{1+2*j}:0x{unsigned[j][i][-1]:02x}->0x{actual[2]:04x}"]+=1
            seen+=1
    need(diff,"no confirmed negative tag in the exact holdout")
    return {"source_parcel_sha256":input_sha,"numeric_normalization_instructions":steps,
            "complete_S0_S2_typed_point_words_matched":seen,
            "unsigned_byte_hypothesis_counterexamples":dict(sorted(diff.items())),
            "physical_identity_metadata_meaning_not_inferred":True}


def native_projection(repo, modules, p, page, coordinates, unsigned_coordinates):
    need(p==SC_NATIVE_P and digest(page.raw)==SC_NATIVE_SHA and page.issues and
         all(st=="different_local_head" for _h,_j,_e,_s,st in page.issues),
         "native probe limited to the single pinned all-in-range control")
    need(all(len(page.heads[h]) <= 8 and
             all(e < len(page.edges) and
                 all(page.edges[e][5+i] < page.counts[2 if page.edges[e][0]&SIDE[i] else 0]
                     for i in (0,1)) for e,_s,_st in page.heads[h])
             for h in page.blocked), "original control contains unresolved ranges")
    need(all(e < 4096 for e in range(len(page.edges))) and len(page.heads)<4096,
         "unsupported test address range")
    j,vm=native_runtime(repo,modules)
    norm = vm.norm(page.raw)
    meta, buffers, normalized, norm_steps = norm
    block = dict(buffers)
    local, external = block[u32(meta,0x1c)],block[u32(meta,0x24)]
    need(u32(meta,0x30)==page.counts[4] and u32(meta,0x38)==len(page.edges) and
         block[u32(meta,0x2c)] == page.raw[page.offsets[4]:page.offsets[5]],
         "stored S4 vs unchanged native normalized physical rows differ")
    typed = lambda b, at: struct.unpack_from("<iiH", b, at)
    for group, buf in zip(coordinates,(local,external),strict=True):
        need(len(buf)==12*len(group) and all(typed(buf,12*i)==t for i,t in enumerate(group)),
             "independent endpoint coordinates/tags vs stock S0/S2 array")
    disputed = {(h,jj): (e,s) for h,jj,e,s,_ in page.issues}
    target_heads = sorted({h for h,_ in disputed})
    checked = Counter()
    checked["native_all_S0_S2_coordinate_and_signed_tag_words_compared"] = sum(map(len, coordinates))
    checked["native_unsigned_tag_counterexamples"] = sum(
        a != b for group, old in zip(coordinates,unsigned_coordinates,strict=True)
        for a,b in zip(group,old,strict=True))
    need(checked["native_unsigned_tag_counterexamples"]>0,
         "the pinned original no longer distinguishes signed-byte extension")
    controls = []
    for h in target_heads:
        arms = page.heads[h]
        for mode in (2,8):
            raw, observed_n, native_steps, events = j.project(vm,norm,p,h,mode,0)
            need(observed_n == len(arms), "actual projection changed number of advertised slots")
            checked["native_calls"] += 1
            for slot,(e,s,status) in enumerate(arms):
                packet=raw[slot*52:(slot+1)*52]
                side_packet=raw[(8+slot)*52:(9+slot)*52]
                f,_,__,ma,mb,x,y,l=page.edges[e]
                actual_keys = [u32(packet,20),u32(packet,24)]
                keys = [0xfffffffe if f&SIDE[side] else p<<12|idx
                        for side,idx in enumerate((x,y))]
                expected_far = (coordinates[1 if f&SIDE[1-s] else 0])[(x,y)[1-s]]
                # Near coordinates in this cut come from the requested S4; key
                # words, in contrast, preserve both original physical S5 ends.
                same_near = typed(packet,28+12*s) == coordinates[0][h]
                need(u32(packet,0)==(p<<12)|e and actual_keys == keys and
                     bytes(packet[16:18]) == bytes((ma,mb)) and
                     bytes(packet[4:8])==normalized[16*e:16*e+4] and same_near and
                     typed(packet,28+12*(1-s))==typed(side_packet,4)==expected_far and
                     u32(side_packet,0)==keys[1-s], "actual native role projection differs from separate data oracle")
                checked["native_all_slots"] += 1
                if (h,slot) in disputed:
                    need(status=="different_local_head" and ((p<<12)|h) not in actual_keys
                         and ((x,y)[s] in page.heads), "not the exact disputed specimen")
                    need(coordinates[0][h]!=coordinates[0][(x,y)[s]],
                         "purported topological anomaly collapses under full typed identity")
                    checked["native_disputed_slots_retained"] += 1
                    checked["native_disputed_projected_near_geometry_belongs_to_requested_head"] += 1
                    checked["native_S5_end_keys_disagree_with_requested_S4"] += 1
                else:
                    need(status=="exact" and keys[s]==(p<<12)|h, "native exact local control disagrees")
                    checked["native_exact_other_slots_at_same_heads"] += 1
            if mode==2:
                checked["mode2_word_loads_at_stock_S5_PC"] += sum(
                    e["pc"]=="0x0101B434" and e["kind"]=="READ" for e in events)
            else:
                need(not any(e["pc"]=="0x0101B434" and e["kind"]=="READ" for e in events),
                     "mode8 unexpectedly read stored S5 length")
            controls.append({"native_mode":mode,"S4_fingerprint_sha256":digest(canonical([p,h])),
                "native_instructions":native_steps,"native_ordered_primary_and_far_sha256":digest(raw),
                "physical_S4_slot_count":observed_n})
    need(checked["native_disputed_slots_retained"]==2*len(disputed),
         "not all held advertised arms exercised")
    return {"input_parcel_sha256":SC_NATIVE_SHA,"original_S4_normalizes_byte_identically":True,
            "result_counts":dict(sorted(checked.items())),"stock_sections_sha256":vm.stock_fingerprints,
            "native_numeric_normalization_instructions":norm_steps,
            "typed_tag_rule_in_this_original":"signed S1/S3 byte extended to the low 16 bits of the third point word",
            "native_stock_controls":controls,
            "full_stock_provider_route_or_permission_observed":False}


def in_page_coordinates(page, helper):
    out=[]
    unsigned=[]
    for i in (0,2):
        xy = helper.xy_runs(page.raw[page.offsets[i]:page.offsets[i+1]],page.counts[i],bool(i))
        tags = helper.endpoint_tags(page.raw[page.offsets[i+1]:page.offsets[i+2]],
                                    page.counts[i+1],len(xy))
        row=tuple((x,y,tags.get(k,(0,))[-1]) for k,(x,y) in enumerate(xy))
        unsigned.append(row)
        out.append(tuple((x,y,(v-256 if v>=128 else v)&65535) for x,y,v in row))
    return out,unsigned


def scan_mp0(edition, mp, helper, *, plan=None, native=None, selected=()):
    n=u16(mp,112)
    need(n==u32(mp,86), "catalogue count drift")
    totals=Counter()
    holds=[]
    projection=None
    tag_records=[]
    tag_expected=TAG_CONTROLS.get(edition,{})
    selected_records=[]
    for p,raw in helper.parcels(mp):
        page=parse_page(raw)
        update(totals,page)
        if page.issues:
            detail=parcel_record(p,page)
            holds.append(detail)
        if plan is not None and (edition=="strict" or page.issues or p in selected):
            materialize_plan_segment(p,page,plan)
            selected_records.append(digest(canonical(p)))
        if native is not None:
            if edition=="7186" and p==SC_NATIVE_P:
                projection=native_projection(*native,p,page,*in_page_coordinates(page,helper))
            if p in tag_expected:
                tag_records.append(tag_holdout(p,page,tag_expected[p],helper,*native))
    need(totals["scanned_parcels"]==n, "parcels lost during incidence decoding")
    if edition == "7186":
        if native is not None:
            need(projection is not None,"expected pinned 7186 specimen not scanned")
        need(any(q["unresolved_source_roles"].get("different_local_head")==11 and
                 q["raw_parcel_sha256"]==SC_NATIVE_SHA for q in holds), "old pinned 011 hold not reproduced")
    need(native is None or len(tag_records)==len(tag_expected),"expected exact original tag holdout missing")
    ret={"edition":edition,"mp0_sha256":digest(mp),"scoped_aggregate":dict(sorted(totals.items())),
         "coverage":"complete physical catalogue scan; held roles are not repaired",
         "strict_typed_incidence_accepted":not holds,
         "unresolved_parcels":holds,"stock_component":projection,"tag_extension_stock_holdouts":tag_records}
    if plan is not None:
        ret["private_role_plan_selected_page_fingerprints_sha256"]=digest(canonical(selected_records))
    return ret


def safe_new_output(p):
    need(p.name.endswith(".NON_DRIVABLE") and p.parent.is_dir() and
         not p.parent.is_symlink() and not p.exists() and not p.is_symlink(),
         "private output needs a fresh *.NON_DRIVABLE directory")

def publish_stage(stage, target):
    # The only persistent writes are a verified new private staged tree.
    # Linux renameat2(RENAME_NOREPLACE) refuses a race-created target.
    c=ctypes.CDLL(None,use_errno=True)
    need(hasattr(c,"renameat2"),"atomic no-replace publishing unavailable")
    op=c.renameat2
    op.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    op.restype=ctypes.c_int
    if op(-100,os.fsencode(stage),-100,os.fsencode(target),1):
        raise OSError(ctypes.get_errno(),"no-replace private role publication refused")


def replay(repo, originals, modules=None, held=None, handoff=None):
    pinned_repo(repo)
    helper=load_pinned(repo/TREE/ISO_HELPER,ISO_HELPER_SHA,"_omega012_graph_iso_loader")
    need(len(set(x[0] for x in originals))==len(originals),"duplicate original ID")
    need(originals or held is not None,"no exact graph inputs")
    reports=[]
    for cd,path in sorted(originals + ([("strict",held)] if held is not None else [])):
        before=stable_stat(path)
        if cd=="strict":
            mp=path.read_bytes()
            need(digest(mp)==H26,"wrong strict H26 MP0")
            pins=(None,H26)
        else:
            need(cd in EDITION_IDS,"nonregional or unknown original")
            label,_member,pins,mp=helper.read_iso(path)
            need(label=="CD_"+cd,"original ID and exact image disagree")
        if handoff is None:
            ret=scan_mp0(cd,mp,helper,native=(repo,modules) if modules else None)
        else:
            out=handoff/(cd+".NON_DRIVABLE.roles")
            with out.open("xb") as f:
                f.write(PLAN_MAGIC+bytes.fromhex(pins[1]))
                ret=scan_mp0(cd,mp,helper,plan=f,
                             native=(repo,modules) if modules else None,selected=(0,))
            ret["private_role_plan_sha256"]=digest(out.read_bytes())
            ret["private_role_plan_bytes"]=out.stat().st_size
        need(stable_stat(path)==before,"original changed during scan")
        if cd=="strict":
            need(ret["strict_typed_incidence_accepted"] and
                 ret["scoped_aggregate"]["physical_S5"]==116090 and
                 ret["scoped_aggregate"]["catalogued_S7"]==44204 and
                 ret["scoped_aggregate"]["scanned_parcels"]==82, "strict graph bytes/physical identity changed")
        ret["original_iso_sha256"]=pins[0]
        reports.append(ret)
    receipt={"schema":"omega012-edition-bound-typed-incidence-v1","base_commit":BASE,
             "reader_sha256":ISO_HELPER_SHA,"release":HOLD,"gates_promoted":[],
             "original_map_bytes_edited":False,"permission_bits_written":False,
             "unverified_storage_roles_not_inferred_from_XY":True,
             "means_of_proof":"separate original data and optional known in-range stock component, no live route",
             "editions":reports}
    if handoff is not None:
        with (handoff/"HELD-ROLE-RECEIPT-012.json").open("xb") as f:
            f.write(canonical(receipt))
    return receipt


def run(repo, originals, modules=None, held=None, handoff=None):
    if handoff is None:
        return replay(repo,originals,modules,held)
    handoff=handoff.absolute()
    safe_new_output(handoff)
    with tempfile.TemporaryDirectory(prefix=".omega012-role-",dir=handoff.parent) as tmp:
        stage=Path(tmp)/"verified.NON_DRIVABLE"
        stage.mkdir(mode=0o700)
        result=replay(repo,originals,modules,held,stage)
        publish_stage(stage,handoff)
        return result


def parse_sources(items):
    out=[]
    for row in items:
        cd, sep, path=row.partition("=")
        need(sep and cd in EDITION_IDS and path, "expected a regional ID=private_original.iso")
        out.append((cd,Path(path).absolute()))
    return out


if __name__ == "__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--original",action="append",default=[])
    p.add_argument("--modules",type=Path)
    p.add_argument("--held-mp0",type=Path)
    p.add_argument("--handoff-dir",type=Path)
    p.add_argument("--require-complete-typed-profile",action="store_true")
    a=p.parse_args()
    try:
        result=run(a.repo.resolve(),parse_sources(a.original),a.modules,a.held_mp0,a.handoff_dir)
        sys.stdout.buffer.write(canonical(result))
        if a.require_complete_typed_profile and not all(x["strict_typed_incidence_accepted"] for x in result["editions"]):
            p.exit(3,"Held: at least one exact edition has unresolved graph roles.\n")
    except (ValueError, OSError, struct.error, KeyError, IndexError,
            subprocess.SubprocessError) as e:
        p.exit(2,f"Typed incidence not verified: {e}\n")

