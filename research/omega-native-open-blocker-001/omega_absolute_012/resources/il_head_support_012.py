#!/usr/bin/env python3
"""Explain the physical S7/numeric support of explicit original IL heads.

This reconciles real IOF/IL pointers, both RD memberships and exact typed S4
arm incidence without interpreting IL metadata, implicit lists or routing.
"""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys

from s8_layout_012 import (BASE, ORIGINALS, ROW, OriginalMP0, Parcel, at, digest, helper, need, pretty)

IOPTR = struct.Struct("<IH")
HEAD = struct.Struct("<HII")
PAIR = struct.Struct("<II")
TARGET = 2000
MAX_EXAMINED = 8000


def original_explicit(il, off, count, owner, roads):
    """Parse the physically stored list in its stored order, with no inference."""
    need(94 <= off < len(il) and 2 <= count < 0x4000, "wrong explicit IOF bounds")
    candidates = []
    seen = set()
    for _ in range(count):
        need(off + 12 <= len(il), "truncated explicit IL row")
        target, head = PAIR.unpack_from(il, off)
        end = il.find(b"\0", off+11, min(off+57, len(il)))
        need(target < roads and target != owner and target not in seen and end > off+11,
             "wrong explicit IL association or label framing")
        candidates.append((target, head, off))
        seen.add(target)
        off = end + 1
    return tuple(candidates), off


def side_evidence(view, graph, head):
    node = graph["nodes"][head]    # A physical continuation slot is not a head.
    s4_at = head * 10
    raw = view.sections[4]
    degree = raw[s4_at] & 0xf
    refs = node["refs"]
    need(1 <= degree == len(refs) <= 8 and len(set(refs)) == degree, "ambiguous S4 raw arm degree")
    skip = 2 if degree <= 4 else 4
    physical = tuple(struct.unpack_from("<" + "H"*degree, raw, s4_at+skip))
    need(physical == tuple(refs), "independent S4 raw arm sequence differs")
    side_bits = raw[s4_at] >> 4 if degree <= 4 else raw[s4_at+1]
    for i, edge in enumerate(refs):
        ends = view.local(edge)
        if ends is None:
            return None
        s = (side_bits >> i) & 1
        need(ends[s] == head and graph["edges"][edge]["ends"][s] == (False, head),
             "typed storage side does not select this original S4")
    return refs


def index(view):
    by_edge = defaultdict(dict)
    unknown = set()
    for sect in (7, 8, 9):
        for item in view.records(sect):
            edge, flag, owner = ROW.unpack_from(item)
            if flag or sect != 7 and item[7] & 15 == 15:
                unknown.add((edge, owner))
            else:
                o = by_edge[edge]
                o[owner] = o.get(owner, 0) | 1 << (sect-7)
    return by_edge, unknown


def forms(refs, index_rows, unknown, road):
    out = 0
    for edge in refs:
        if (edge, road) in unknown:
            return None
        out |= index_rows.get(edge, {}).get(road, 0)
    return out


def read_participant_direct(page, refs, owner):
    """Separate scan straight from the raw section headers and stored rows."""
    result = 0
    for kind, width in ((7, 7), (8, 11), (9, 13)):
        offset, n = struct.unpack_from("<HH", page, 4*kind)
        for i in range(n):
            start = offset + i*width
            ordinal = int.from_bytes(page[start:start+2], "little")
            if ordinal not in refs or int.from_bytes(page[start+3:start+7], "little") != owner:
                continue
            need(page[start+2] == 0 and (kind == 7 or page[start+7] & 15 != 15),
                 "directly found unsupported heading witness")
            result |= {7: 1, 8: 2, 9: 4}[kind]
    return result


def describe(mask):
    return "+".join("S"+str(7+i) for i in range(3) if mask & 1<<i) or "none"


def edition(repo, path, code, media, reader):
    stats, hist = Counter(), Counter()
    sample_set, omitted = {}, None
    anchor_hash = sha256()
    with path.open("rb") as f:
        mp = OriginalMP0(f, path, code, media, repo)
        directories = media.directories(f, media.helpers(repo), mp.stats[0])

        def logical(e):
            files = [v for k,v in directories.items() if k.endswith("." + e)]
            need(len(files) == 1 and not files[0][2], "ambiguous IL original member")
            off, n, _ = files[0]
            b = at(f, off, n)
            return media.zip1(b)[0], digest(b)

        (io, io_sha), (il, il_sha) = tuple(logical(kind) for kind in ("IOF", "IL"))
        rd_head = at(f, mp.rd_at, 94)
        v_head = at(f, mp.start, 94)
        m, roads, span = HEAD.unpack_from(io, 84)
        t, records, il_span = HEAD.unpack_from(il, 84)
        need(rd_head[:84] == io[:84] == il[:84] and v_head[48:64] == rd_head[48:64] and
             m == 21 and t == 20 and mp.rd_n == roads and 94+span == len(io) == 94+6*roads and
             94+il_span == len(il) and 0 < records <= il_span//12,
             "mixed or misframed original IOF/IL/MP0/RD")

        @lru_cache(maxsize=24)
        def parcel(p):
            raw = mp.page(p)
            v = Parcel.read(raw)
            return raw, v, reader.read(raw), index(v)

        @lru_cache(maxsize=8192)
        def city(road):
            return struct.unpack("<I", at(f, mp.rd_at+94+60*road, 4))[0]

        def inspect_omission(owner, selected, head, refs, associations, unknown, listed):
            # This is evidence of a specific unlisted direction even though
            # both addresses have a numeric form on two actual local arms.
            # An implicit target owner is deliberately excluded.
            if not (forms(refs, associations, unknown, owner) or 0) & 6:
                return None
            owner_edges = {edge for edge in refs if associations.get(edge, {}).get(owner, 0) & 6}
            candidates = {road for edge in refs for road,mask in associations.get(edge, {}).items()
                          if mask & 6}
            for other in sorted(candidates - listed - {owner}):
                r, _ = IOPTR.unpack_from(io, 94+6*other)
                other_edges = {edge for edge in refs if associations.get(edge, {}).get(other, 0) & 6}
                if r and city(owner)==city(other) and forms(refs, associations, unknown, other) is not None and \
                   any(a != b for a in owner_edges for b in other_edges):
                    return (owner, selected, other, head)
            return None

        next_il = 94
        for owner, (offset,count) in enumerate(IOPTR.iter_unpack(memoryview(io)[94:])):
            if offset == 0:
                need(count & 0xc000 == 0x8000, "unsupported implicit IOF discriminator")
                continue
            need(offset == next_il, "invalid original explicit list order")
            actual, next_il = original_explicit(il, offset, count, owner, roads)
            listed = {r for r,_,_ in actual}
            for target, key, at_il in actual:
                stats["directed_IL_rows_examined"] += 1
                need(stats["directed_IL_rows_examined"] <= MAX_EXAMINED, "fixed sampling budget exceeded")
                p, k = divmod(key, 4096)
                raw, v, g, (ix, opaque) = parcel(p)
                refs = side_evidence(v, g, k)
                if refs is None:
                    stats["excluded_nonlocal_or_degenerate_arm"] += 1
                    continue
                ma,mb = (forms(refs, ix, opaque, r) for r in (owner,target))
                if ma is None or mb is None:
                    stats["excluded_opaque_address_records"] += 1
                    continue
                need(ma != 0 and mb != 0, "complete original IL heading lacks claimed two-road support")
                desc = describe(ma) + "→" + describe(mb)
                hist[desc] += 1
                stats["fully_local_directed_IL_rows"] += 1
                stats["both_roads_without_numeric_S8_or_S9"] += ma == mb == 1
                anchor_hash.update(struct.pack("<IIIIBB", owner, target, key, at_il, ma, mb))
                sample_set.setdefault(desc, (owner,target,key,at_il,ma,mb))
                if omitted is None:
                    omitted = inspect_omission(owner, target, key, refs, ix, opaque, listed)
                if stats["fully_local_directed_IL_rows"] == TARGET:
                    break
            if stats["fully_local_directed_IL_rows"] == TARGET:
                break
        need(stats["fully_local_directed_IL_rows"] == TARGET and
             stats["both_roads_without_numeric_S8_or_S9"] > 0 and omitted is not None,
             "required independent IL controls weren't observed")

        # Independent direct offset/terminator traversal for each saved
        # positive and negative, not the grouping/indexing function above.
        def direct(owner, wanted):
            relative = 94 + owner*6
            q = int.from_bytes(io[relative:relative+4], "little")
            n = int.from_bytes(io[relative+4:relative+6], "little")
            need(q >= 94 and 2 <= n < 0x4000, "controls require an explicit direct pointer")
            for _ in range(n):
                if int.from_bytes(il[q:q+4], "little") == wanted:
                    return int.from_bytes(il[q+4:q+8], "little"), q
                q = il.index(0, q+12, min(q+57,len(il)))+1
            return None

        samples = {}
        for label, (owner,target,key,at_il,ma,mb) in sorted(sample_set.items()):
            need(direct(owner,target) == (key,at_il), "independent IL direct selection differs")
            p,k = divmod(key,4096)
            raw,v,g,_ = parcel(p)
            refs = side_evidence(v,g,k)
            need(read_participant_direct(raw, refs, owner) == ma and
                 read_participant_direct(raw, refs, target) == mb, "independent raw participant differs")
            samples[label] = digest(struct.pack("<IIIIBB", owner,target,key,at_il,ma,mb))
        o, recorded, unlisted, head = omitted
        selected, _ = direct(o, recorded)
        need(selected == head and direct(o, unlisted) is None, "exact unlisted direction disagrees")
        p,k = divmod(head,4096)
        raw,v,g,_ = parcel(p)
        refs = side_evidence(v,g,k)
        oa = read_participant_direct(raw, refs, o)
        ob = read_participant_direct(raw, refs, unlisted)
        need(oa & 6 and ob & 6 and city(o)==city(unlisted), "unlisted numeric support differs in direct replay")
        mp.finish()
        return {"iso_sha256":mp.iso_sha,"mp0_sha256":mp.mp0_sha,"physical_iof_sha256":io_sha,
                "physical_il_sha256":il_sha,"sample_stats":dict(stats),"paired_forms":dict(hist),
                "ordered_observations_sha256":anchor_hash.hexdigest(),
                "independent_positive_controls_by_form_sha256":samples,
                "independent_numeric_contact_omitted_control":{
                    "two_locally_incident_numeric_RDs_same_city_both_explicit":True,
                    "direct_owner_list_contains_a_different_target_at_same_head":True,
                    "direct_owner_list_does_not_contain_omitted_target":True,
                    "witness_sha256":digest(struct.pack("<IIIIBB",o,recorded,unlisted,head,oa,ob))}}


def run(repo, original):
    pinned = subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                     text=True, timeout=20).strip()
    need(pinned == BASE, "frozen 011 base required")
    media = helper(repo,"media")
    native = helper(repo,"runtime")
    reader = native.load(repo/native.READER,native.PIN_READER)
    args = {}
    for item in original:
        code,eq,path = item.partition("=")
        need(eq and code in ORIGINALS and code not in args and path, "wrong original edition argument")
        args[code] = Path(path)
    return {"schema":"omega012-explicit-il-head-support-v1","originals":{
        code:edition(repo,path,code,media,reader) for code,path in sorted(args.items())},
        "consumer_executed":False,"author_files_emitted":[],"release":"BLOCKER 001 / NO_GO",
        "claim_scope":"ordered quota of explicit original IL rows at wholly local typed S4 heads"}


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--repo", type=Path, required=True)
    cli.add_argument("--original", action="append", required=True, metavar="CD=EXACT_ORIGINAL_ISO")
    a = cli.parse_args()
    try:
        sys.stdout.buffer.write(pretty(run(a.repo,a.original)))
    except (ValueError, KeyError, OSError, IndexError, struct.error, subprocess.SubprocessError) as e:
        cli.exit(2,"IL support 012 refused: "+str(e)+"\n")
