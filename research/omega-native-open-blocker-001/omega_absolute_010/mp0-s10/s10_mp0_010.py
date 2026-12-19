#!/usr/bin/env python3
"""Compile a complete disabled H26-derived geometry profile with qualified S10 curves."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
import os
from pathlib import Path
import shutil
from struct import Struct, pack, unpack_from
import tempfile
import zlib

from s10_common_010 import (
    ATOMS, FLAGS, MANIFEST, OUTPUT, PROFILE, bound_shape, canonical, digest, need, source_inputs,
)

ROW = Struct("<iiiiIHH")


def select(source):
    by_key = {(r[0],r[1]):r for r in source.records}
    pairs = {tuple(sorted(r[2:4])) for r in source.records}
    quantized = Counter(source.coords.values())
    aliases = {node:quantized[xy] for node,xy in source.coords.items()}
    occupied = set()
    results = defaultdict(list)
    counts = Counter()
    for (w,i),first in sorted(by_key.items()):
        second = by_key.get((w,i+1))
        if second is None:
            continue
        value, reason = bound_shape(source,first,second,aliases,pairs)
        counts[reason] += 1
        if value is None:
            continue
        p,e0,e1,mid,pts,metric = value
        left,right = (p,e0),(p,e1)
        if left in occupied or right in occupied:
            counts["overlapping_candidate_held"] += 1
            continue
        occupied.update((left,right))
        pairs.add(tuple(sorted((first[2],second[3]))))
        results[p].append((e0,e1,mid,pts,metric))
        counts["emitted"] += 1
    need(counts["emitted"] > 0, "no qualified H26 shapes; no empty candidate")
    return results, dict(counts)


def primary(positions):
    """Re-encode the author S0 monotone runs, splitting on signed Y overflow."""
    runs = []
    for x,y in positions:
        if not runs:
            runs.append([(x,y)])
            continue
        a,b = runs[-1][-1]
        need(a <= x, "S0 order changed")
        if x-a > 65535 or not -32768 <= y-b <= 32767 or len(runs[-1]) == 65536:
            runs.append([])
        runs[-1].append((x,y))
    out = bytearray()
    for group in runs:
        start = group[0]
        out.extend(pack("<Hii",len(group)-1,*start))
        for (x,y),(u,v) in zip(group,group[1:]):
            out.extend(pack("<Hh",u-x,v-y))
    return bytes(out)


def section_directory(parts, counts):
    offsets = []
    n = 46
    for part, c in zip(parts,counts,strict=True):
        need(0 <= c <= 65535 and n <= 65535, "section count/offset overflow")
        offsets.append(pack("<HH",n,c))
        n += len(part)
    need(n <= 65535, "logical parcel capacity")
    return b"".join(offsets) + pack("<H",len(parts[-1])) + b"".join(parts)


def reshape(source, page, original, selected):
    if not selected:
        return original, {e:(e,0,None,row[3]) for e,row in enumerate(page.edge)}
    removed = {row[2] for row in selected}
    consumed = {e for row in selected for e in row[:2]}
    need(len(removed) == len(selected) and len(consumed) == 2*len(selected),
         "overlapping shape editing plan")
    positions = [xy for i,xy in enumerate(page.position) if i not in removed]
    old_to_new = {old:new for new,old in enumerate(i for i in range(len(page.position)) if i not in removed)}
    need(page.bounds == (min(x for x,y in positions), min(y for x,y in positions),
                         max(x for x,y in positions), max(y for x,y in positions)),
         "would change catalogue/spatial box")
    keys, rows, shapes = {}, [], {}
    # This new S5 order is local to the new revision. The entire unchanged
    # topology is rebound below instead of assuming a numeric S4/S5 match.
    for e0,e1,mid,pts,metric in selected:
        e = len(rows)
        arms = []
        for old,point in ((e0,pts[0]),(e1,pts[-1])):
            row = page.edge[old]
            (loc,s), = [(foreign,s) for foreign,s in row[2] if s != mid]
            need(not loc and page.position[s] == point and s in old_to_new, "shape endpoint identity")
            arms.append((False,old_to_new[s]))
        rows.append((0x8000,page.edge[e0][1],tuple(arms),sum(metric)))
        shapes[e] = pts
        keys[e0] = (e,0,True,metric[0])
        keys[e1] = (e,1,True,metric[1])
    for e, (flags,detail,ends,word) in enumerate(page.edge):
        if e not in consumed:
            keys[e] = (len(rows),0,None,word)
            remap = tuple((remote, n if remote else old_to_new[n]) for remote,n in ends)
            rows.append((flags,detail,remap,word))
    need(len(rows) <= 4096 and len(rows)+len(selected)==len(page.edge), "physical key capacity")
    s4 = bytearray()
    for old, refs in page.heads.items():
        if old in removed:
            continue
        new = old_to_new[old]
        need(new*10 == len(s4), "preserve S4 order and continuation extent")
        arms = []
        for e0,old_side in refs.items():
            e = keys[e0][0]
            matches = [side for side,end in enumerate(rows[e][2]) if end == (False,new)]
            need(len(matches) == 1 and (e0 in consumed or matches[0] == old_side), "stale S4 side")
            arms.append((e,matches[0]))
        bits = sum(s<<k for k,(_,s) in enumerate(arms))
        ekeys = [e for e,_ in arms]
        degree = len(arms)
        need(1 <= degree <= 7 and len(set(ekeys)) == degree, "wrong updated S4 incidence")
        if degree < 5:
            s4.extend(pack("<BB4H",degree | (bits<<4),0,*(ekeys+[0]*(4-degree))))
        else:
            s4.extend(pack("<BBH8H",degree,bits,0,*(ekeys+[0]*(8-degree))))
    s5 = b"".join(pack("<H4sHHI",flags,detail,ends[0][1],ends[1][1],word)
                 for flags,detail,ends,word in rows)
    s7 = b"".join(pack("<HBI",e,0,rd) for e,rd in
                 sorted((keys[old][0],rd) for old,rd in page.street.items()))
    s2off, s2count, nextoff = unpack_from("<HHH",original,8)
    parts = [primary(positions),b"",original[s2off:nextoff],b"",bytes(s4),s5,b"",s7,b"",b""]
    s10 = source.shape.encode(shapes,bytes_before_s10=46+sum(map(len,parts))).wire
    parts.append(s10)
    merged = section_directory(parts,(len(positions),0,s2count,0,len(positions),len(rows),0,
                                      len(page.street),0,0,len(shapes)))
    return merged, keys


def compose(source):
    changes, counts = select(source)
    packed = bytearray()
    catalogue = list(source.catalogue)
    rekey = {}
    coord_atoms = Counter()
    for p in source.order:
        row = source.catalogue[p]
        off,raw_len,stored = row[4:]
        old_stored = source.donor[off:off+stored]
        old_raw = source.wire.inflate(old_stored, raw_len)
        new_raw, mapping = reshape(source, source.parcels[p], old_raw, changes.get(p))
        if new_raw == old_raw:
            new_stored = old_stored
        else:
            compressed = zlib.compress(new_raw,9)
            new_stored = compressed if len(compressed)<len(new_raw) else new_raw
        offset = 114+28*len(catalogue)+len(packed)
        need(0 < len(new_stored) <= len(new_raw) <= 65535 and offset <= 0xffffffff,
             "new catalogue extent")
        catalogue[p] = (*row[:4],offset,len(new_raw),len(new_stored))
        packed.extend(new_stored)
        rekey[p] = mapping
    count = len(catalogue)
    stop = 114+28*count
    aux = source.donor[114+24*count:stop]
    new = source.donor[:114] + b"".join(ROW.pack(*row) for row in catalogue) + aux + bytes(packed)
    need(digest(new) != source.pins["base_mp0_sha256"], "stale donor instead of S10 profile")
    result_sha = digest(new)
    identity = canonical({"schema":PROFILE,"source_osm_sha256":source.pins["source_h26_osm_sha256"],
                          "base_mp0_sha256":source.pins["base_mp0_sha256"],"mp0_sha256":result_sha})
    atom_rows = [identity + b"\n"]
    changed_ordinals = count_straight = moved_arms = 0
    for way,i,a,b,old_forward,_,_,copies in source.records:
        parts = []
        for p,old,*_ in copies:
            e,chord,forward,word = rekey[p][old]
            parts.append([p,e,chord,old_forward if forward is None else forward,word])
            changed_ordinals += e!=old
            moved_arms += forward is not None
            count_straight += forward is None
            coord_atoms[(p,e,chord)] += 1
        atom_rows.append(canonical([way,source.ways[way][0],i,a,b,parts]) + b"\n")
    need(len(coord_atoms)==116090 and all(n==1 for n in coord_atoms.values()),
         "lost or non-injective physical piece")
    bindings = b"".join(atom_rows)
    nlayout = {
        "parcels":count, "changed_parcels":len(changes), "shaped_s5":counts["emitted"],
        "straight_s5":count_straight,"logical_source_atoms":len(source.records),
        "expanded_physical_atom_copies":116090,"old_physical_atom_copies_with_changed_ordinal":changed_ordinals,
        "source_atom_copies_represented_by_a_chord_in_s10":moved_arms,
        "max_logical_parcel":max(r[5] for r in catalogue), "max_stored_parcel":max(r[6] for r in catalogue),
        "donor_bytes":len(source.donor),"mp0_bytes":len(new),
    }
    proof = dict(schema=PROFILE, **FLAGS, **source.pins, **nlayout, candidates=counts,
                 atom_bindings_sha256=digest(bindings), mp0_sha256=result_sha,
                 carried_resource_names=["MP0"], release_resources_emitted=False,
                 requires_reissuing_external_physical_key_bindings=True,
                 native_plus48_or_plus64_changed=False, header_and_spatial_boxes_retained=True,
                 s8_s9_iof_il_written=False, historic_nominal_curve_metric_established=False,
                 curve_word_rule="sum existing words only where each equals original Q13 chord",
                 zlib=zlib.ZLIB_RUNTIME_VERSION)
    return proof,{OUTPUT:new,ATOMS:bindings,MANIFEST:canonical(proof)+b"\n"}


def publish(output, files):
    need(output.name.endswith(".NON_DRIVABLE") and output.parent.is_dir() and
         not output.parent.is_symlink() and not os.path.lexists(output),"expected a new detached directory")
    # Reserve the destination first; never replace an existing tree.
    output.mkdir(mode=0o700)
    try:
        with tempfile.TemporaryDirectory(dir=output) as stage:
            paths = []
            for name,raw in files.items():
                p = Path(stage)/name
                with p.open("xb") as f:
                    need(f.write(raw)==len(raw), "short output")
                p.chmod(0o600)
                paths.append(p)
            for p in paths:
                os.rename(p,output/p.name)
    except BaseException:
        shutil.rmtree(output)
        raise


def arguments(doc):
    p = ArgumentParser(description=doc)
    for name in ("repo","archive","exact-h26","modules","candidate","output"):
        p.add_argument("--"+name,type=Path,required=name!="candidate")
    return p


def main():
    p = arguments(__doc__)
    a = p.parse_args()
    try:
        proof,files = compose(source_inputs(a.repo,a.exact_h26,a.archive,a.modules,a.candidate))
        publish(a.output,files)
        print(canonical(proof).decode())
    except (OSError, ValueError, KeyError, IndexError) as e:
        p.exit(2,f"BLOCKED: {e}\n")


if __name__ == "__main__":
    main()
