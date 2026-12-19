"""MF003: pinned author IOF/IL witness census. It writes no map resources."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from struct import unpack_from
import sys
from zipfile import ZipFile

PINS = {
    "archive": "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039",
    "mp0": "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f",
    "rd": "21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108",
    "crosswalk": "463a8f2d7713c3dcc02d99b97ab08c22c78786b79e3f979029498ded5556cee7",
    "source": "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741",
    "records": "ddc59a1ba63f0ae949e542567f1866fb32e7d113fcacaa1f8df24869520b739d",
}

ROOT = "H26-METRIC.NON_DRIVABLE/"
MEMBERS = {
    "mp0": "disabled/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab",
    "rd": "disabled/DUAL.NON_DRIVABLE.rdlogical",
    "crosswalk": "private/FINAL-CROSSWALK.private.json",
}


def need(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(b):
    return sha256(b).hexdigest()


def canonical(v):
    return json.dumps(v, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def parse_rd(buf):
    count, extent = unpack_from("<II", buf, 86)
    need(count > 0 and len(buf) == extent == 94 + 60*count, "bad author RD extent")
    result = []
    seen = set()
    for at in range(94, len(buf), 60):
        city, metadata, x, y, dx, dy = unpack_from("<IIiiii", buf, at)
        name = buf[at+24:at+60].rstrip(b"\x00")
        need(city in (0,1) and dx >= 0 and dy >= 0 and (dx or dy) and
             name and all(32 <= c < 127 for c in name), "unexpected author RD row")
        need((city,name) not in seen, "duplicate author RD in same city")
        seen.add((city,name))
        result.append((city,(metadata>>8)&65535,(x,y,x+dx,y+dy),name))
    return result


def packed_s4(head):
    p, j = head
    need(type(p) is int and type(j) is int and 0 <= p < (1<<20) and 0 <= j < 4096,
         "packed S4 domain")
    return (p<<12)|j


def in_box(xy, box):
    return box[0] <= xy[0] <= box[2] and box[1] <= xy[1] <= box[3]


def candidates(incidence):
    """A witnessed pair uses two distinct incident source occurrences at one exact S4."""
    return {pair for pair in combinations(sorted(incidence),2)
            if len(incidence[pair[0]] | incidence[pair[1]]) > 1}


def compare_incidence(parcels, roads, records):
    """Compare actual decoded incidence to independent replay through source identities.

    Crosswalk records are required by the CLI to exactly match the already source-bound
    frozen record digest. No coordinate-only matching or length recomputation.
    """
    head_to_source, source_to_head, heads_xy = {}, {}, {}
    local = defaultdict(lambda: defaultdict(set))
    replay = defaultdict(lambda: defaultdict(set))
    seam = defaultdict(lambda: defaultdict(set))
    physical = {}
    scopes = Counter()
    seen_occurrences = set()

    for w,i,a,b,forward,ha,hb,copies in records:
        occurrence = w,i
        need(occurrence not in seen_occurrences and isinstance(forward,bool) and
             forward == (a<b) and a!=b, "invalid or duplicate source occurrence")
        seen_occurrences.add(occurrence)
        heads = tuple(map(tuple,(ha,hb)))
        for node,head in zip(sorted((a,b)), heads, strict=True):
            p,j = head
            need(type(p) is type(j) is int and 0<=p<len(parcels) and j in parcels[p].heads and source_to_head.setdefault(node,head)==head and
                 head_to_source.setdefault(head,node)==node, "source-to-head map not bijective")
            heads_xy[head] = parcels[p].positions[j]
        owners = {p for p,_ in heads}
        need(len(copies)==len(owners) and {r[0] for r in copies}==owners, "wrong reciprocal owners")
        labels = set()
        for p,e,v0,v1 in copies:
            need((p,e) not in physical and 0<=e<len(parcels[p].edges), "duplicate or absent S5")
            parcel = parcels[p]
            edge = parcel.edges[e]
            need(tuple(map(tuple,(v0,v1)))==edge.ends, "S5 endpoint values drifted")
            rd = parcel.names.get(e)
            labels.add(rd)
            physical[p,e] = occurrence
            for side,((external,slot),head) in enumerate(zip(edge.ends,heads,strict=True)):
                hp,hj = head
                need(external==(p!=hp), "wrong S5 endpoint locality")
                if external:
                    need(parcel.foreign[slot]==heads_xy[head], "remote S2 not the audited source head")
                else:
                    need(slot==hj and parcel.heads[slot].get(e)==side, "S4 incidence or orientation mismatch")
                    if rd is not None:
                        local[head][rd].add(occurrence)
                        scopes["named_endpoint_arms"] += 1
            if rd is not None:
                scopes["named_physical_s7"] += 1
                if e in parcel.heads:
                    scopes["s7_s5_ordinals_also_valid_s4"] += 1
                    if e not in parcel.heads[e]:
                        scopes["s7_s5_substitutions_hit_an_unrelated_s4"] += 1
        need(len(labels)==1, "reciprocal copies disagree on S7 label")
        rd = next(iter(labels))
        if rd is not None:
            scopes["named_logical_occurrences"] += 1
            for h in heads:
                replay[h][rd].add(occurrence)
                if len(owners)>1:
                    seam[h][rd].add(occurrence)
    need(len(physical)==sum(len(p.edges) for p in parcels) and
         len(heads_xy)==sum(len(p.heads) for p in parcels), "incomplete source graph")
    need(local==replay, "physical S7 occurrence differs from source replay or seam was lost")
    need({rd for v in local.values() for rd in v}==set(range(len(roads))), "incomplete RD domain")
    scopes.update(s4_heads=len(heads_xy), physical_s5=len(physical),
                  logical_s5=len(seen_occurrences), named_s4_heads=len(local))
    return local, seam, heads_xy, dict(scopes)


def summarize(roads, incidence, seam, heads_xy):
    rows, pairs, scopes = [], defaultdict(set), Counter()
    by_owner = defaultdict(set)
    xy_heads = defaultdict(list)
    for h,xy in heads_xy.items():
        xy_heads[xy].append(h)
    for head,arms in incidence.items():
        for rd in arms:
            need(in_box(heads_xy[head],roads[rd][2]), "named source endpoint outside author RD box")
        found = candidates(arms)
        for a,b in found:
            pairs[a,b].add(head)
            by_owner[a].add(b); by_owner[b].add(a)
            c1,t1,_,n1=roads[a]
            c2,t2,_,n2=roads[b]
            seam_arms = seam.get(head,{})
            any_cross_seam = bool(seam_arms.get(a) or seam_arms.get(b))
            seam_required = not (arms[a]-seam_arms.get(a,set()) and arms[b]-seam_arms.get(b,set()))
            rows.append((a,b,packed_s4(head),sorted(arms[a]),sorted(arms[b])))
            scopes.update({
                "physical_head_pair_witnesses": 1,
                "same_city_head_pair_witnesses": c1==c2,
                "cross_city_head_pair_witnesses": c1!=c2,
                "same_stem_distinct_city_head_pair_witnesses": c1!=c2 and n1==n2,
                "at_least_one_cross_parcel_arm_head_pair_witnesses": any_cross_seam,
                "needs_at_least_one_cross_parcel_arm_head_pair_witnesses": seam_required,
                "both_rd_type_slots_zero_head_pair_witnesses": t1==t2==0,
            })
        scopes["junction_witness_heads"] += bool(found)
    for xy,heads in xy_heads.items():
        if len(heads)<2:
            continue
        scopes["coincident_xy_groups"] += 1
        joined = defaultdict(set)
        actual = set()
        for h in heads:
            arms = incidence.get(h,{})
            actual.update(candidates(arms))
            for rd,v in arms.items():
                joined[rd].update(v)
        scopes["false_pair_xy_merge_witnesses"] += len(candidates(joined)-actual)
    scopes["undirected_pairs"] = len(pairs)
    scopes["directed_candidate_pairs_before_oem_selection"] = 2*len(pairs)
    scopes["unique_head_pairs"] = sum(len(s)==1 for s in pairs.values())
    scopes["multi_head_pairs"] = sum(len(s)>1 for s in pairs.values())
    scopes["max_heads_for_one_pair"] = max(map(len,pairs.values()),default=0)
    scopes["owners_with_no_candidates"] = len(roads)-len(by_owner)
    scopes["owners_with_one_candidate_target"] = sum(len(v)==1 for v in by_owner.values())
    scopes["owners_with_multiple_candidate_targets"] = sum(len(v)>1 for v in by_owner.values())
    # Sorted rows include their distinct witnessed source occurrences; only publish a digest.
    return dict(counts=dict(scopes), witness_rows_sha256=digest(canonical(sorted(rows))),
                control_rd_1106_candidate_targets=len(by_owner.get(1106,())),
                control_rd_1106_head_target_witnesses=sum(len(h) for pair,h in pairs.items() if 1106 in pair))


def run(archive_path, readback_path):
    parent = readback_path.resolve()
    need(parent.name=="map_factory_002" and (parent/"h26_metric_readback.py").is_file(),
         "missing immutable MF002 independent reader")
    sys.path.insert(0,str(parent))
    from h26_metric_readback import parse_mp0, strict_json
    with archive_path.open("rb") as f:
        from hashlib import file_digest
        need(file_digest(f,"sha256").hexdigest()==PINS["archive"], "wrong MF002 archive/mixed inputs")
    with ZipFile(archive_path) as z:
        need(len(z.namelist())==len(set(z.namelist())), "ambiguous archive member")
        resources = {key:z.read(ROOT+member) for key,member in MEMBERS.items()}
        no_aux = not any(p.upper().endswith((".TYP",".TYPLAB",".IOF",".IL")) for p in z.namelist())
    need(all(digest(value)==PINS[key] for key,value in resources.items()), "wrong readback pin")
    need(no_aux, "new resource profile not covered by this tool")
    rd = parse_rd(resources["rd"])
    need(len(rd)==2976 and all(r[1]==0 for r in rd), "author RD domain/opaque TYP slot drift")
    c = strict_json(resources["crosswalk"])
    s, records = c["summary"],c["records"]
    need(s["mp0_sha256"]==PINS["mp0"] and s["source_sha256"]==PINS["source"] and
         s["release"]=="NO_GO" and s["address_inference"] is False and
         digest(canonical(records))==s["records_sha256"]==PINS["records"],
         "source crosswalk does not belong to the frozen graph")
    img = parse_mp0(resources["mp0"],len(rd))  # Explicitly rejects any nonempty S8/S9 for this profile.
    l,seam,xy,scope = compare_incidence(img.parcels,rd,records)
    need((len(img.parcels),len(xy),scope["physical_s5"],scope["logical_s5"],
          scope["named_physical_s7"],scope["named_logical_occurrences"]) ==
         (82,106061,116090,114653,44204,43374), "pinned graph counts changed")
    need(sum(len(p.names) for p in img.parcels)==scope["named_physical_s7"], "S7 count drift")
    return dict(schema="map-factory-003-iof-il-witness-v1", pins=PINS, counts_graph=scope,
                same_occurrence_labels_across_reciprocal_copies=True, local_s7_matches_source_replay=True,
                rd_city_counts=sorted(Counter(r[0] for r in rd).items()),
                rd_typ_ordinal_0=len(rd), author_typ_present=False,
                s8_s9_rows=0, iof_il_rows_emitted=0, iof_il_emitted=False,
                native_accepted=False, drivable=False, release="NO_GO",
                blockers=["No evidence for author IOF per-owner explicit/implicit mode or implicit hint",
                          "No evidence for OEM selection/order of directed IL targets and S4 anchors",
                          "No author TYP vocabulary bound to the zero-placeholder RD type field",
                          "No full stock provider-backed native menu execution"],
                **summarize(rd,l,seam,xy))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("transaction",type=Path)
    p.add_argument("--mf002",type=Path,default=Path(__file__).resolve().parent.parent/"map_factory_002")
    a = p.parse_args()
    try:
        print(json.dumps(run(a.transaction,a.mf002),indent=2,sort_keys=True))
    except (ValueError, OSError, LookupError, TypeError) as exc:
        p.exit(2,f"BLOCKED: {exc}\n")


if __name__=="__main__":
    main()
