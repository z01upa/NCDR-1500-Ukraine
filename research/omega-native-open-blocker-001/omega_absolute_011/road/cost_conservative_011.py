#!/usr/bin/env python3
"""H26-compatible numerical interventions only; no authoring of native permissions.

Strict keeps every original physical S5.  generic-four permits a two-atom S10
only when all four known generic packed edge costs add exactly, and explicitly
excludes route equivalence even for accepted pairs.  Output is detached NO_GO.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
import importlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import zlib


BASE = "8f8da17b0b6a5df0e9b2c189e4860fc991714601"
PREBASE = "8768613593da0e81b8aa71d5d656eb06712d28c3"
TREE = Path("research/omega-native-open-blocker-001")
ROOT010 = TREE / "omega_absolute_010"
SCHEMA = "omega011-cost-bounded-held-mp0-v1"
SHAPE = "MAP-S10-COST.NON_DRIVABLE.mp0lab"
STRICT = "MAP-EXACT.NON_DRIVABLE.mp0lab"
ATOMS = "ATOMS-COST.NON_DRIVABLE.private.jsonl"
MANIFEST = "S10-CONSERVATIVE-011.json"
FLAGS = {"native_accepted": False, "release": "NO_GO", "drivable": False,
         "installable": False, "native_transport_encoded": False,
         "native_permission_written": False, "native_route_equivalence": False,
         "media_created": False}
FROZEN = {
    "s10_common_010.py": "06d61518e504c1f1195a4b44ba320214446629fdf62356e9b481c9402ffe20ff",
    "s10_mp0_010.py": "2d37b31ba46496813516269cb6ecad18088e879fba658c8a3853e2731cc21d87",
    "s10_readback_010.py": "150cd6a82b1aee0eb8bea9e7367b2ddc30f1535b35f5ae84e3af2d089c84b429",
    "s10_reissue_turns_010.py": "097ffe1dd1975b17a1a6b3d20ea275acf739a4d51712d27760c937f33987cac0",
}
NAV_DATA = "f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3"
OLD_NATIVE_SPEED = "0aa0db100cc85a43f07d7bcfa383138484bcc637d16f0f30d7c16c0544168092"
OLD_NATIVE_HELPER = "f98ba9e54dfff125a949899864b5f36913cbb1bac5f0bfac0d7b353df98af3ee"
OLD_TURN = "7a059a463587b557edb51eb01344bff0037227134bd127d7f71e760fcf0a8ad0"
ROWS = struct.Struct("<iiiiIHH")
# All three of these selectors intentionally have neither bit 1 nor bit 2.
KNOWN_CONSTANT_OPTIONS = (7, 8, 9)
NATIVE_INPUT_LIMIT = 0x100000  # narrow independently witnessed generic positive domain


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def hs(data):
    return sha256(data).hexdigest()


def canon(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def verify_pin(path, expected):
    raw = path.read_bytes()
    need(hs(raw) == expected, "wrong revision/input pin: " + path.name)
    return raw


def exact_head(root, pin):
    got = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                   "-c", "core.fsmonitor=false", "rev-parse", "HEAD"],
                                  text=True, timeout=15).strip()
    need(got == pin, "checkout is not the exact requested immutable base")


@dataclass(frozen=True)
class Policy:
    divisors: tuple[int, ...]
    biases: tuple[int, ...]
    selectors: tuple[int, ...]
    factor0: int

    def pack(self, word):
        need(type(word) is int and 1 <= word <= NATIVE_INPUT_LIMIT, "generic cost word domain")
        return tuple((((word + b) // d) & 0xffff) or 1
                     for d,b in zip(self.divisors,self.biases,strict=True))

    def merge_deltas(self, left, right):
        a,b,c = self.pack(left), self.pack(right), self.pack(left+right)
        return tuple(z-x-y for x,y,z in zip(a,b,c,strict=True))

    def score(self, packed, option):
        """Class 0, subtype 0; class/reference divisor ratio is exactly one."""
        need(0 <= option < len(self.selectors), "invalid score option")
        mask = self.selectors[option]
        scaled = packed << 4
        n = (scaled if mask & 1 else 0) + (scaled if mask & 2 else 0)
        if mask & 0x20:
            n = self.factor0*n >> 4
        return (max(16,n)+8) >> 4


def load_policy(repo010, modules):
    raw = verify_pin(modules/"NavigationRem.dll"/"section_2.bin", NAV_DATA)
    older = verify_pin(repo010/TREE/"map_factory_001/native_s5_consumers.json", OLD_NATIVE_SPEED)
    # Extract the original integer table, not a user-supplied speed profile.
    speeds = tuple(struct.unpack_from("<i",raw,0x1a90+64*i)[0] for i in range(4))
    div = tuple((s*5280+1800)//3600 for s in speeds)
    bias = tuple(d//2 for d in div)
    tables = json.loads(older)["stock_unit_evidence"]["native_speed_rows"]
    need([(s,d,b) for s,d,b in zip(speeds,div,bias,strict=True)] ==
         [(t["input_speed_table"][0],t["divisors"][0],t["biases"][0]) for t in tables] and
         all(d>0 for d in div), "stock table no longer agrees with frozen actual initialization")
    selectors = struct.unpack_from("<10I",raw,0x38b0)
    factor, = struct.unpack_from("<i",raw,0x3870)
    need(tuple(i for i,m in enumerate(selectors) if not (m & 3)) == KNOWN_CONSTANT_OPTIONS and
         factor == 16, "inapplicable lower scoring contract")
    return Policy(div,bias,selectors,factor)


def load_inputs(args):
    repo010,repo009 = args.repo.resolve(),args.repo_009.resolve()
    exact_head(repo010, BASE)
    exact_head(repo009, PREBASE)
    code = repo010/ROOT010/"mp0-s10"
    for n,pin in FROZEN.items():
        verify_pin(code/n,pin)
    sys.path.insert(0,str(code))
    common, writer, reader, turn = [importlib.import_module(n)
        for n in ("s10_common_010","s10_mp0_010","s10_readback_010","s10_reissue_turns_010")]
    for module in (common,writer,reader,turn):
        need(Path(module.__file__).parent == code, "wrong module path")
    source = common.source_inputs(repo009,args.exact_h26,args.archive,args.modules,args.candidate)
    return source, common, writer, reader, turn, load_policy(repo010,args.modules)


def name_for(profile):
    need(profile in ("strict","generic-four"), "unknown cost profile")
    return STRICT if profile=="strict" else SHAPE


def consider(source, common, policy, profile):
    rows = {(r[0],r[1]):r for r in source.records}
    pairs = {tuple(sorted(r[2:4])) for r in source.records}
    grid = Counter(source.coords.values())
    aliases = {n:grid[xy] for n,xy in source.coords.items()}
    used = set()
    inserted_endpoints = set()
    out, stats, decline = defaultdict(list), Counter(), Counter()
    for (w,i),a in sorted(rows.items()):
        b = rows.get((w,i+1))
        if b is None:
            continue
        value, why = common.bound_shape(source,a,b,aliases,pairs)
        stats[why] += 1
        if value is None:
            continue
        p,l,r,mid,pts,metric = value
        # Never reorient unequal endpoint masks or assume them to encode access.
        e0,e1=source.parcels[p].edge[l],source.parcels[p].edge[r]
        if e0[0] != 0 or e1[0] != 0 or e0[1][2:] != b"\xff\xff" or e1[1][2:] != b"\xff\xff":
            stats["unproved_mask_orientation_held"] += 1
            continue
        if sum(metric) > NATIVE_INPUT_LIMIT:
            stats["generic_word_range_held"] += 1
            continue
        change = policy.merge_deltas(*metric)
        for mode,delta in enumerate(change):
            decline[(mode,delta)] += 1
        stats["would_change_known_constant_score"] += 1
        if any(change):
            stats["generic_rounding_nonadditive_held"] += 1
            continue
        stats["all_four_generic_modes_equal"] += 1
        # This is a mathematical obstruction for every qualified class-zero
        # pair: each edge contributes one in the three constant-score options.
        for mode in range(4):
            a0,b0,c0 = (policy.pack(x)[mode] for x in (*metric,sum(metric)))
            need(all((policy.score(a0,o),policy.score(b0,o),policy.score(c0,o)) == (1,1,1)
                     for o in KNOWN_CONSTANT_OPTIONS), "unexpected score floor")
        stats["all_score_options_nonadditive"] += 1
        if profile == "strict":
            stats["withheld_by_lower_score"] += 1
            continue
        endpoints=tuple(sorted((a[2],b[3])))
        if endpoints in inserted_endpoints:
            stats["parallel_planned_pair_held"] += 1
            continue
        if (p,l) in used or (p,r) in used:
            stats["overlapping_pair_held"] += 1
            continue
        used.update(((p,l),(p,r)))
        inserted_endpoints.add(endpoints)
        out[p].append((l,r,mid,pts,metric))
        stats["emitted"] += 1
    need(stats["qualified"]>0 and stats["all_four_generic_modes_equal"]>0 and
         (profile=="strict") == (stats["emitted"]==0), "unsupported empty/equivalence domain")
    return out,dict(stats),{f"{m}:{d:+d}":n for (m,d),n in sorted(decline.items())}


def binding_header(source,profile,blob):
    return {"schema":SCHEMA,"profile":profile,
            "source_osm_sha256":source.pins["source_h26_osm_sha256"],
            "base_mp0_sha256":source.pins["base_mp0_sha256"],"mp0_sha256":hs(blob)}


def build(source, common, writer, policy, profile):
    changes,stats,delta_hist = consider(source,common,policy,profile)
    old=source.donor
    rawcat=list(source.catalogue)
    packed=bytearray()
    maps={}
    if not changes:
        blob=old
        maps={p:{i:(i,0,None,edge[3]) for i,edge in enumerate(page.edge)}
              for p,page in enumerate(source.parcels)}
    else:
        for p in source.order:
            old_info=rawcat[p]
            off,size,stored=old_info[4:]
            wire=old[off:off+stored]
            raw=source.wire.inflate(wire,size)
            part,maps[p]=writer.reshape(source,source.parcels[p],raw,changes.get(p))
            if raw != part:
                candidate=zlib.compress(part,9)
                wire=candidate if len(candidate)<len(part) else part
            p0=114+28*len(rawcat)+len(packed)
            need(0<len(wire)<=len(part)<=65535 and p0<=0xffffffff, "mixed graph extent")
            rawcat[p]=(*old_info[:4],p0,len(part),len(wire))
            packed.extend(wire)
        count=len(rawcat)
        blob=old[:114]+b"".join(ROWS.pack(*r) for r in rawcat)+old[114+24*count:114+28*count]+packed
        blob=bytes(blob)
    need((blob==old)==(profile=="strict"), "strict/compacted output identity mismatch")
    witness=bytearray(canon(binding_header(source,profile,blob))+b"\n")
    seen=set()
    changed=0
    for way,i,a,b,former,_,_,copies in source.records:
        parts=[]
        for p,e,*_ in copies:
            new,chord,d,length=maps[p][e]
            need((p,new,chord) not in seen, "duplicate compiled physical atom")
            seen.add((p,new,chord))
            changed+=new!=e
            parts.append([p,new,chord,former if d is None else d,length])
        witness.extend(canon([way,source.ways[way][0],i,a,b,parts])+b"\n")
    witness=bytes(witness)
    curves=stats.get("emitted",0)
    proof={
        **FLAGS,**source.pins,"schema":SCHEMA,"base_commit":BASE,"profile":profile,
        "result_binary_name":name_for(profile),"carried_resources":["MP0"],
        "mp0_sha256":hs(blob),"atom_bindings_sha256":hs(witness),
        "binary_identical_to_held_mf005":blob==old,"requires_external_resource_rebind":blob!=old,
        "binary_bytes":len(blob),"logical_source_atoms":len(source.records),
        "physical_atom_copies":len(seen),"physical_s5":len(seen)-curves,
        "shaped_s5":curves,"changed_raw_parcels":len(changes),"changed_atom_ordinals":changed,
        "s7_records":sum(len(row.street) for row in source.parcels),
        "max_logical_parcel_bytes":max(r[5] for r in rawcat),
        "generic_divisors":list(policy.divisors),"generic_biases":list(policy.biases),
        "audited_lower_score_masks":list(policy.selectors),
        "constant_score_options":list(KNOWN_CONSTANT_OPTIONS),
        "max_witnessed_positive_generic_word":NATIVE_INPUT_LIMIT,
        "all_proved_numeric_consumers_equal":not curves,
        "candidate_counters":stats,"examined_generic_delta_hist":delta_hist,
        "forbidden_to_carry_h26_fea_or_address_into_rekeyed_profile":True,
        "zlib":zlib.ZLIB_RUNTIME_VERSION,
    }
    need(len(seen)==116_090 and proof["logical_source_atoms"]==114_653 and proof["s7_records"]==44_204,
         "logical H26 domain changed")
    return proof,{name_for(profile):blob,ATOMS:witness,MANIFEST:canon(proof)+b"\n"}


def bound_output(source, root, profile):
    names={name_for(profile),ATOMS,MANIFEST}
    need(root.is_dir() and not root.is_symlink() and root.name.endswith(".NON_DRIVABLE") and
         set(x.name for x in root.iterdir())==names, "wrong profile output or unexpected member")
    found={}
    for k,cap in ((name_for(profile),2<<20),(ATOMS,20<<20),(MANIFEST,16<<10)):
        p=root/k
        need(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=cap, "wrong profile artifact extent")
        found[k]=source.wire.regular(p,p.stat().st_size)[0]
    blob,w,raw=found[name_for(profile)],found[ATOMS],found[MANIFEST]
    o=source.wire.json_strict(raw)
    need(raw==canon(o)+b"\n" and o["schema"]==SCHEMA and o["base_commit"]==BASE and
         o["profile"]==profile and o["result_binary_name"]==name_for(profile) and
         all(type(o[k]) is type(v) and o[k]==v for k,v in {**source.pins,**FLAGS}.items()) and
         o["mp0_sha256"]==hs(blob) and o["atom_bindings_sha256"]==hs(w),
         "mixed revision or altered private capsule receipt")
    first,sep,rest=w.partition(b"\n")
    need(sep and first==canon(binding_header(source,profile,blob)), "stale 011 physical atom binding")
    return blob,w,rest,o,raw


def independent(source,common,reader,policy,profile,path):
    blob,w,rest,b,raw=bound_output(source,path,profile)
    need((blob==source.donor)==(profile=="strict"), "strict profile must retain original MF005 bytes")
    # The frozen geometry reader gets an in-memory view of the identical row
    # body; its old header is never emitted as a reusable external binding.
    h=canon({"schema":common.PROFILE,"source_osm_sha256":source.pins["source_h26_osm_sha256"],
             "mp0_sha256":hs(blob),"base_mp0_sha256":source.pins["base_mp0_sha256"]})
    geometry_view=h+b"\n"+rest
    p,cat=reader.pages(source,blob)
    geom=reader.align(source,p,blob,geometry_view)
    shaped=defaultdict(list)
    for rec,copies in reader.witness_rows(source,blob,geometry_view):
        for (parcel,new,j,_forward,oldword), previous in zip(copies,rec[-1],strict=True):
            oldedge=source.parcels[parcel].edge[previous[1]]
            if new in p[parcel].paths:
                edge=p[parcel].edges[new]
                need(oldedge[0]==0 and edge["flags"]==0x8000 and
                     oldedge[1][2:]==edge["opaque"][2:]==b"\xff\xff",
                     "numeric contract doesn't permit rewriting flags or endpoint masks")
                shaped[parcel,new].append((j,previous[1],oldword))
    deltas=Counter()
    for k,r in shaped.items():
        r.sort()
        need(len(r)==2 and tuple(row[0] for row in r)==(0,1), "invalid atom shape decomposition")
        a,c=(row[2] for row in r)
        total=p[k[0]].edges[k[1]]["length_word"]
        need(total==a+c and 0<min(a,c) and total<=NATIVE_INPUT_LIMIT,
             "actual S5 cost word outside witnessed domain")
        for d,bias in zip(policy.divisors,policy.biases,strict=True):
            # Separate transcription from the selector. Raw quotient has
            # 16-bit width and stock sets a zero quotient to 1.
            weights=[max(1,divmod(n+bias,d)[0]%65536) for n in (a,c,total)]
            need(weights[0]+weights[1]==weights[2], "non-additive generic stock cost")
            for opt,mask in enumerate(policy.selectors):
                score=[max(1,(int(bool(mask&1))+int(bool(mask&2)))*w) for w in weights]
                delta=score[2]-score[0]-score[1]
                need(delta==(-1 if opt in KNOWN_CONSTANT_OPTIONS else 0),
                     "new unanticipated scoring difference")
                deltas[opt,delta]+=1
    shape_count=len(shaped)
    current={
        "logical_source_atoms":geom["original_source_atoms"],
        "physical_atom_copies":geom["straight_physical_s5"]+geom.get("covered_s10_atoms",0),
        "physical_s5":geom["physical_s5_records"],"shaped_s5":shape_count,
        "s7_records":geom["named_physical_s7"],
        "changed_atom_ordinals":geom["changed_ordinals_from_old_physical_keys"],
        "changed_raw_parcels":sum(hs(page.raw)!=source.parcels[k].raw_hash for k,page in p.items()),
        "binary_bytes":len(blob),"max_logical_parcel_bytes":max(q[5] for q in cat),
    }
    need(all(type(b[k]) is int and b[k]==value for k,value in current.items()),
         "compiler counters differ from independent readback")
    need(b["all_proved_numeric_consumers_equal"] is (shape_count==0) and
         b["binary_identical_to_held_mf005"] is (profile=="strict") and
         b["requires_external_resource_rebind"] is (profile!="strict") and
         b["carried_resources"]==["MP0"], "unsupported cross-resource claim")
    proof={
        **FLAGS,**current,"schema":SCHEMA,"base_commit":BASE,"profile":profile,
        "mp0_sha256":hs(blob),"atom_bindings_sha256":hs(w),"build_receipt_sha256":hs(raw),
        "no_release_resources_attached":True,
        "s4_order_checked":geom["s4_order_with_exact_new_keys_matches"],
        "interparcel_pairs":geom["interparcel_pairs_preserved"],
        "kosmichna":geom["kosmichna"],
        "compared_generic_mode_pairs_in_all_curves":4*shape_count,
        "single_edge_lower_score_diff_hist":{f"{o}:{n:+d}":count for (o,n),count in sorted(deltas.items())},
        "unknown_real_access_and_route":True,
    }
    return proof,p,shaped,geometry_view,blob


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("build","verify","native","turn-witness"))
    parser.add_argument("--profile",choices=("strict","generic-four"),default="strict")
    for flag in ("repo","repo-009","exact-h26","archive","modules","output","candidate",
                 "historic-turns","turn-output"):
        parser.add_argument("--"+flag,type=Path,required=flag not in ("candidate","historic-turns","turn-output"))
    a=parser.parse_args()
    try:
        need((a.action=="turn-witness")==bool(a.historic_turns and a.turn_output)
             and (not (a.historic_turns or a.turn_output) or a.action=="turn-witness"),
             "historic-turn inputs only for complete turn-witness action")
        source,common,writer,reader,turn,policy=load_inputs(a)
        if a.action=="build":
            result,files=build(source,common,writer,policy,a.profile)
            writer.publish(a.output,files)
        else:
            result,decoded,shaped,w,blob=independent(source,common,reader,policy,a.profile,a.output)
            if a.action=="native":
                need(a.profile=="generic-four","stock score comparison is for actual detached S10 pairs only")
                from s10_stock_cost_011 import actual
                result["native"]=actual(a,source,common,policy,decoded,shaped)
            if a.action=="turn-witness":
                from s10_turns_011 import reissue
                result,files=reissue(a,source,reader,turn,result,decoded,w,blob)
                writer.publish(a.turn_output,files)
        print(canon(result).decode())
    except (ValueError,OSError,KeyError,IndexError,subprocess.SubprocessError) as e:
        parser.exit(2,f"BLOCKED: {e}\n")


if __name__=="__main__":
    main()

