#!/usr/bin/env python3
"""Compile local exclusion deltas and measure their real stock effects; never write an MP0.

Ordinary checked original body pages are copied in memory only. Changing bytes
to expand eligibility is not supported. No security checks, emulator policy
or Siemens instructions are patched. This is not a traffic-law encoder.
"""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys

BASE = "ba7a065e29b121d5e3042fecd96a658ebe558119"
TREE = Path("research/omega-native-open-blocker-001")
PINS = {
    "omega_absolute_012/road/typed_incidence_012.py": "fd4924f627662b22f6a807fad341ed7d2e749c8a4de008ff5ee3d809c3e84de2",
    "omega_absolute_011/navigation/native_successor_011.py": "fe00cc4f6e24145e2cd8e06b4e52d6e214d1ced7a72f130e253aa7da249f1cdb",
    "omega_absolute_010/navigation/turn_filter_010.py": "f042061e17e1dd9f67e4c6eaf9c39e1fb604e292b2f65bb594cbaae818be5593",
}
HOLD = "BLOCKER 001 / NO_GO"
H26 = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
BNL = "5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a"
MODE = 1
SIZE = 52
ENTRY = 0x010AC160
DISPATCH_EXIT = (0x010AC1AA, 0x010AC1D0)
ROLES = ("original", "pair_only", "direction_only", "both")


def need(test, why):
    if not test:
        raise ValueError(why)


def digest(blob):
    return sha256(blob).hexdigest()


def stable_file_sha(path):
    before = path.stat(follow_symlinks=False)
    need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 1 << 30, "expected a plain bounded file")
    with path.open("rb") as stream:
        sha = sha256()
        for block in iter(lambda: stream.read(1 << 20), b""):
            sha.update(block)
    after = path.stat(follow_symlinks=False)
    key = lambda row: (row.st_ino, row.st_dev, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
    need(key(before) == key(after), "input changed during hashing")
    return sha.hexdigest()


def canonical(v):
    return (json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def load(repo, relative, name):
    path = repo / TREE / relative
    src = path.read_bytes()
    need(digest(src) == PINS[relative], "immutable dependency differs: " + relative)
    spec = spec_from_file_location(name, path)
    mod = module_from_spec(spec)
    sys.modules[name] = mod
    exec(compile(src, str(path), "exec"), vars(mod))
    return mod


@dataclass(frozen=True, slots=True)
class LocalEnd:
    """An end is identified by graph/page SHA and physical ordinal + side, not XY."""
    edge: int
    side: int


@dataclass(frozen=True, slots=True)
class Target:
    graph_sha256: str
    page_sha256: str
    parcel: int
    head: int
    incoming: LocalEnd
    outgoing: LocalEnd


CASES = (
    (Target(BNL, "387065eb4b5882a2e3acb0237f2d6f6978253bd29b692883d6829ff8d5eea8dc",
            93, 199, LocalEnd(90, 0), LocalEnd(91, 0)), 231),
    (Target(BNL, "26bef03425681c7230736e638b6dfd78b73b46526e140a071d1055a12af017a6",
            216, 187, LocalEnd(155, 0), LocalEnd(324, 1)), 186),
)


def role_check(inc, target, graph_sha, parcel):
    need(target.graph_sha256 == graph_sha and target.page_sha256 == digest(inc.raw)
         and target.parcel == parcel, "delta targets a different graph or exact page")
    need(type(target.head) is int and target.head in inc.heads and
         target.incoming != target.outgoing and
         all(type(e.edge) is int and type(e.side) is int and e.side in (0, 1)
             for e in (target.incoming, target.outgoing)),
         "physical ends or local head are not well typed")
    need(not inc.issues and not inc.blocked, "page is quarantined")
    arms = inc.heads[target.head]
    need(2 <= len(arms) <= 8 and all(status == "exact" for _, _, status in arms),
         "head is not safe and exact")
    roles = tuple(LocalEnd(e, s) for e, s, _ in arms)
    need(target.incoming in roles and target.outgoing in roles, "typed side or slot is not at the bound head")
    e, side = target.outgoing.edge, target.outgoing.side
    row = inc.edges[e]
    far = row[5+(1-side)]
    need(not row[0] & (0x1000 << (1-side)) and far != target.head and far in inc.heads and
         inc.role_occurrences[e, 1-side] == [far], "target far role is not an unambiguous local head")
    return roles.index(target.incoming), roles.index(target.outgoing), far


def compile_exclusions(inc, target, graph_sha, parcel, variant):
    """Narrow reusable primitive: plan only strictly monotone, same-body exclusion deltas."""
    need(variant in ROLES, "no qualifying exclusion operation")
    a, _, _ = role_check(inc, target, graph_sha, parcel)
    edge, side = target.outgoing.edge, target.outgoing.side
    flags, _, _, own0, own1, *_ = inc.edges[edge]
    mark = 0x100 << (1-side)
    current = (own0, own1)[side]
    need(not current & (1 << a) and flags & 0x300 == 0x300,
         "requires an originally unexcluded pair with both markers present")
    at = inc.offsets[5] + 14*edge
    plan = []
    if variant in ("direction_only", "both"):
        plan.append((at+1, flags >> 8, (flags & ~mark) >> 8))
    if variant in ("pair_only", "both"):
        plan.append((at+4+side, current, current | (1 << a)))
    new = bytearray(inc.raw)
    for off, before, after in plan:
        need(new[off] == before and before != after, "source byte does not match the exact planned edit")
        new[off] = after
    return bytes(new), tuple(plan)


def readback(baseline, edited, target, plan, variant, decode):
    """Independent packed S5 readback checks exact intended numerical changes only."""
    inc = decode(edited)
    good = not inc.issues and not inc.blocked
    need(good and baseline.offsets == inc.offsets and baseline.counts == inc.counts and
         baseline.heads == inc.heads and baseline.role_occurrences == inc.role_occurrences,
         "editing changed typed roles or section topology")
    need(len(baseline.raw) == len(edited), "editing changed page extent")
    actual = tuple((i, v, w) for i, (v, w) in enumerate(zip(baseline.raw, edited, strict=True)) if v != w)
    need(actual == plan and all((v ^ w).bit_count() == 1 for _, v, w in actual),
         "readback differs from one-bit and two-bit declared interventions")
    need(variant in ROLES, "unknown readback variant")
    edge, side = target.outgoing.edge, target.outgoing.side
    a = baseline.heads[target.head].index((target.incoming.edge,target.incoming.side,"exact"))
    at = baseline.offsets[5] + 14*edge
    specified = ()
    if variant in ("direction_only", "both"):
        specified += (at+1,)
    if variant in ("pair_only", "both"):
        specified += (at+4+side,)
    need(tuple(i for i,_,_ in actual) == specified, "edit attempts to leave declared S5 role fields")
    for i, (old, new) in enumerate(zip(baseline.edges, inc.edges, strict=True)):
        if i != edge:
            need(old == new, "an untouched S5 changed")
            continue
        independently_expected = list(old)
        if variant in ("direction_only", "both"):
            independently_expected[0] &= ~(0x100 << (1-side))
        if variant in ("pair_only", "both"):
            independently_expected[3+side] |= 1 << a
        need(new == tuple(independently_expected), "unexpected bit polarity, slot, length, or geometry")
    return inc


def terms(pg, h):
    """Read independent inputs from packed S5 and the real ordered S4 head."""
    return [(side, (packed >> (16 + 8*side)) & 255, flag)
            for e, side in pg.heads[h] for flag, packed, _, _, _ in [pg.edges[e]]]


def numeric_rows(t):
    matrices_only = [sum(1 << b for b, (_, byte, _) in enumerate(t) if byte & (1 << a))
                     for a in range(len(t))]
    missing_direction = sum(1 << b for b, (side, _, flag) in enumerate(t)
                            if not flag & (0x100 << (1-side)))
    return [row | missing_direction for row in matrices_only], [byte for _, byte, _ in t], matrices_only


def checked_dispatch(rt, state, primary, anchor, search_side, expected, ter):
    """Execute actual branch selection and the self-bit test; stop before policy."""
    meta, neigh, n = rt.turn.NODE_META, rt.turn.NEIGHBORS, rt.n
    guard = rt.turn.GUARD
    stop = DISPATCH_EXIT[bool(expected & (1 << anchor))]
    def setup(v):
        v.put(meta+0x38, state)
        v.put(neigh, primary+guard)
        v.put(n.STACK+0x14, struct.pack("<I", len(ter)))
    _, v, events = n.leaf(b"", (ENTRY, 0x010AC1A8), {"r8":search_side,"r10":meta}, 0,
        stop=stop, allowed=((0x010AC72C,0x010AC79C),), setup=setup, budget=600,
        watch=((neigh,neigh+len(primary)+len(guard),"same project bytes"),))
    need(v.regs()["r11"] == expected and
         struct.unpack("<I", v.read(n.STACK+0x24,4))[0] == 1-search_side and
         v.read(neigh,len(primary)+len(guard)) == primary+guard,
         "unchanged dispatcher took a different path/produced different bits")
    need(all(e["kind"] == "READ" for e in events), "stock numeric branch edited its input")
    take = lambda pc: [e for e in events if int(e["pc"],16) == pc]
    if search_side:
        mask_reads = take(0x10AC75E)
        need([(e["addr"],e["size"],e["value"]) for e in mask_reads] ==
             [(neigh+SIZE*i+16+side,1,byte) for i,(side,byte,_) in enumerate(ter)] and
             [e["addr"] for e in take(0x10AC774)] ==
             [neigh+SIZE*i+4 for i,(_,byte,_) in enumerate(ter) if not byte & (1<<anchor)] and
             not take(0x10AC182), "forward read or direction short-circuit drift")
    else:
        side, byte, _ = ter[anchor]
        need([(e["addr"],e["size"],e["value"],e["pc"]) for e in events] ==
             [(neigh+SIZE*anchor+16+side,1,byte,"0x010AC182")],
             "reverse branch read the wrong physical row")
    return v.regs()["r11"], v.steps, len(take(0x10AC774))


def run_junction(rt, succ, pg, h):
    primary, _, orientation, projection_steps, orientation_steps = rt.fetch(pg, h, MODE)
    t = terms(pg, h)
    forwards, backwards, matrix = numeric_rows(t)
    all_bits = (1 << len(t)) - 1
    need(all(bool(matrix[a] & (1<<b)) == bool(backwards[b] & (1<<a))
             for a in range(len(t)) for b in range(len(t))), "matrix-only bit transpose differs")
    need(len(set(pg.target_tuples(h))) == len(t), "ambiguous typed predecessor on this local cut")
    receipt = {"head": h, "s4_physical_slots": [list(x) for x in pg.heads[h]],
               "degree": len(t), "forward": [], "reverse": [], "forward_direction_loads": [],
               "stock_typed_match_steps": 0, "stock_dispatch_steps": 0,
               "stock_gate_steps": 0, "exclusion_gate_tests": 0,
               "stock_projection_steps": projection_steps, "stock_orientation_steps": orientation_steps}
    for a,(edge,_side) in enumerate(pg.heads[h]):
        far = pg.local_far(pg.heads[h][a])
        need(far is not None and far != h, "target head has no exact local predecessor witness")
        far_projection = rt.fetch(pg, far, MODE)[0]
        rev_slot = pg.slot(far, edge)
        rev_side = pg.heads[far][rev_slot][1]
        i = SIZE*rev_slot+28+12*rev_side
        previous = far_projection[i:i+12]  # real stock tuple from the opposite end; do not synthesize identity
        selected, state, match_log = succ.find_anchor(rt, pg, h, MODE, previous)
        need(selected == a and state[:2] == orientation, "native typed predecessor chose a different slot")
        receipt["stock_typed_match_steps"] += match_log["steps"]
        for label, direction, expected in (("forward",1,forwards[a]),("reverse",0,backwards[a])):
            bits, steps, loads = checked_dispatch(rt, state, primary, a, direction, expected, t)
            receipt[label].append(bits & all_bits)
            receipt["stock_dispatch_steps"] += steps
            if direction:
                receipt["forward_direction_loads"].append(loads)
            for b in range(len(t)):
                survived, gate_steps = succ.run_gate(rt.n, b, bits)
                need(survived == (not (expected & (1<<b))), "individual stock gate contradicts dispatcher")
                receipt["stock_gate_steps"] += gate_steps
                receipt["exclusion_gate_tests"] += 1
    return receipt


def deltas(old, new, sign):
    return [[a,b] for a,(u,v) in enumerate(zip(old,new,strict=True)) for b in range(len(old))
            if not u & (1<<b) and v & (1<<b)] if sign == "+" else deltas(new,old,"+")


def one_case(rt, succ, typ, target, want_far):
    pg = rt.page(target.parcel)
    orig = typ.parse_page(pg.raw)
    a, b, far = role_check(orig, target, BNL, pg.p)
    need(far == want_far, "exact far-role holdout changed")
    variants = {}
    for variant in ROLES:
        edited, plan = compile_exclusions(orig, target, BNL, pg.p, variant)
        readback(orig, edited, target, plan, variant, typ.parse_page)
        rt.norms.clear()
        rt.outputs.clear()
        s4, es = rt.j.wire_rows(edited)
        var = succ.Page(pg.p, edited, dict(rt.j.heads(s4, es)), es, pg.local, pg.external)
        need(var.heads == pg.heads, "independent old reader disagrees")
        junction = run_junction(rt, succ, var, target.head)
        opposite = run_junction(rt, succ, var, far)
        variants[variant] = {"same_extent_page_sha256": digest(edited),
                             "one_bit_wire_edits": [list(row) for row in plan],
                             "target_junction": junction, "opposite_junction": opposite}
    orig_j = variants["original"]["target_junction"]
    orig_o = variants["original"]["opposite_junction"]
    add_forward = [[i,b] for i,bits in enumerate(orig_j["forward"]) if not bits & (1<<b)]
    need(len([i for i,_ in add_forward if i!=b])>=2, "no distinction from ordinary directional veto")
    for variant, (want_f,want_r) in {
        "pair_only": ([[a,b]],[[b,a]]),
        "direction_only": (add_forward,[]),
        "both": (add_forward,[[b,a]]),
    }.items():
        sect = variants[variant]
        observed = {}
        for label,wanted in (("forward",want_f),("reverse",want_r)):
            after = sect["target_junction"][label]
            diff = deltas(orig_j[label],after,"+")
            need(diff == wanted and not deltas(orig_j[label],after,"-") and
                 orig_o[label] == sect["opposite_junction"][label],
                 "opposite-end, transposition, or monotonic reach changed")
            observed[label] = diff
        sect["added_exclusions"] = observed
    need(variants["direction_only"]["target_junction"]["forward"] ==
         variants["both"]["target_junction"]["forward"] and
         variants["direction_only"]["target_junction"]["reverse"] !=
         variants["both"]["target_junction"]["reverse"],
         "forward-only ambiguity control did not distinguish the reverse physical row")
    return {"parcel": pg.p, "head": target.head, "opposite_head": far, "incoming_slot": a,
            "outgoing_slot": b, "incoming_end": [target.incoming.edge,target.incoming.side],
            "outgoing_end": [target.outgoing.edge,target.outgoing.side],
            "variants": variants}


def run(repo, modules, original, held_mp0=None):
    head = subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                   text=True, timeout=20).strip()
    need(head == BASE, "expected exact OMEGA 012 checkout")
    keep = None
    if held_mp0 is not None:
        keep = stable_file_sha(held_mp0)
        need(keep == H26, "held graph is not the exact strict H26 MP0")
    for name,pin in PINS.items():
        need(digest((repo/TREE/name).read_bytes()) == pin, "frozen dependency: " + name)
    succ = load(repo, tuple(PINS)[1], "_o13_successor")
    typ = load(repo, tuple(PINS)[0], "_o13_incidence")
    rt = succ.Runtime(repo,modules,original)
    need(digest(rt.mp0) == BNL, "original authorized MP0 pin mismatch")
    boundary = rt.turn.static_binding(rt.n)
    scopes = [one_case(rt, succ, typ, tgt, far) for tgt,far in CASES]
    counts = Counter()
    for case in scopes:
        for variant in case["variants"].values():
            counts["private_bit_edits"] += len(variant["one_bit_wire_edits"])
            for where in ("target_junction","opposite_junction"):
                r = variant[where]
                counts["native_typed_slots"] += r["degree"]
                counts["native_dispatch_runs"] += 2*r["degree"]
                counts["native_per_slot_gate_tests"] += r["exclusion_gate_tests"]
    if held_mp0 is not None:
        need(stable_file_sha(held_mp0) == keep, "held strict H26 input changed")
    return {"schema":"omega-absolute-013/road/exclusion-delta/1","base":BASE,"status":HOLD,
            "level":"detached_stock_numerical_local_intervention","road_permissions_established":False,
            "live_route_evidence":False,"media_emitted":False,"dispatch_stop_before_policy":True,
            "selected_numeric_mode":MODE,"scope_count":len(scopes),"counts":dict(counts),
            "code_pins":PINS,"media_sha256":rt.original_sha,"original_mp0_sha256":BNL,
            "strict_H26_mp0_before_and_after_sha256":keep,"strict_H26_loaded_into_stock":False,
            "stock_boundaries":boundary,
            "stock_dispatch_stops":[f"0x{x:08X}" for x in DISPATCH_EXIT],
            "stock_per_slot_stops":["0x010AC1DE","0x010AC204"],
            "controls":scopes}


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True,help="immutable OMEGA 012 checkout")
    p.add_argument("--modules",type=Path,required=True)
    p.add_argument("--original",type=Path,required=True,help="exact authorized CD_7184")
    p.add_argument("--held-mp0",type=Path,help="strict H26 pin only; never passed to stock execution")
    p.add_argument("--private-output",type=Path,help="optional new *.NON_DRIVABLE directory for JSON receipt only")
    args=p.parse_args()
    q=args.private_output
    if q is not None:
        need(q.name.endswith(".NON_DRIVABLE") and not q.exists() and not q.is_symlink()
             and q.parent.exists(), "private output must be a fresh *.NON_DRIVABLE directory")
    r=canonical(run(args.repo,args.modules,args.original,args.held_mp0))
    if q is not None:
        q.mkdir(mode=0o700)
        (q/"LOCAL-EXCLUSION-013.json").write_bytes(r)
    sys.stdout.buffer.write(r)


if __name__ == "__main__":
    main()
