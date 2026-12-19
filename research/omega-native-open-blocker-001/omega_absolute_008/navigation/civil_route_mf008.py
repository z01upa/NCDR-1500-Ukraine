"""Independent offline civil OSM route comparator. Never a Siemens route or live directions."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
from heapq import heappop, heappush
import json
import math
from pathlib import Path
import re
import sys
from xml.parsers.expat import ParserCreate, ExpatError

BASE = "547ae45cc486e1aa4175e2dacd371287b5d22064"
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
COORD = re.compile(r"-?\d{1,3}(?:\.\d{1,7})?\Z")
POSITIVE = re.compile(r"[1-9]\d{0,18}\Z")
HIGHWAYS = frozenset(
    "motorway motorway_link trunk trunk_link primary primary_link secondary secondary_link "
    "tertiary tertiary_link unclassified residential living_street service".split()
)
MODES = ("motorcar", "motor_vehicle", "vehicle", "access")
ONEWAY_MODES = ("oneway:motorcar", "oneway:motor_vehicle", "oneway:vehicle", "oneway")
LIMITS = ("maxwidth", "maxheight", "maxlength", "maxweight", "maxweightrating", "maxaxleload", "minspeed")
TURN_VALUES = frozenset(
    ("no_left_turn", "no_right_turn", "no_straight_on", "no_u_turn", "no_entry", "no_exit",
     "only_left_turn", "only_right_turn", "only_straight_on", "only_u_turn")
)


class InputError(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise InputError(message)


def uid(value):
    need(isinstance(value, str) and POSITIVE.fullmatch(value), "expected positive OSM ID/version")
    x = int(value)
    need(x <= 2**63-1, "OSM ID/version exceeds signed 64-bit range")
    return x


def coord(value, limit):
    need(isinstance(value, str) and COORD.fullmatch(value), "unsupported coordinate precision")
    whole, _, frac = value.lstrip("-").partition(".")
    x = (-1 if value.startswith("-") else 1) * (int(whole) * 10**7 + int(frac.ljust(7, "0")))
    need(abs(x) <= limit * 10**7, "coordinate outside WGS84")
    return x


@dataclass(frozen=True, slots=True)
class Source:
    nodes: dict
    ways: dict
    relations: dict
    pin: str
    num_bytes: int


def load_osm(path, pin, max_bytes=128 << 20, max_objects=2_000_000):
    """Parse and hash the same input stream. Reject DTD, duplicate ids/tags, unknown object structure."""
    need(isinstance(pin, str) and DIGEST.fullmatch(pin), "supply pinned lower-case SHA-256")
    nodes, ways, relations = {}, {}, {}
    seen = set()
    names = []
    active = None
    parser = ParserCreate()
    count = 0

    def enter(name, a):
        nonlocal active, count
        if not names:
            need(name == "osm" and a.get("version") == "0.6", "expected OSM XML 0.6")
        elif names == ["osm"]:
            need(name in {"bounds", "node", "way", "relation"}, "unsupported top-level OSM element: " + name)
            if name != "bounds":
                count += 1
                need(count <= max_objects, "OSM object limit")
                i = uid(a.get("id"))
                val = (name, i)
                need(val not in seen, f"duplicate OSM {name} id")
                seen.add(val)
                need(a.get("visible", "true") == "true", "historical/deleted objects unsupported")
                tags = {}
                data = (coord(a.get("lat"), 90), coord(a.get("lon"), 180)) if name == "node" else []
                active = i, data, tags
        elif len(names) == 2 and names[-1] != "bounds":
            need(active is not None, "internal object nesting error")
            _, data, tags = active
            if name == "tag":
                k, v = a.get("k"), a.get("v")
                need(k and isinstance(v, str) and k not in tags, "duplicate or malformed OSM tag")
                tags[k] = v
            elif name == "nd" and names[-1] == "way":
                data.append(uid(a.get("ref")))
            elif name == "member" and names[-1] == "relation":
                kind, role = a.get("type"), a.get("role")
                need(kind in {"way", "node", "relation"} and isinstance(role, str), "invalid OSM relation member")
                data.append((kind, uid(a.get("ref")), role))
            else:
                raise InputError("invalid OSM element nesting")
        else:
            raise InputError("invalid OSM element nesting")
        names.append(name)

    def leave(name):
        nonlocal active
        need(names.pop() == name, "invalid XML nesting")
        if names == ["osm"] and name in {"node", "way", "relation"}:
            i, data, tags = active
            if name == "node":
                nodes[i] = (data, tags)
            elif name == "way" and "highway" in tags:
                ways[i] = (tuple(data), tags)
            elif name == "relation" and (
                tags.get("type", "").startswith("restriction")
                or any(k.startswith("restriction") for k in tags)
            ):
                relations[i] = (tuple(data), tags)
            active = None

    def forbid(*_):
        raise InputError("XML DTD/entity unsupported")

    parser.StartElementHandler = enter
    parser.EndElementHandler = leave
    parser.StartDoctypeDeclHandler = forbid
    parser.ExternalEntityRefHandler = forbid
    parser.EntityDeclHandler = forbid
    size = 0
    h = sha256()
    with path.open("rb") as stream:
        while block := stream.read(1 << 20):
            size += len(block)
            need(size <= max_bytes, "OSM byte limit")
            h.update(block)
            parser.Parse(block, False)
    parser.Parse(b"", True)
    need(h.hexdigest() == pin, "OSM SHA-256 mismatch")
    return Source(nodes, ways, relations, pin, size)


def policy_restricted(tags):
    for k in tags:
        if any(k == x or k.startswith(x + ":") for x in LIMITS):
            return True
        root = k.split(":", 1)[0]
        if root in {"access", "vehicle", "motor_vehicle", "motorcar", "oneway", "junction", "toll", "ford"}:
            if "conditional" in k.split(":") or "forward" in k.split(":") or "backward" in k.split(":"):
                return True
        if root.startswith(("construction", "proposed", "temporary", "disused")):
            return True
        if k == "lanes:reversible":
            return True
    return False


def access(tags):
    return next((tags[x] for x in MODES if x in tags), None)


def permissions(tags):
    if tags.get("highway") not in HIGHWAYS:
        return (), "unsupported_highway"
    if policy_restricted(tags) or tags.get("area", "no") != "no" or tags.get("ford", "no") != "no":
        return (), "unresolved_restriction_or_geometry"
    if access(tags) is None:
        return (), "no_explicit_car_permission"
    if access(tags) not in {"yes", "designated"}:
        return (), "non_public_or_unknown_car_permission"
    raw = next((tags[x] for x in ONEWAY_MODES if x in tags), None)
    if tags.get("junction") not in {None, "roundabout", "circular", "intersection"}:
        return (), "unresolved_junction"
    if raw is None and (tags.get("junction") == "roundabout" or tags.get("highway") == "motorway"):
        raw = "yes"
    if raw in {None, "no"}:
        return (-1, 1), None
    if raw == "yes":
        return (1,), None
    if raw == "-1":
        return (-1,), None
    return (), "unresolved_oneway"


def node_allowed(tags):
    return (
        tags.get("barrier", "no") == "no"
        and tags.get("ford", "no") == "no"
        and tags.get("highway") not in {"ford", "construction", "proposed"}
        and not policy_restricted(tags)
        and access(tags) in {None, "yes", "designated"}
    )


def metric_mm(a, b):
    """Reference cost only: great circle (R=6371000m), rounded per segment to integer mm."""
    p, x, q, y = map(lambda v: math.radians(v / 10**7), (*a, *b))
    h = math.sin((q-p)/2)**2 + math.cos(p)*math.cos(q)*math.sin((y-x)/2)**2
    return math.floor(2 * 6371000 * 1000 * math.asin(math.sqrt(min(1, max(0, h)))) + 0.5)


@dataclass(frozen=True, slots=True, order=True)
class Arc:
    way: int
    offset: int
    direction: int
    source: int
    target: int
    mm: int


@dataclass(slots=True)
class Graph:
    outgoing: dict
    blocked: dict
    only: dict
    census: dict


def compile_graph(src: Source):
    all_arcs, skipped, turn = [], Counter(), Counter()
    for way, (nodes, tags) in sorted(src.ways.items()):
        dirs, reason = permissions(tags)
        if reason is not None:
            skipped[reason] += 1
            continue
        if len(nodes) < 2 or any(i not in src.nodes for i in nodes):
            skipped["missing_way_geometry"] += 1
            continue
        for offset, (u, v) in enumerate(zip(nodes, nodes[1:])):
            a, b = src.nodes[u], src.nodes[v]
            if not node_allowed(a[1]) or not node_allowed(b[1]):
                skipped["barrier_or_node_restriction_segments"] += 1
            elif not (dist := metric_mm(a[0], b[0])):
                skipped["same_or_quantized_zero_segments"] += 1
            else:
                for direction in dirs:
                    start, end = (u, v) if direction == 1 else (v, u)
                    all_arcs.append(Arc(way, offset, direction, start, end, dist))
    ends, starts = defaultdict(list), defaultdict(list)
    for a in all_arcs:
        ends[(a.target, a.way)].append(a)
        starts[(a.source, a.way)].append(a)
    excluded_ways, excluded_nodes = set(), set()
    blocked, only = defaultdict(set), {}
    for _rid, (members, tags) in sorted(src.relations.items()):
        frm = [ref for kind, ref, role in members if kind == "way" and role == "from"]
        to = [ref for kind, ref, role in members if kind == "way" and role == "to"]
        via = [ref for kind, ref, role in members if kind == "node" and role == "via"]
        values = [tags[k] for k in ("restriction:motorcar", "restriction:motor_vehicle", "restriction:vehicle", "restriction") if k in tags]
        value = values[0] if values else None
        shaped = len(frm) == len(to) == len(via) == 1 and len(members) == 3
        applies = (
            shaped and tags.get("type") == "restriction" and value in TURN_VALUES
            and not tags.get("except")
            and all("conditional" not in key.split(":") for key in tags)
            and all(k in {"restriction:motorcar", "restriction:motor_vehicle", "restriction:vehicle", "restriction"}
                    for k in tags if k.startswith("restriction"))
            and frm[0] in src.ways and to[0] in src.ways and via[0] in src.nodes
            and via[0] in src.ways[frm[0]][0] and via[0] in src.ways[to[0]][0]
        )
        pairs = []
        if applies:
            inbound = ends[via[0], frm[0]]
            outbound = starts[via[0], to[0]]
            if frm == to and value.endswith("_u_turn"):
                for a in inbound:
                    undo = [b for b in outbound if a.offset == b.offset and a.direction == -b.direction]
                    if len(undo) == 1:
                        pairs.append((a, undo[0]))
                    elif value.startswith("only_"):
                        # Matched incoming edge but required reversal is unavailable: no departure.
                        pairs.append((a, None))
            elif frm != to and len(inbound) <= 1 and len(outbound) <= 1:
                if inbound and outbound:
                    pairs.append((inbound[0], outbound[0]))
                elif inbound and value.startswith("only_"):
                    pairs.append((inbound[0], None))
            else:
                applies = False
        if not applies:
            # Unresolved multi-via/except/conditional/malformed rules must not create a shortcut.
            participants = {ref for kind, ref, _ in members if kind == "way" and ref in src.ways}
            anchors = {ref for kind, ref, _ in members if kind == "node" and ref in src.nodes}
            need(participants or anchors, "restriction has no mappable local participants")
            excluded_ways.update(participants)
            excluded_nodes.update(anchors)
            turn["quarantined_unresolved_relations"] += 1
            continue
        for a, b in pairs:
            if value.startswith("no_"):
                blocked[a].add(b)
            else:
                allow = {b} if b is not None else set()
                only[a] = only.get(a, allow) & allow
        turn["mapped_exact_via_node_relations" if pairs else "no_available_relation_transition"] += 1
    outgoing = defaultdict(list)
    for a in all_arcs:
        if a.way not in excluded_ways and a.source not in excluded_nodes and a.target not in excluded_nodes:
            outgoing[a.source].append(a)
    return Graph(dict(outgoing), dict(blocked), only, {
        "osm_nodes": len(src.nodes), "osm_highway_ways": len(src.ways),
        "osm_restriction_relations": len(src.relations),
        "pre_turn_directed_arcs": len(all_arcs), "comparator_arcs": sum(map(len, outgoing.values())),
        "quarantined_ways": len(excluded_ways), "quarantined_nodes": len(excluded_nodes),
        "exclusions_by_reason": dict(skipped), "turns_by_reason": dict(turn),
    })


def legal(graph, previous, nxt):
    return (
        previous is None or
        (nxt not in graph.blocked.get(previous, ()) and
         (previous not in graph.only or nxt in graph.only[previous]))
    )


def shortest(graph, start, end):
    """Dijkstra states are directed incoming physical segments, not just nodes."""
    if start == end:
        return None  # Do not count a stationary coordinate as a route.
    queue = [(0, 0, start, None)]
    dist, prev = {None: 0}, {}
    seq = 0
    while queue:
        cost, _, at, previous = heappop(queue)
        if cost != dist[previous]:
            continue
        if at == end:
            route = []
            while previous is not None:
                route.append(previous)
                previous = prev[previous]
            return list(reversed(route))
        for nxt in graph.outgoing.get(at, ()):
            if not legal(graph, previous, nxt):
                continue
            candidate = cost + nxt.mm
            if candidate < dist.get(nxt, math.inf):
                seq += 1
                dist[nxt] = candidate
                prev[nxt] = previous
                heappush(queue, (candidate, seq, nxt.target, nxt))
    return None


def load_coverage(receipt_path, receipt_pin, src):
    need(isinstance(receipt_pin, str) and DIGEST.fullmatch(receipt_pin), "coverage receipt SHA-256 required")
    with receipt_path.open("rb") as f:
        raw = f.read((16 << 10) + 1)
    need(len(raw) <= 16 << 10 and sha256(raw).hexdigest() == receipt_pin, "coverage receipt pin or size mismatch")
    def unique_pairs(pairs):
        out = {}
        for key,value in pairs:
            need(key not in out, "duplicate coverage receipt field")
            out[key] = value
        return out

    receipt = json.loads(raw, object_pairs_hook=unique_pairs)
    need(isinstance(receipt, dict), "coverage receipt must be an object")
    need(set(receipt) == {"schema", "osm_sha256", "scope", "provenance", "checked_restriction_count"},
         "coverage receipt fields incorrect")
    need(receipt["schema"] == "mf008-route-coverage-v1" and receipt["osm_sha256"] == src.pin,
         "mixed snapshot and relation coverage")
    need(receipt["scope"] in {"closed_synthetic_fixture", "operator_reviewed_local_snapshot"} and
         isinstance(receipt["provenance"], str) and receipt["provenance"].strip(), "unreviewed coverage scope")
    need(type(receipt["checked_restriction_count"]) is int and
         receipt["checked_restriction_count"] == len(src.relations), "restriction count mismatch")
    return receipt


def run(options):
    src = load_osm(options.osm, options.osm_sha256)
    g = compile_graph(src)
    report = {
        "schema": "mf008-civil-route-comparator-v1", "baseline": BASE,
        "scope": "offline_independent_distance_reference_only",
        "native_siemens_execution": False, "live_road_access_verified": False,
        "release": "BLOCKER 001 / NO_GO", "osm_sha256": src.pin, "osm_bytes": src.num_bytes,
        "census": g.census,
    }
    if options.start is None and options.end is None:
        return report | {"query": "census_only"}
    need(options.start in src.nodes and options.end in src.nodes, "query requires two exact OSM node IDs in this input")
    if options.coverage is None:
        return report | {"query": "blocked_without_pinned_relation_coverage"}
    receipt = load_coverage(options.coverage, options.coverage_sha256, src)
    route = shortest(g, options.start, options.end)
    result = {
        "relation_coverage_scope": receipt["scope"],
        "coverage_is_assertion_not_proof_of_current_access": True,
        "coverage_receipt_sha256": options.coverage_sha256,
    }
    if route is None:
        return report | result | {"query": "no_path_in_conservative_comparator"}
    # Aggregate reference, no public auto-publication of source nodes or a turn-by-turn route.
    digest = sha256(json.dumps([(a.way, a.offset, a.direction, a.source, a.target, a.mm) for a in route],
                                separators=(",", ":")).encode()).hexdigest()
    return report | result | {"query": "bounded_comparator_path",
                              "path_segment_count": len(route),
                              "path_length_mm": sum(a.mm for a in route), "path_sha256": digest}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("osm", type=Path)
    p.add_argument("--osm-sha256", required=True)
    p.add_argument("--coverage", type=Path)
    p.add_argument("--coverage-sha256")
    p.add_argument("--start", type=lambda x: uid(x))
    p.add_argument("--end", type=lambda x: uid(x))
    args = p.parse_args(argv)
    try:
        print(json.dumps(run(args), sort_keys=True, indent=2))
    except (InputError, ExpatError, OSError, KeyError, TypeError, UnicodeError, json.JSONDecodeError) as e:
        print(f"input rejected: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
