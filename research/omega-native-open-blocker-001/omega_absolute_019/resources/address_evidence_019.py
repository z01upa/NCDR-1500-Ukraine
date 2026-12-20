"""Stable civic identity and typed approaches for non-driving address intake.

Names are not identities and building coordinates do not imply vehicle access.
This module does not encode a real address, observe an entitlement or publish
private source records. A matching explicit claim is necessary, not proof
that a declared real-world survey was performed.
"""
from collections import defaultdict
from dataclasses import dataclass
import re
import unicodedata

SAFE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
WIRE = re.compile(r"[A-Z0-9]+(?: [A-Z0-9]+)*")
HOUSE = re.compile(r"([1-9][0-9]{0,5})([^\W\d_]{0,4})\Z", re.UNICODE)


def need(value, why):
    if not value:
        raise ValueError(why)


def token(value):
    return type(value) is str and SAFE.fullmatch(value) is not None


def visible_key(s):
    need(type(s) is str and 0 < len(s) <= 160 and
         all(not unicodedata.category(c).startswith("C") for c in s),
         "invalid human-readable civic name")
    canonical = unicodedata.normalize("NFC", " ".join(s.split())).casefold()
    need(bool(canonical), "empty civic name")
    return canonical


def house(s):
    need(type(s) is str and (m := HOUSE.fullmatch(unicodedata.normalize("NFC", s))) is not None,
         "noncanonical civic number")
    need(not m[2] or m[2].isalpha(), "suffix must contain letters only")
    n, suffix = int(m[1]), unicodedata.normalize("NFC", m[2].casefold())
    return n, suffix


@dataclass(frozen=True)
class CivicKey:
    locality: str
    street: str
    number: int
    suffix: str


class IdentityIndex:
    """Stable locality/RD identities with explicit disambiguated wire labels."""
    def __init__(self, localities, streets):
        need(type(localities) is list and 1 <= len(localities) <= 128 and
             type(streets) is list and 1 <= len(streets) <= 48,
             "bounded civic identities required")
        self.localities = {}
        self.streets = {}
        self.by_name = defaultdict(list)
        self.street_names = defaultdict(list)
        locality_wire = set()
        street_wire = set()
        for row in localities:
            need(type(row) is dict and set(row) == {"id", "name", "wire_label"},
                 "bad locality declaration")
            ident, name, wire = (row[k] for k in ("id", "name", "wire_label"))
            need(token(ident) and ident not in self.localities,
                 "duplicate or malformed locality identity")
            need(type(wire) is str and WIRE.fullmatch(wire) and len(wire) <= 36 and
                 wire not in locality_wire, "ambiguous or unsupported locality wire label")
            locality_wire.add(wire)
            self.localities[ident] = {**row}
            self.by_name[visible_key(name)].append(ident)
        for row in streets:
            need(type(row) is dict and set(row) == {"id", "name", "wire_label", "locality"},
                 "bad street declaration")
            ident, name, wire, city = (row[k] for k in ("id", "name", "wire_label", "locality"))
            need(token(ident) and ident not in self.streets and
                 token(city) and city in self.localities, "street without unique attested locality")
            # Legacy Road017 pins the on-wire name globally, not just within a city.
            need(type(wire) is str and WIRE.fullmatch(wire) and len(wire) <= 45 and
                 wire not in street_wire, "ambiguous or unsupported global RD/TYP label")
            street_wire.add(wire)
            self.streets[ident] = {**row}
            self.street_names[city, visible_key(name)].append(ident)

    def locality(self, name, ident=None):
        results = self.by_name.get(visible_key(name), ())
        if ident is not None:
            need(token(ident) and ident in results, "name disagrees with locality identity")
            return ident
        need(len(results) == 1, "ambiguous or missing locality; explicit identity required")
        return results[0]

    def street(self, locality, name, ident=None):
        need(token(locality) and locality in self.localities, "unknown locality")
        results = self.street_names.get((locality, visible_key(name)), ())
        if ident is not None:
            need(token(ident) and ident in results, "street identity outside attested locality")
            return ident
        need(len(results) == 1, "ambiguous or missing street; explicit identity required")
        return results[0]

    def key(self, locality, street, number):
        need(token(street) and street in self.streets and
             self.streets[street]["locality"] == locality, "street identity does not own civic key")
        n, suffix = house(number)
        return CivicKey(locality, street, n, suffix)

    def wire(self):
        city_ids = tuple(sorted(self.localities))
        return (tuple(self.localities[c]["wire_label"] for c in city_ids),
                {s: city_ids.index(v["locality"]) for s, v in self.streets.items()})


def _pair(a):
    return type(a) in (list, tuple) and len(a) == 2 and all(type(x) is int for x in a)


def _ends(row):
    return tuple((x["node"], tuple(x["typed_xyz"])) for x in row["ends"])


def prepare_approaches(index, graph, bindings):
    """Join bidirectionally to all already independently decoded singleton S8.

    Input locators are logical and typed, never a bare projected XY. The same
    declaration must rebind when ordinals change. Full typed endpoints must be
    explicitly asserted. No writer or consumer of real-world data is implied.
    """
    wanted = {"claim", "locality", "street", "number", "side", "position", "part",
              "edge", "xy", "doorway_xy", "endpoints", "parity", "access", "evidence"}
    need(type(bindings) is list and len(bindings) <= 128,
         "bounded explicit address evidence required")
    rows = graph["edges"]
    logical = {}
    for key, val in rows.items():
        loc = val["part"], val["edge"]
        need(loc not in logical, "duplicate physical occurrence in a parcel")
        logical[loc] = (key, val)
    found = {}
    source_seen = set()
    ids_seen = set()
    spans = set()
    for b in bindings:
        need(type(b) is dict and set(b) == wanted and token(b["claim"]) and
             b["claim"] not in ids_seen and token(b["part"]) and token(b["edge"]),
             "ambiguous source claim or incomplete civic binding")
        ids_seen.add(b["claim"])
        k = index.key(b["locality"], b["street"], b["number"])
        need(k not in source_seen, "one civic address has several claimed approaches")
        source_seen.add(k)
        # Suffixes remain distinct civic keys; this physical singleton dialect
        # cannot emit them. Do not silently truncate a number such as '20A'.
        need(not k.suffix and 0 < k.number < 262144,
             "house suffix or number outside proven S8 alphabet; hold")
        side = b["side"]
        need(type(side) is int and side in (0, 1) and
             b["parity"] == ("ODD" if k.number % 2 else "EVEN") and
             type(b["position"]) is int and b["position"] == 4 and
             _pair(b["xy"]) and _pair(b["doorway_xy"]),
             "unsupported side, parity, or position evidence")
        need(b["access"] == "EXPLICIT_FICTIONAL_VEHICLE_APPROACH",
             "geometric proximity is not evidence of legal vehicle approach")
        e = b["evidence"]
        need(type(e) is dict and set(e) == {"address", "vehicle_access", "approach"}
             and all(token(x) for x in e.values()) and len(set(e.values())) == 3,
             "need separate explicit evidence references, not a single geographic hint")
        q = logical.get((b["part"], b["edge"]))
        need(q is not None, "approach not in exact typed graph")
        key, edge = q
        end = b["endpoints"]
        need(type(end) is list and len(end) == 2 and all(
             type(t) is list and len(t) == 2 and token(t[0]) and type(t[1]) is list and
             len(t[1]) == 3 and all(type(x) is int for x in t[1]) for t in end),
             "typed endpoints required")
        need(tuple((n, tuple(g)) for n, g in end) == _ends(edge) and
             not any(e["foreign"] for e in edge["ends"]) and
             edge["street_id"] == k.street, "physical orientation/level or stable street mismatch")
        h = graph["s8"].get((key, side, k.number))
        need(h is not None and h["claim"] == b["claim"] and h["street_id"] == k.street and
             tuple(h["xy"]) == tuple(b["xy"]) and tuple(h["doorway_xy"]) == tuple(b["doorway_xy"])
             and h["position_class"] == b["position"], "not the exact observed S8 claim and approach")
        spans.add((key, side, k.number))
        found[b["claim"]] = (k, key, h)
    need(spans == set(graph["s8"]), "partial civic declaration cannot reuse undeclared S8")
    return found


def civic_intake(index, item, witnesses):
    """Allow a review candidate only from three explicit agreeing source rows.

    This neutral intake neither fetches nor asserts authenticity of witnesses.
    Caller must verify jurisdiction, legal availability and their current record
    contents. The response carries no coordinates, names or navigable result.
    """
    need(type(item) is dict and set(item)=={"locality","street","number","building","approach"}
         and token(item["building"]) and token(item["approach"]), "invalid private civic intake key")
    key=index.key(item["locality"],item["street"],item["number"])
    need(type(witnesses) is list and len(witnesses)<=32,"bounded source witnesses required")
    anchors = {
       "municipal_address": {"locality","street","number","building"},
       "motorcar_access": {"building","approach","permission","conditional"},
       "topological_approach": {"building","approach","street","entrance_node","ordered_nodes",
                                "side","position_class","typed_ends"},
    }
    indexed=defaultdict(list)
    for w in witnesses:
        need(type(w) is dict and set(w)=={"kind","source_sha256","record_id","evidence"} and
             type(w["kind"]) is str and w["kind"] in anchors and
             type(w["source_sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}",w["source_sha256"]) and
             token(w["record_id"]) and type(w["evidence"]) is dict and
             set(w["evidence"])==anchors[w["kind"]], "unbound witness source/shape")
        indexed[w["kind"]].append(w)
    need(all(len(indexed[k])==1 for k in anchors),
         "missing evidence or competing municipal, access, or approach claims")
    need(len({indexed[k][0]["source_sha256"] for k in anchors})==3,
         "roles require separately reviewed source records")
    address,access,path=(indexed[k][0]["evidence"] for k in anchors)
    need(index.key(address["locality"],address["street"],address["number"])==key and
         all(x["building"]==item["building"] for x in (address,access,path)),
         "conflicting building or civic identity")
    need(access["approach"]==path["approach"]==item["approach"] and path["street"]==key.street and
         access["permission"]=="PUBLISHED_MOTORCAR_ALLOWED" and access["conditional"] is False,
         "permission absent, conditional or for another approach")
    seq,ends=path["ordered_nodes"],path["typed_ends"]
    need(type(seq) is list and 2<=len(seq)<=128 and all(token(z) for z in seq) and
         len(set(seq))==len(seq) and token(path["entrance_node"]) and seq[0]==path["entrance_node"] and
         type(ends) is list and len(ends)==2 and all(type(z) is list and len(z)==2
           and token(z[0]) and type(z[1]) is int and -16<=z[1]<=16 for z in ends) and
         ends[0][0]!=ends[1][0] and seq[-1] in (ends[0][0],ends[1][0]) and
         type(path["side"]) is int and path["side"] in (0,1) and
         type(path["position_class"]) is int and 1<=path["position_class"]<=7,
         "no explicit named typed road connection, side or position")
    return {"review_candidate":True,"real_map_emitted":False,"driving_allowed":False,
            "reviewed_record_contents_required":True,"independent_sources":3,
            "wire_singleton_possible_in_principle":not key.suffix and key.number<262144 and
                                                  path["position_class"]==4}
