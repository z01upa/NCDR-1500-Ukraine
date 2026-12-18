"""H25 offline frontage triage; never authored S8/S9, access or a destination."""
from __future__ import annotations

import collections
import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Iterable, Sequence

XY = tuple[float, float]
# These are screening tolerances, not OEM constants or geographic proofs.
MAX_OFFSET_M = 60.0
SEPARATION_M = 3.0
SIDE_MARGIN_M = 1.0
ENDPOINT_MARGIN_M = 2.0
EARTH_R = 6_371_008.8
UNSIGNED_DECIMAL = re.compile(r"(?:0|[1-9][0-9]*)\Z")

@dataclass(frozen=True)
class Edge:
    key: tuple[int, int]  # directed OSM way id, source occurrence index
    shape: tuple[XY, ...]  # full source polyline in travel/storage order
    physical: tuple[tuple[object, ...], ...]

    def __post_init__(self):
        if len(self.shape) < 2 or len(set(self.shape)) < 2:
            raise ValueError("degenerate source edge")
        if len(set(self.physical)) != len(self.physical):
            raise ValueError("duplicate physical copies")
        if (not self.physical or any(len(p) != 3 or p[0] != "S5_EDGE" or
                any(type(v) is not int or v < 0 for v in p[1:]) for p in self.physical)):
            raise ValueError("not a typed S5 edge")

@dataclass(frozen=True)
class Projection:
    edge: Edge
    along: float
    distance: float
    signed_lateral: float
    length: float
    chord: int

def valid_xy(xy: XY) -> bool:
    return len(xy) == 2 and all(math.isfinite(v) for v in xy)

def project_metric(point: XY, edge: Edge) -> tuple[Projection, ...]:
    """Return every chord's closest location, preserving residual and full chainage."""
    if not valid_xy(point) or not all(map(valid_xy, edge.shape)):
        raise ValueError("nonfinite coordinate")
    deltas = tuple((b[0]-a[0], b[1]-a[1]) for a, b in zip(edge.shape, edge.shape[1:]))
    lengths = tuple(math.hypot(*v) for v in deltas)
    total = sum(lengths)
    cumulative, hits = 0.0, []
    for i, (a, (dx, dy), size) in enumerate(zip(edge.shape, deltas, lengths)):
        if not size:
            continue
        px, py = point[0]-a[0], point[1]-a[1]
        t = max(0.0, min(1.0, (px*dx+py*dy)/(size*size)))
        dist = math.hypot(px-t*dx, py-t*dy)
        side = (dx*py-dy*px)/size
        hits.append(Projection(edge, cumulative + t*size, dist, side, total, i))
        cumulative += size
    if not hits:
        raise ValueError("zero-length shape")
    return tuple(hits)

def choose_metric(point: XY, edges: Iterable[Edge]) -> tuple[str, Projection | None]:
    """A separated, interior geometric candidate is not proof of the correct street."""
    winner = []
    for edge in edges:
        hits = sorted(project_metric(point, edge), key=lambda p: (p.distance, p.along, p.chord))
        winner.append(hits[0])
        # Multiple distant projections onto the same loop or hairpin are an ambiguity.
        winner.extend(p for p in hits[1:] if abs(p.along-hits[0].along) > SEPARATION_M
            or p.signed_lateral*hits[0].signed_lateral < 0)
    winner.sort(key=lambda p: (p.distance, p.edge.key, p.along))
    if not winner or winner[0].distance > MAX_OFFSET_M:
        return "no_close_named_candidate", None
    p = winner[0]
    competing = (q for q in winner[1:] if q.edge.key != p.edge.key or
        abs(q.along-p.along) > SEPARATION_M or q.signed_lateral*p.signed_lateral <= 0)
    if any(q.distance-p.distance <= SEPARATION_M for q in competing):
        return "competing_geometry", None
    if min(p.along, p.length-p.along) <= ENDPOINT_MARGIN_M:
        return "source_occurrence_endpoint", None
    if abs(p.signed_lateral) <= SIDE_MARGIN_M:
        return "side_not_separated", None
    if len(p.edge.physical) != 1:
        return "multiple_s5_copies", None
    return "geometric_candidate", p

def geographic_to_local(origin: XY, point: XY) -> XY:
    """Local survey-scale coordinate approximation; never used to write Siemens offsets."""
    lon, lat = origin
    return ((point[0]-lon)*math.pi/180*EARTH_R*math.cos(lat*math.pi/180),
            (point[1]-lat)*math.pi/180*EARTH_R)

def choose_geographic(point: XY, edges: Sequence[Edge]) -> tuple[str, Projection | None]:
    # Conservative longitude envelope for this audited domain (48-52 degrees N).
    if not 48 <= point[1] <= 52:
        raise ValueError("outside the region of the screened envelope")
    limit = (MAX_OFFSET_M + SEPARATION_M) / 60_000
    selected = []
    for e in edges:
        xs, ys = zip(*e.shape)
        if min(xs)-limit <= point[0] <= max(xs)+limit and min(ys)-limit <= point[1] <= max(ys)+limit:
            selected.append(Edge(e.key, tuple(geographic_to_local(point, p) for p in e.shape), e.physical))
    return choose_metric((0.0, 0.0), selected)

def silhouette_result(projection: Projection, representatives: Sequence[Projection | None]) -> str:
    # A boundary across an edge endpoint or bend does not make the individual building invalid.
    out = [r for r in representatives if r is not None]
    if len(out) != len(representatives) or not out:
        return "silhouette_unresolved"
    if any(p.edge.key != projection.edge.key for p in out):
        return "silhouette_changes_edge"
    if any(p.signed_lateral*projection.signed_lateral <= 0 for p in out):
        return "silhouette_changes_side"
    return "silhouette_agrees"

def access_track(tags_path: Sequence[dict[str, str]], directions: Sequence[int]) -> str:
    """Recognize only explicitly unrestricted source tags, not current legal vehicle passage."""
    if not tags_path or len(tags_path) != len(directions):
        return "no_connected_approach_evidence"
    for tags, direction in zip(tags_path, directions):
        if direction not in (-1, 1):
            raise ValueError("invalid approach direction")
        if "barrier" in tags or any("conditional" in k or k.startswith(("access:", "motor_vehicle:", "motorcar:", "vehicle:")) for k in tags):
            return "restricted_or_conditional_approach"
        oneway = tags.get("oneway", "no")
        if (oneway == "yes" and direction == -1) or (oneway == "-1" and direction == 1):
            return "wrong_travel_direction"
        if oneway not in ("no", "yes", "-1"):
            return "unknown_travel_direction"
        # Contradictory tag combinations remain unresolved rather than overriding lower classes.
        perms = {tags[k] for k in ("motorcar", "motor_vehicle", "vehicle", "access") if k in tags}
        if any(v not in ("yes", "designated", "permissive") for v in perms):
            return "restricted_or_conditional_approach"
        if not perms:
            return "access_not_explicit"
    return "explicit_source_track_not_current_access"

def aggregate_counts(rows: Iterable[tuple[str, str, str, str]]) -> dict:
    by_city = collections.defaultdict(collections.Counter)
    for city, label, geometric, access in rows:
        by_city[city][f"geometry:{geometric}"] += 1
        by_city[city][f"approach:{access}"] += 1
        by_city[city][f"label:{label}"] += 1
    return {city: dict(sorted(counts.items())) for city, counts in sorted(by_city.items())}

def receipt_digest(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()

def safe_report(rows: Iterable[tuple[str, str, str, str]], *, scope: str) -> str:
    return json.dumps({"scope": scope, "counts": aggregate_counts(rows), "release":"NO_GO",
        "numeric_writer_eligible": 0, "author_records_emitted": 0,
        "automobile_access_confirmed": 0}, sort_keys=True, indent=2)
