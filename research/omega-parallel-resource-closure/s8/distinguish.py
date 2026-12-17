"""Compare two frozen predictions to two manually reviewed, repeated placements.
No authentication, coordinate interpolation, address generation or acceptance.
"""
from math import hypot, isfinite


def _xy(p):
    if not isinstance(p, (list, tuple)) or len(p) != 2 or not all(
            type(x) in (int, float) and isfinite(x) for x in p):
        raise ValueError("finite planar coordinates required")
    return tuple(p)


def compare(a, b, opened, reopened, tolerance):
    """Inputs are XY pairs in the same local metric frame, in query order.
    tolerance is one conservative bound including projection/registration error.
    This always returns a discrimination result only, never a release decision.
    """
    if type(tolerance) not in (float, int) or not isfinite(tolerance) or tolerance <= 0:
        raise ValueError("positive, finite precommitted uncertainty bound required")
    def distance(u, v):
        d = hypot(u[0]-v[0], u[1]-v[1])
        if not isfinite(d):
            raise ValueError("distance overflow")
        return d
    if any(seq is None or len(seq) != 2 or any(x is None for x in seq)
           for seq in (a, b, opened, reopened)):
        return "UNKNOWN"
    a, b, opened, reopened = [tuple(map(_xy, seq)) for seq in (a, b, opened, reopened)]
    if any(distance(u, v) <= 2*tolerance for u, v in zip(a, b)):
        return "UNRESOLVED"
    if any(distance(*seq) <= 2*tolerance for seq in (a, b)):
        return "UNRESOLVED"
    if any(distance(u, v) > 2*tolerance for u, v in zip(opened, reopened)):
        return "UNSTABLE"
    for name, model in (("A", a), ("B", b)):
        if all(distance(u, v) <= tolerance for obs in (opened, reopened)
               for u, v in zip(obs, model)):
            return name + "_CONSISTENT_ONLY"
    return "NEITHER"
