"""Reject non-discriminating stationary S8 controls; never assign a civic number."""
from hashlib import sha256
import json
from math import hypot, isfinite
import re


def point(value):
    if (type(value) not in (list, tuple) or len(value) != 2
            or any(type(a) not in (int, float) or abs(a) > 1e8 or not isfinite(a)
                   for a in value)):
        raise ValueError('invalid metric position')
    return tuple(value)


def separation(query, shape):
    if type(shape) not in (list, tuple) or len(shape) < 2:
        raise ValueError('incomplete shape')
    qx,qy = point(query)
    vertices = [point(x) for x in shape]
    distances = []
    for (x,y),(xx,yy) in zip(vertices, vertices[1:]):
        a,b = xx-x,yy-y
        if a == b == 0:
            continue
        t = max(0., min(1., ((qx-x)*a + (qy-y)*b)/(a*a+b*b)))
        distances.append(hypot(qx-x-t*a,qy-y-t*b))
    if not distances:
        raise ValueError('degenerate shape')
    return min(distances)


def shape_digest(shapes):
    return sha256(json.dumps(shapes, sort_keys=True, separators=(',', ':'),
                             ensure_ascii=True, allow_nan=False).encode()).hexdigest()


def review(shapes, captures, *, tolerance_m, query_pin, mp0_pin, shape_pin):
    """Pins and metric captures are inputs, not self-authenticating stock evidence."""
    def digest(value):
        return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None
    if not all(map(digest, (query_pin, mp0_pin, shape_pin))):
        raise ValueError('invalid evidence pin')
    if type(tolerance_m) not in (float,int) or not 0 < tolerance_m <= 1e6:
        raise ValueError('invalid precommitted uncertainty')
    if (type(shapes) is not dict or len(shapes)<2 or len(captures)!=2
            or not all(type(key) is str and key for key in shapes)):
        raise ValueError('candidate shapes and two full lifecycles required')
    if shape_digest(shapes) != shape_pin:
        raise ValueError('candidate shapes do not match precommitted digest')
    if [c['phase'] for c in captures] != ['open','reopen']:
        raise ValueError('session order')
    ids = [c['recording_sha256'] for c in captures]
    if not all(map(digest, ids)) or len(set(ids))!=2:
        raise ValueError('independent recordings required')
    positions, winners = [], []
    for capture in captures:
        if (capture['query_sha256'], capture['mp0_sha256'], capture['shapes_sha256']) != (query_pin, mp0_pin, shape_pin):
            raise ValueError('query, media or candidate shapes changed')
        if capture['control'] != 'stationary-stock' or capture['reconstructed'] is not False:
            raise ValueError('not an original device observation')
        p = point(capture['road_position_m'])
        positions.append(p)
        winners.append(tuple(e for e,line in shapes.items() if separation(p,line)<=tolerance_m))
    if any(len(a)!=1 for a in winners):
        return 'UNRESOLVED', None
    if winners[0]!=winners[1] or hypot(positions[0][0]-positions[1][0],positions[0][1]-positions[1][1])>2*tolerance_m:
        return 'UNSTABLE', None
    return 'MANUAL_REVIEW_ONLY; NO_GO', winners[0][0]
