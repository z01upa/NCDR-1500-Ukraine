"""PDX primary partition helper. Inputs are explicit, not inferred stock quotas."""
from bisect import bisect_right

def group_primary(mode, by_city, starts=()):
    cities=sorted(by_city)
    if not cities or not all(type(c) is int and 0<=c<2**32 and by_city[c] for c in cities):
        raise ValueError('city groups must be nonempty with uint32 keys')
    starts=tuple(starts)
    if mode==1 and not starts:
        starts=tuple(cities)
    if (mode not in (1,2) or not starts or tuple(sorted(set(starts)))!=starts
        or starts[0]!=cities[0] or not set(starts)<=set(cities)
        or mode==1 and starts!=tuple(cities)):
        raise ValueError('invalid explicit primary partition')
    groups={k:[] for k in starts}
    for city in cities:
        groups[starts[bisect_right(starts,city)-1]].extend(by_city[city])
    return groups
