"""Test whether suppressed 8231 rows differ from survivors ONLY by city fields."""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

def projection(primary, secondary, parse):
    if secondary - primary:
        raise ValueError('foreign secondary occurrence')
    groups = defaultdict(lambda: defaultdict(Counter))
    kept = defaultdict(set)
    dropped = defaultdict(set)
    for data, mult in primary.items():
        r, end = parse(data, 0, len(data))
        if end != len(data) or secondary[data] not in (0, mult):
            raise ValueError('partial row')
        xy = r.x, r.y
        key = (r.name, r.address, r.number_candidate, r.phone, r.tail_a, r.tail_b, r.tail_c)
        groups[xy][r.city_key][key] += mult
        if secondary[data]:
            kept[xy].add(r.city_key)
        else:
            dropped[xy].add(r.city_key)
    summary = Counter()
    for xy, cities in groups.items():
        if len(kept[xy]) != 1 or kept[xy] & dropped[xy]:
            raise ValueError('not one retained city')
        winner = next(iter(kept[xy]))
        if len(cities) < 2:
            continue
        reference = cities[winner]
        unequal = False
        for city, bag in cities.items():
            if city == winner:
                continue
            unequal |= bag != reference
            summary['omitted_rows'] += sum(bag.values())
            summary['no_retained_equivalent'] += sum(n for k,n in bag.items() if k not in reference)
            summary['unmatched_with_multiplicity_per_city'] += sum((bag-reference).values())
        summary['different_bags' if unequal else 'equal_bags'] += 1
    return dict(summary)

if __name__ == '__main__':
    import library_parity as lp
    lp.parity = lambda a,b: projection(a,b,lp.row)
    print(json.dumps({p.name:lp.audit(p) for p in map(Path,sys.argv[1:])},indent=2))
