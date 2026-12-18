"""Read-only STT upper-group run audit; emits aggregate checks, never OEM rows."""
import argparse
from hashlib import file_digest
from itertools import combinations, groupby
import json
from pathlib import Path
from struct import unpack_from

from audit_original_headers import ISOS, directory, entry, read, resource


def rows(blob, stride, role):
    if len(blob) < 94:
        raise ValueError("truncated table")
    wire_role, count, logical = unpack_from("<HII", blob, 84)
    if role != wire_role or logical != len(blob) or len(blob) != 94+stride*count:
        raise ValueError("wrong logical table header")
    return range(94, len(blob), stride)


def summarize(values, expected):
    runs = tuple(x for x, _ in groupby(values))
    return {"rows": len(values), "runs": len(runs),
            "descending_transitions": sum(a > b for a, b in zip(runs,runs[1:])),
            "reentered_groups": len(runs)-len(set(runs)),
            "dense_order": runs == tuple(expected)}


def project(stt, cny, cty):
    stt_rows = rows(stt,114,13)
    ids = [unpack_from("<H",stt,i)[0] for i in stt_rows]
    if ids != list(range(len(ids))):
        raise ValueError("STT ID/row disagreement")
    upper = [unpack_from("<H",stt,i+60)[0] for i in stt_rows]
    families = range(len(set(upper)))
    city_parents, stt_ids = [], []
    for i, at in enumerate(rows(cny,174,12)):
        index,parent = unpack_from("<HH",cny,at)
        if i != index or parent >= len(upper):
            raise ValueError("invalid CNY ID/STT reference")
        city_parents.append(upper[parent])
        stt_ids.append(parent)
    city_upper, cny_ids = [], []
    for i, at in enumerate(rows(cty,178,3)):
        index,parent = unpack_from("<II",cty,at)
        if i != index or parent >= len(city_parents):
            raise ValueError("invalid CTY ID/CNY reference")
        city_upper.append(city_parents[parent])
        cny_ids.append(parent)
    return {"groups":len(families),"STT":summarize(upper,families),
            "CNY":summarize(city_parents,families),"CTY":summarize(city_upper,families),
            "CNY_to_STT":summarize(stt_ids,range(len(upper))),
            "CTY_to_CNY":summarize(cny_ids,range(len(city_parents)))}


def iso(identifier,path):
    with path.open("rb") as image:
        if file_digest(image,"sha256").hexdigest() != ISOS[identifier]:
            raise ValueError("wrong original ISO")
        pvd = read(image, 32768, 2048)
        db = directory(image,directory(image,entry(pvd[156:]))["DB"])
        ext = {name.rsplit(".",1)[-1]: span for name,span in db.items()}
        stt,cny,cty = (resource(image,ext[k],True)[0] for k in ("STT","CNY","CTY"))
        label_to_upper = {}
        for offset in rows(stt,114,13):
            label = stt[offset+24:offset+60].split(b"\0",1)[0]
            if not label or label in label_to_upper:
                raise ValueError("ambiguous STT label")
            label_to_upper[label], = unpack_from("<H",stt,offset+60)
        return project(stt,cny,cty), label_to_upper


def compare_orders(base, other):
    mapping = {}
    for label in base.keys() & other.keys():
        a,b = base[label],other[label]
        if b in mapping and mapping[b] != a:
            raise ValueError("one target group joins multiple reference groups")
        mapping[b] = a
    if len(set(mapping.values())) != len(mapping):
        raise ValueError("one reference group joins multiple target groups")
    shared = [mapping[b] for b in sorted(mapping)]
    return {"matched_groups":len(shared),
            "new_target_ordinals":sorted(set(other.values())-mapping.keys()),
            "unmatched_reference_ordinals":sorted(set(base.values())-set(shared)),
            "inversions_in_reference_ordinals":[[a,b] for a,b in combinations(shared,2) if a>b]}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso", nargs="+",metavar="ID=ISO")
    a = p.parse_args()
    pairs = dict(s.split("=",1) for s in a.iso)
    if len(pairs) != len(a.iso) or not set(pairs)<=set(ISOS):
        p.error("provide distinct known original IDs")
    data = {k:iso(k,Path(v)) for k,v in sorted(pairs.items())}
    result = {"tables": {k:x[0] for k,x in data.items()}}
    if "7184" in data:
        result["compare_with_7184"] = {k:compare_orders(data["7184"][1],x[1])
                                       for k,x in data.items() if k != "7184"}
    print(json.dumps(result,indent=2))
