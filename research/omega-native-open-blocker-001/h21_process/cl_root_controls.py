"""Pinned unchanged CL→RT controls: only ask if an empty-road link occurs."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import iter_unpack, unpack_from

from ncdr_mac.zip1 import decode_bytes

PINS = {
    "BNLZ": ("18c3832d38260cf6c5922534148d5f31fc3d3b2bb4981e4966853bef48c86540",
             "59ed535f77df592200167df8f10ea29dd3e2df9930303302c12c994f70954b4c"),
    "CEZ": ("c5cdaadb461a53c1c35848afc943be070d98d948ec3c6ce94e32012ff98e0fab",
            "b503c66e2faf9c9a1262c30ade14956b73bba3a1725ad7b8e1775cedab7ae54e"),
    "SCZ": ("9da4e3c4e919057b1b43e87c679d6f40d3704fbbc7a3c61a1217a3d2c73127fd",
            "571e6645edd8d7bcf732a816a0fa47188e517cdaf999a5080b48dfbae094e365"),
}

def control(path):
    if path.suffix != ".CL" or path.stem not in PINS:
        raise ValueError("expected pinned original .CL path")
    cl,rt = (decode_bytes(path.with_suffix(k).read_bytes())[1] for k in (".CL",".RT"))
    actual = tuple(sha256(x).hexdigest() for x in (cl,rt))
    if actual != PINS[path.stem]:
        raise ValueError("wrong original CL/RT edition")
    refs = Counter(offset for _,_,offset in iter_unpack("<I36sI",cl[94:]))
    empty = invalid = 0
    offsets = sorted(refs)
    for i,value in enumerate(offsets):
        a = 94+value
        next_a = 94+offsets[i+1] if i+1 < len(offsets) else len(rt)
        if a+12 > next_a or next_a > len(rt):
            invalid += 1
            continue
        lo,hi,n = unpack_from("<III",rt,a)
        if not n or lo > hi:
            empty += 1
        if a+12+14*n != next_a:
            invalid += 1
    return dict(cl_rows=sum(refs.values()), referenced_rt_roots=len(refs), exact_empty_roots=empty,
                invalid_root_extents=invalid, cl_offsets_ffffffff=refs[0xffffffff],
                logical_sha256=dict(zip(("CL","RT"),actual,strict=True)))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("original_cl",nargs="+",type=Path)
    args=p.parse_args()
    if len({x.stem for x in args.original_cl}) != len(args.original_cl):
        p.error("duplicate original")
    print(json.dumps({x.stem:control(x) for x in args.original_cl},indent=2,sort_keys=True))

if __name__ == "__main__":
    main()
