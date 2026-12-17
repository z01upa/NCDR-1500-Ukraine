"""Compile a reviewed primary POI plan; laboratory category 8231 only."""
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compiler import Point, compile_lab
from audit import verify

TEXT = frozenset({"name","address","city","phone"})

def unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):
        raise ValueError("duplicate POI field")
    return result

def plan(raw):
    doc=json.loads(raw, object_pairs_hook=unique)
    if not isinstance(doc,dict) or set(doc)!={"bounds","step","rows","partition","selection"}:
        raise ValueError("explicit lab POI plan is required")
    rows=[]
    for item in doc["rows"]:
        if type(item) is not dict or set(item) != set(Point._fields):
            raise ValueError("incomplete POI row")
        for field in TEXT:
            if type(item[field]) is not str:
                raise ValueError("reviewed name/text is required")
            item[field] = item[field].encode("ascii")
        rows.append(Point(**item))
    return doc["bounds"],doc["step"],rows,doc["partition"],doc["selection"]

if __name__ == "__main__":
    if len(sys.argv)!=3 or not sys.argv[2].endswith(".NON_DRIVABLE.pdxlab"):
        raise SystemExit("poi.py SOURCE.json OUTPUT.NON_DRIVABLE.pdxlab")
    src, out = map(Path, sys.argv[1:])
    args = plan(src.read_bytes())
    raw = compile_lab(*args)
    verify(raw,*args)
    with out.open("xb") as stream:
        stream.write(raw)
    print("LAB_NO_GO", len(args[2]), len(args[4]), sha256(raw).hexdigest())
