"""Structural-only crosswalk for a pure local ordinal permutation."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "factory"))
from tools.NCDR224_INDEPENDENT_VERIFIER import read


def ordinal_crosswalk(old, new, *, old_ids, new_ids, old_revision, new_revision):
    if (old_revision != new_revision or type(old_revision) != tuple
            or len(old_revision) != 2
            or not all(type(b) == bytes and b for b in old_revision)):
        raise ValueError("RD/IOF revision differs")
    a,b = read(old),read(new)
    for g in (a,b):
        if any(g["sections"][i] or g["index"][i][1] for i in (1,2,3,6,7,9,10)):
            raise ValueError("nonlocal or unsupported section")
        if any(foreign for edge in g["edges"] for foreign,_ in edge["ends"]):
            raise ValueError("foreign endpoint")
        if len(g["coordinates"]) != len(set(g["coordinates"])):
            raise ValueError("ambiguous local node identity")
    if a["sections"][0] != b["sections"][0] or a["index"][0][1] != b["index"][0][1]:
        raise ValueError("node domain differs")
    if b["sections"][8] or b["index"][8][1]:
        raise ValueError("target already has S8")
    def records(g,ids):
        if (len(ids) != len(g["edges"]) or any(type(i)!=str or not i for i in ids)
                or len(ids) != len(set(ids))):
            raise ValueError("source edge identity ambiguous")
        data = g["sections"][5]
        return {key:(i,data[14*i:14*(i+1)]) for i,key in enumerate(ids)}
    aa,bb=records(a,old_ids),records(b,new_ids)
    if aa.keys() != bb.keys() or any(aa[k][1] != bb[k][1] for k in aa):
        raise ValueError("directed physical S5 identity differs")
    mapping={aa[k][0]:bb[k][0] for k in aa}
    if a["nodes"].keys()!=b["nodes"].keys():
        raise ValueError("local heads differ")
    for k,v in a["nodes"].items():
        w=b["nodes"][k]
        if (v["prefix"],v["suffix"],[mapping[i] for i in v["refs"]]) != (w["prefix"],w["suffix"],w["refs"]):
            raise ValueError("ordered S4 incidence changed")
    return mapping
