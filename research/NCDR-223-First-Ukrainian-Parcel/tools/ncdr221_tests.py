#!/usr/bin/env python3
"""Negative and positive NCDR-221 acceptance controls on the authenticated files."""
import argparse,json,shutil,struct,tempfile
from pathlib import Path
from PARCEL_PROVENANCE_VALIDATOR import *

def main():
    p=argparse.ArgumentParser()
    p.add_argument("source",type=Path);p.add_argument("evidence",type=Path);p.add_argument("regression",type=Path)
    a=p.parse_args()
    results=[]
    def run(name,fn,expected=None):
        try: fn()
        except ValueError as e:
            if expected is None or expected not in str(e): raise
            results.append(dict(test=name,result="PASS",rejected_with=str(e)))
        else:
            if expected: raise AssertionError("accepted invalid "+name)
            results.append(dict(test=name,result="PASS"))
    control,rows,_,raw=validate(a.source)
    run("authenticated donor",lambda:validate(a.source))
    for key,value,label in (("index",1771,"wrong or ambiguous catalog block"),("entry_offset",42595,"wrong entry_offset"),
        ("offset",28613990,"wrong offset"),("packed_size",15640,"wrong packed_size"),("raw_size",26369,"wrong raw_size"),
        ("packed_sha256","0"*64,"wrong packed_sha256"),("raw_sha256","0"*64,"wrong raw_sha256")):
        run(key,lambda:validate(a.source,expected=dict(PIN,**{key:value})),label)
    run("outside provisioned footprint",lambda:validate(a.source,DNIPRO),"outside catalog coverage")
    _,z=row_at(a.source,rows,1770)
    run("stream trailing byte",lambda:inflate(z+b"X",len(raw)),"stream boundary")
    run("stream corrupted checksum",lambda:inflate(z[:-1]+bytes((z[-1]^1,)),len(raw)),"bad compressed payload")
    with tempfile.TemporaryDirectory() as d:
        t=Path(d)/"EUZ.MP0";shutil.copyfile(a.source,t)
        run("missing companion",lambda:validate(t),"missing provenance companion")
        cfg=t.with_name("ZONE.CFG");cfg.write_text("i = 10.1/DB 0123 18207185 44")
        run("wrong region companion",lambda:validate(t),"wrong donor region companion")
        # Simulate the layout confusion: boxes and extents stored in separate disk tables.
        with t.open("r+b") as f:
            f.seek(HEADER)
            f.write(b"".join(rows[j:j+16] for j in range(0,len(rows),24)))
            f.write(b"".join(rows[j+16:j+24] for j in range(0,len(rows),24)))
        run("confused disk vs runtime tables",lambda:validate(t,require_companion=False),"invalid catalog rectangle")
    trace=json.loads((a.evidence/"OEM_BLOCK_LOAD_TRACE.json").read_text())
    rejection=json.loads((a.evidence/"UKRAINIAN_COORDINATE_REJECTION.json").read_text())
    def scoped_results():
        assert trace["status"]=="HOST_PERTURBATION"
        assert trace["tree_candidate"]["ordinals"]==[1770]
        assert any(e["value"]==1770 and e["pc"]=="0x03019C18" for e in trace["tree_candidate"]["trace"])
        assert [c["result"] for c in trace["boundary_controls"]]==[1,1,0,0,0,0]
        assert trace["extent_tuple"]["result"]["offset"]==control["offset"]
        assert trace["oem_buffer_dispatch"]["payload_sha256"]==control["raw_sha256"]
        assert trace["oem_buffer_dispatch"]["node_lookup"]["physical_index"]==189
        assert sum(f["total"] for f in rejection["files"])==35608
        for f in rejection["files"]:
            assert not f["early_tree_rejection"]["ordinals"] and not f["rightmost_control"]["result"]
            events={e["pc"]:e for e in f["early_tree_rejection"]["branch_sample"]}
            compare=events["0x030201E6"]["registers_before"]
            assert compare["r4"]==DNIPRO[0] and compare["r3"]==f["header_bbox"][2]
            assert "0x030201EA" in events
        assert rejection["native_runtime_first_rejection"].startswith("UNKNOWN")
    run("readback of actual SH4 regression evidence",scoped_results)
    regression=json.loads("{"+a.regression.read_text().rsplit("\n{",1)[-1])
    if regression!={"ok":True,"tests":49,"skipped":0,"failures":0,"errors":0}:raise ValueError("prior regression did not pass")
    (a.evidence/"TEST_RESULTS.json").write_text(json.dumps(dict(original_regression=regression,
        original_regression_method="./ncdr test with original EUZ for both integration variables, rerun on Mac",
        n221_checks=len(results),n221=results),indent=2)+"\n")
if __name__=="__main__": main()
