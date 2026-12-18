"""Reject mixed producer receipts, authored tables and incorrect ZIP1 claims."""
import argparse
import json
from pathlib import Path
import shutil
import struct
from tempfile import TemporaryDirectory

from dual_pack import (
    DeflateReader, MANIFEST, emit, load_sources, need,
)

def run(archive,logical_dir,stage,alt):
    def reject(label, f, fragment):
        try:
            f()
        except ValueError as exc:
            need(fragment in str(exc),f"{label}: wrong rejection: {exc}")
            return str(exc)
        raise ValueError(f"{label}: accepted rejected control")
    report={}
    report["explicit_source_mode_required"]=reject(
        "wrong producer mode", lambda:load_sources(archive,logical_dir,not alt),"producer receipt")
    with TemporaryDirectory(prefix="h23-pack-controls-") as t:
        target=Path(t)
        for p in logical_dir.glob("DUAL.NON_DRIVABLE.*logical"):
            shutil.copyfile(p,target/p.name)
        receipt=logical_dir/"DUAL-SEARCH-EVIDENCE.json"
        wrong=dict(json.loads(receipt.read_text()))
        wrong["counts"]["source_graph_occurrences"]+=1
        local=target/receipt.name
        local.write_text(json.dumps(wrong))
        report["edited_receipt_rejected"]=reject(
            "receipt drift",lambda:load_sources(archive,target,alt),"producer receipt")
        shutil.copyfile(receipt,local)
        candidate=target/"DUAL.NON_DRIVABLE.rdlogical"
        b=bytearray(candidate.read_bytes())
        b[-1]^=1
        candidate.write_bytes(b)
        report["changed_rd_rejected"]=reject(
            "foreign RD",lambda:load_sources(archive,target,alt),"H22 RD")
    m=json.loads((stage/MANIFEST).read_text())
    c=(stage/m["resources"]["RT"]["name"]).read_bytes()
    changed=bytearray(c)
    n=struct.unpack_from("<I",changed,12)[0]
    struct.pack_into("<I",changed,12,n+1)
    with DeflateReader() as reader:
        report["zip1_max_span_rejected"]=reject(
            "incorrect max span",lambda:reader.wrap_read(bytes(changed)),"+12 max-span")
        report["short_zip1_rejected"]=reject(
            "short member",lambda:reader.wrap_read(c[:-1]),"ZIP1 data extent")
    report["refuse_overwrite"]=reject(
        "existing stage",lambda:emit(stage,{},m,False),"output already exists")
    return report

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive",type=Path)
    p.add_argument("logical_dir",type=Path)
    p.add_argument("stage",type=Path)
    p.add_argument("--reviewed-alt",action="store_true")
    a=p.parse_args()
    print(json.dumps(run(a.archive,a.logical_dir,a.stage,a.reviewed_alt),indent=2,sort_keys=True))
