"""SHA-256 for reviewed source and aggregate receipts, never private input bytes."""
import argparse
import hashlib
import json
from pathlib import Path

BASE = "ba7a065e29b121d5e3042fecd96a658ebe558119"

MANIFEST = "SHA256-MANIFEST.json"
TEXT = {".py",".md",".json",".txt",".sh",".s",".S",".c",".h",".log",".SHA256",".ld"}


def manifest(root):
    files={}
    for p in sorted(root.rglob("*")):
        if p.is_symlink(): raise ValueError(f"symlink not publishable: {p.name}")
        if p.is_dir(): continue
        if p == root/MANIFEST: continue
        if not p.is_file() or (p.suffix not in TEXT and p.relative_to(root).as_posix() != "navigation/fixtures/closed-junction.osm") or p.stat().st_size>500000:
            raise ValueError(f"not reviewed text: {p.name}")
        b=p.read_bytes()
        if b"\0" in b: raise ValueError(f"not textual: {p.name}")
        b.decode("utf-8")
        files[p.relative_to(root).as_posix()]={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
    return {"base":BASE,"scope":"source and aggregate evidence only","native_acceptance":False,
            "release":"NO_GO","files":files}


if __name__=="__main__":
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("root",type=Path)
    a.add_argument("--check",action="store_true")
    p=a.parse_args()
    d=manifest(p.root)
    if p.check:
        if d != json.loads((p.root/MANIFEST).read_bytes()): raise ValueError("manifest mismatch")
        print(len(d["files"]),"files verified")
    else: print(json.dumps(d,sort_keys=True,indent=2))
