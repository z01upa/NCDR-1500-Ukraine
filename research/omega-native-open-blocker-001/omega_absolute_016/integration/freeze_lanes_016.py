#!/usr/bin/env python3
"""Output the reviewed lane lock from canonical public receipts, not execution directives."""
from hashlib import sha256
import json
from pathlib import Path
from map_factory_016 import BASE,ENTRY,packed,need

ROOT=Path(__file__).resolve().parent.parent
SOURCES={
 "platform":("linux_threads_016.c","linux_threads_016_start.S"),
 "provider":("fileprobe_posix_016.c","fileprobe_016.c"),
 "road":("ROAD-FIXTURE-016.json","road_controls_016.py","road_readback_016.py"),
 "navigation":("fictional_route_control_016.py",),
 "resources":("address_handoff_016.py","pdx_read_016.py"),
 "atlas":("fnt_bitmap_016.py",),
}
RECEIPT=dict(platform="LINUX-R2D-THREADS-016.json",provider="PROVIDER-FILE-016.json",
             road="AUTHOR-ROAD-016.json",navigation="NAV-GOAL-ENCOUNTER-016.json",
             resources="AUTHOR-PDX-016.json",atlas="ATLAS-DISPLAY-016.json")
EXTRAS={"road-comparator":"navigation/FICTIONAL-ROUTE-CONTROL-016.json",
        **{"address-"+x:"resources/ADDRESS-HANDOFF-016-"+x+".json" for x in "AB"}}

def digest(name):
    return sha256((ROOT/name).read_bytes()).hexdigest()

def main():
    r={"schema":"omega016-pins-v1","base_commit":BASE,"lanes":{},
       "additional":{k:digest(n) for k,n in EXTRAS.items()}}
    for lane,entry in ENTRY.items():
        doc=(ROOT/lane/RECEIPT[lane]).read_bytes()
        need(isinstance(json.loads(doc),dict),"receipt must be an object")
        r["lanes"][lane]={"code":{f:digest(f) for f in [entry,*(lane+"/"+v for v in SOURCES[lane])]},
                          "stdout_sha256":sha256(doc).hexdigest()}
    print(packed(r).decode(),end="")

if __name__=="__main__": main()
