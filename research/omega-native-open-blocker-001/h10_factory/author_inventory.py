"""Compare H6 city artifacts against a lab A–Z coverage baseline, never a keyboard."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys,zipfile

from h5_verify import decode_zip1
from abc_lab import latin_projection

PINS={"kharkiv":"fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d",
      "greater":"b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c"}
SLOTS={"CTY":(178,34,70),"CL":(44,4,40),"RD":(60,24,60),"RL":(61,7,53)}


def inventory(profile,path):
    data=Path(path).read_bytes()
    if sha256(data).hexdigest()!=PINS[profile]:
        raise ValueError("wrong exact H6")
    with zipfile.ZipFile(path) as z:
        entries=json.loads(z.read("H6-MANIFEST.json"))["resources"]
        results={}
        for kind,(stride,start,end) in SLOTS.items():
            if kind not in entries: continue
            blob=z.read(entries[kind]["path"])
            if blob.startswith(b"zip\x01"):blob=decode_zip1(blob)[0]
            _,n,_=unpack_from("<HII",blob,84)
            if 94+n*stride!=len(blob):raise ValueError("wrong logical size")
            seen=Counter(c for i in range(n) for c in blob[94+i*stride+start:94+i*stride+end].split(b"\0",1)[0])
            results[kind]={"rows":n,"distinct_storage_bytes":sorted(seen),
                           "outside_uppercase_ascii":{str(c):seen[c] for c in sorted(seen) if not 65<=c<=90}}
    return {"storage_only":results,"absent_label_resources":sorted(set(SLOTS)-set(results)),
            "observed_common_projection":latin_projection().decode(),
            "lab_projection_covers_measured_storage":all(set(row["distinct_storage_bytes"])<=set(latin_projection()) for row in results.values()),
            "whole_order_proven":False,"native_selectable_set_proven":False,"native_terminal":None,
            "native_prefix":None,"full_abc_emitted":False,"release":"NO_GO"}


if __name__=="__main__":
    print(json.dumps({p:inventory(p,s) for p,s in (x.split("=",1) for x in sys.argv[1:])},indent=2,sort_keys=True))
