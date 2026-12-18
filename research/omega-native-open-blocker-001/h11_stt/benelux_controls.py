"""Verify four predeclared public place-name lookups against the pinned CD_7184."""
import argparse
from hashlib import file_digest
import json
from pathlib import Path
from struct import unpack_from

from audit_original_headers import ISOS, directory, entry, read, resource
from audit_hierarchy_runs import rows

CONTROLS = {
    b"ZWIJNDRECHT(B)": 10, b"ZWIJNDRECHT(NL)": 13,
    b"OOSTERHOUT(GELDERLAND)": 13, b"OOSTERHOUT(NOORD-BRABANT)": 13,
}


def verify(path):
    with path.open("rb") as f:
        if file_digest(f,"sha256").hexdigest() != ISOS["7184"]:
            raise ValueError("wrong BeNeLux edition")
        db = directory(f,directory(f,entry(read(f,32768,2048)[156:]))["DB"])
        ext = {name.rsplit(".",1)[-1]: span for name,span in db.items()}
        cl,cty,cny,stt = (resource(f,ext[k],True)[0] for k in ("CL","CTY","CNY","STT"))
    # Bounds are the declared logical row tables, never ISO padding.
    cty_rows,cny_rows,stt_rows=(rows(b,s,k) for b,s,k in
                              ((cty,178,3),(cny,174,12),(stt,114,13)))
    result = {}
    for at in rows(cl,44,19):
        label = cl[at+4:at+40].split(b"\0",1)[0]
        if label not in CONTROLS:
            continue
        city, = unpack_from("<I",cl,at)
        sub, = unpack_from("<I",cty,cty_rows[city]+4)
        stt_id, = unpack_from("<H",cny,cny_rows[sub]+2)
        upper, = unpack_from("<H",stt,stt_rows[stt_id]+60)
        if label in result or upper != CONTROLS[label]:
            raise ValueError("unexpected control join")
        result[label] = (stt_id,upper)
    if set(result) != set(CONTROLS):
        raise ValueError("missing exact search label")
    if result[b"OOSTERHOUT(GELDERLAND)"][0] == result[b"OOSTERHOUT(NOORD-BRABANT)"][0]:
        raise ValueError("within-group pair has same STT")
    return {k.decode("ascii"): v[1] for k,v in sorted(result.items())}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iso",type=Path)
    print(json.dumps(verify(parser.parse_args().iso),indent=2))
