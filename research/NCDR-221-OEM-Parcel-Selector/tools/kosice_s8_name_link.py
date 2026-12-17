#!/usr/bin/env python3
"""Verify the actual EUZ block1770 S8 → IOF → RL name bridge, read-only."""
import argparse
from collections import defaultdict
import hashlib
from pathlib import Path
import struct
import sys
import json

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import mp0
from tools.audit_road_name_index import logical_file
from tools.first_street_gate import EUZ, SH4, digest


def s8_projection(data):
    if len(data)%11:
        raise ValueError("nonaligned disk records")
    return b"".join(data[i:i+3]+b"\xa5"+data[i+3:i+11] for i in range(0,len(data),11))


def verify(source, checkout, module_root=None):
    if digest(source)!=EUZ:
        raise ValueError("unexpected EUZ source")
    sys.path.insert(0,str(checkout))
    from src.readers.ncdx_container import read_index, iter_decoded_blocks
    rl,rhash,(rtype,rn)=logical_file(source.with_suffix(".RL"),iter_decoded_blocks,read_index)
    iof,ihash,(itype,n)=logical_file(source.with_suffix(".IOF"),iter_decoded_blocks,read_index)
    if rtype!=21 or itype!=21 or len(rl)!=94+rn*61 or len(iof)!=94+n*6:
        raise ValueError("unexpected name-table profile")
    raw=mp0.raw_block(source,1770)
    s,c=zip(*struct.iter_unpack("<HH", raw[:44]))
    data=raw[s[8]:s[9]]
    if c[8]!=69 or len(data)!=69*11:
        raise ValueError("unexpected S8 layout")
    rows=[]
    for i in range(69):
        rec=data[i*11:(i+1)*11]
        edge=struct.unpack_from("<H",rec)[0]
        name_key=struct.unpack_from("<I",rec,3)[0]
        if edge>=c[5] or name_key>=n:
            raise ValueError("S8 key outside observed target ranges")
        rows.append(dict(row=i,edge_key=edge,iof_candidate=name_key,disk=rec.hex()))
    keys={row["iof_candidate"] for row in rows}
    names=defaultdict(list)
    for ordinal in range(rn):
        at=94+61*ordinal
        k=struct.unpack_from("<I",rl,at)[0]
        if k in keys:
            name=rl[at+7:at+61].split(b"\0",1)[0].decode("cp1250",errors="replace")
            names[k].append({"rl_record":ordinal,"name":name})
    if any(not names[row["iof_candidate"]] for row in rows):
        raise ValueError("one or more S8 keys have no RL alias")
    controls=[]
    for e,expected_key,expected_name in ((314,116291,"ZIZKOVA"),(319,116308,"STUROVA")):
        matches=[row for row in rows if row["edge_key"]==e and row["iof_candidate"]==expected_key]
        if len(matches)!=1 or not any(a["name"]==expected_name for a in names[expected_key]):
            raise ValueError("the two independently named control rows do not match")
        item=matches[0]
        item["iof_row_bytes"]=iof[94+6*expected_key:94+6*(expected_key+1)].hex()
        item["rl_aliases"]=names[expected_key]
        controls.append(item)
    result=dict(block=1770,scope="Existing name links, not OEM search execution and not a write specification",
                rl_sha256=rhash,iof_sha256=ihash,s8_rows_with_rl_alias=69,pinned_controls=controls)
    if module_root:
        root=Path(module_root); code=root/"modules"/"NavigationRem.dll"/"section_0.bin"
        if digest(code)!=SH4:
            raise ValueError("unexpected OEM code hash")
        sys.path.insert(0,str(root))
        from verify_graph_readers import Machine
        got,stats=Machine().run(0x0304DA98,data,69,69*12)
        if got!=s8_projection(data) or stats["memcpy_hooks"]:
            raise ValueError("S8 OEM reader did not match projection or required a hook")
        result["original_oem_s8_reader"]=dict(entry="0x0304DA98",
              bytes_sha256=hashlib.sha256(got).hexdigest(),stats=stats,
              controls=[dict(edge=struct.unpack_from("<H",got,r["row"]*12)[0],
                             iof=struct.unpack_from("<I",got,r["row"]*12+4)[0]) for r in controls])
    return result


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source",type=Path,required=True)
    ap.add_argument("--checkout",type=Path,required=True)
    ap.add_argument("--module-root",type=Path)
    a=ap.parse_args()
    print(json.dumps(verify(a.source,a.checkout,a.module_root),indent=2,ensure_ascii=False))
