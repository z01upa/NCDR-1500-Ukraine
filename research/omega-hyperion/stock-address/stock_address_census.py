"""Read three ordinary legacy reference tables; emit only aggregate data."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
from src.readers.ncdx_container import decode_bytes

def size_guard(p, limit):
    if not 0 < p.stat().st_size <= limit:
        raise ValueError("unexpected physical size: " + p.suffix)
    return p.read_bytes()

def run(rd, cty):
    a=size_guard(rd,128<<20)
    b=size_guard(cty,32<<20)
    idx,c=decode_bytes(b,max_logical_bytes=64<<20)
    typ,n,data_size=struct.unpack_from("<HII",a,84)
    m=struct.unpack_from("<I",c,86)[0]
    d={"RD":{"bytes":len(a),"kind":typ,"count":n,"sha256":hashlib.sha256(a).hexdigest()},
       "CTY":{"bytes":len(b),"logical_bytes":len(c),"count":m,"blocks":idx.block_count,"sha256":hashlib.sha256(b).hexdigest()}}
    d["RD"]["exact_blackbox_stride60"]=n>0 and data_size==len(a)==94+60*n
    d["CTY"]["exact_blackbox_stride178"]=m>0 and len(c)==94+178*m
    if d["RD"]["exact_blackbox_stride60"] and d["CTY"]["exact_blackbox_stride178"]:
        disk_city=Counter(struct.unpack_from("<I",a,i)[0] for i in range(94,len(a),60))
        disk_plus4=Counter(struct.unpack_from("<I",a,i+4)[0] for i in range(94,len(a),60))
        cty_words=Counter(struct.unpack_from("<I",c,i)[0] for i in range(94,len(c),178))
        d["crosscheck"]={"rd_disk_plus0_zero":disk_city[0],
            "rd_disk_plus0_in_cty_ordinal_range":sum(v for k,v in disk_city.items() if 0<=k<m),
            "rd_disk_plus0_matches_cty_plus0_word":sum(v for k,v in disk_city.items() if k in cty_words),
            "rd_disk_plus0_distinct":len(disk_city),
            "only_rd_row_zero_has_city_zero":disk_city[0]==1 and struct.unpack_from("<I",a,94)[0]==0,
            "rd_disk_plus4_nonzero_matches_cty_plus0_word":sum(v for k,v in disk_plus4.items() if k and k in cty_words),
            "cty_plus0_distinct":len(cty_words),
            "cty_plus0_equals_row_ordinal":sum(struct.unpack_from("<I",c,94+178*i)[0]==i for i in range(m))}
    if rd.name=="EU.RD" and len(a)==9017674:
        d["archived_SH4_control"]={"rd_ordinal":116291,"rd_disk_plus0_u32":struct.unpack_from("<I",a,94+60*116291)[0],"expected_native_output_plus4":23064}
    return d

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("originals_root",type=Path)
    base=ap.parse_args().originals_root
    rows={}
    for region,dirn,stem,road in [("SW","SW","EUZ","EU"),
        ("Italy","OPEL NCDx Italia 2010-2011","IZ","I"),
        ("Scandinavia","OPEL NCDx Scandinavia 2010-2011","SCZ","SC")]:
        d=base/dirn/"DB"
        rows[region]=run(d/(road+".RD"),d/(stem+".CTY"))
    print(json.dumps({"scope":"STATIC_STOCK_FORMAT_CENSUS__NO_NATIVE_REGISTRATION", "regions":rows},sort_keys=True,indent=2))
if __name__=="__main__":
    main()
