"""Read-only PDX catalogue audit. Never exports stock labels or POI rows."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from pdx_inspect import CAT, FIELDS, inflate, require, string, unpack_from

LIBRARY = 8231
LAB_ID = 1

def catalogue(data):
    require(len(data)>=158 and data[:16].rstrip(b'\0')==b'SIEMENS'
            and unpack_from('<H',data,84)==(26,), 'PDX type')
    h = FIELDS.unpack_from(data,94)
    n,p,_,end = h[6:10]
    require(p==158 and p<end<=len(data) and 0<n<=(end-p)//42, 'catalogue extent')
    entries={}
    for _ in range(n):
        label,p=string(data,p,end)
        require(bool(label) and p+CAT.size<=end, 'truncated or empty category')
        code,rows,count1,off1,dx,dy,nx,ny,count2,off2,mode=CAT.unpack_from(data,p)
        require(code not in entries, 'duplicate category code')
        entries[code]=(label,rows,count1,count2,mode)
        p+=CAT.size
    require(p==end, 'trailing category bytes')
    return entries

def dataset(path):
    raw=path.read_bytes()
    d,_=inflate(raw)
    return sha256(raw).hexdigest(), catalogue(d)

def audit(paths, lab):
    stocks=[(path,*dataset(path)) for path in paths]
    codes=set.intersection(*(set(cat) for _,_,cat in stocks))
    reference={c:(stocks[0][2][c][0],stocks[0][2][c][-1]) for c in codes}
    stable={c for c in codes if all((cat[c][0],cat[c][-1])==reference[c] for _,_,cat in stocks)}
    result={}
    for path,sha,cat in stocks:
        label,rows,c1,c2,mode=cat[LIBRARY]
        result[path.name]=dict(sha256=sha,categories=len(cat),library_id=LIBRARY,library_mode=mode,
                               library_rows=rows,library_index_buckets=[c1,c2],synthetic_id_present=LAB_ID in cat)
    lab_sha,cat=dataset(lab)
    return dict(stock=result,common_ids=len(codes),common_label_mode=len(stable),
                library_label_and_mode_identical=LIBRARY in stable,
                lab=dict(sha256=lab_sha,code_ids=sorted(cat),rows=sum(x[1] for x in cat.values()),
                         unobserved_stock_codes=sorted(set(cat)-set.union(*(set(c) for _,_,c in stocks)))),
                category_evidence='CATALOGUE_ONLY_NOT_RUNTIME_OR_ACTIVATION',
                native_accepted=False)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('stock',nargs=3,type=Path)
    p.add_argument('--lab',required=True,type=Path)
    a=p.parse_args()
    print(json.dumps(audit(a.stock,a.lab),indent=2,sort_keys=True))
