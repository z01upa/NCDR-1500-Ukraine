"""BeNeLux-only validation of the claim reader using recoverable observed labels.

Not a test of city inference. Never exports original resources, rows or labels.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json, sys
from hashlib import sha256
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/"evidence/omega-genesis/pdx_reader"))
from pdx_inspect import FIELDS, inflate, row
from cty_binding import verify_binding

PINS=('c18a135b1ae7c1bca715bd426a01bff2d508bf34e4b961163581b535898e7da7',
      '40e21b32ecf63790e93cff080601e60b949e162287abe120d8e2a0a0059d7726')
def digest(b): return sha256(b).hexdigest()
def run(root):
    packed=[(root/x).read_bytes() for x in ('BNLZ.CTY','BNLZ.PDX')]
    if tuple(map(digest,packed))!=PINS: raise ValueError('wrong original reference pin')
    c,p=[inflate(x)[0] for x in packed]
    if c[:64]!=p[:64]:raise ValueError('matched dataset prefix required')
    h=FIELDS.unpack_from(p,94)
    i,end=h[11],h[13]
    records=[c[i:i+178] for i in range(94,len(c),178)]
    labels=defaultdict(list)
    for k,r in enumerate(records):
        labels[r[34:70].split(b'\0',1)[0]].append(k)
    rows=[]; claims=[]; modes=Counter(); negative=None
    while i<end:
        hit,i=row(p,i,end)
        k=hit.city_key
        if not 0<=k<len(records):raise ValueError('out-of-range city')
        record=records[k]
        name=record[34:70].split(b'\0',1)[0]
        mode='exact' if hit.city==name else 'before_comma'
        claim=(k,digest(record),mode)
        rows.append(hit); claims.append(claim); modes[mode]+=1
        if negative is None and mode=='exact':
            from dataclasses import replace
            sibling=next((j for j in labels[name] if j!=k and records[j]!=record),None)
            if sibling is not None:
                negative=(replace(hit,city_key=sibling),(sibling,claim[1],mode))
    if i!=end or len(rows)!=h[10] or negative is None:raise ValueError('layout/control missing')
    pin=digest(c)
    r=verify_binding(c,pinned_cty_sha256=pin,candidate_cty_sha256=pin,rows=rows,claims=claims)
    try:
        verify_binding(c,pinned_cty_sha256=pin,candidate_cty_sha256=pin,rows=[negative[0]],claims=[negative[1]])
    except ValueError as e:
        if str(e)!='wrong CTY record': raise
    else: raise ValueError('homonym mutation accepted')
    return dict(**r,modes=dict(modes),same_label_wrong_ordinal_rejected=True)
if __name__=='__main__':
    print(json.dumps(run(Path(sys.argv[1])),indent=2))
