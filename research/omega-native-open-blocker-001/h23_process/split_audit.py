"""Audit two-copy RD reissue after a split; never infer an address anchor."""
import json, sys
from pathlib import Path
from typed_reissue import strict_json, need, sha, canon, NEW_RD_DATA

def run(old_ledger,new_ledger,prov):
    ld=strict_json(old_ledger.read_bytes()); jd=strict_json(new_ledger.read_bytes())
    need(ld['summary']['records_sha256']==sha(canon(ld['records']))=='a7e92081cccca9fd5d9beda7cbcd5de4df51b12c43d3ee1e24cafe45c804cc89','wrong old ledger')
    need(jd['summary']['records_sha256']==sha(canon(jd['records']))=='b691f308fbf301218b4e7f12d98264da05bb5c08cadf140492afd7af4149519d','wrong new ledger')
    need(sha(canon(prov))==NEW_RD_DATA,'wrong canonical RD provenance')
    old_by={tuple(r[:4]):r for r in ld['records']}; new_by={tuple(r[:4]):r for r in jd['records']}
    need(old_by.keys()<=new_by.keys(),'older source occurrence missing')
    split={q for q,r in old_by.items() if len(r[-1])==1 and len(new_by[q][-1])>1}
    need(len(split)==641,'unexpected split cohort')
    eligible=[r for r in prov['records'] if (r[0],r[2],r[3],r[4]) in split]
    for r in eligible:
        q=(r[0],r[2],r[3],r[4])
        need(len(r[7])==2 and {tuple(c) for c in r[7]}=={tuple(c[:2]) for c in new_by[q][-1]},'fresh RD lost reciprocal after split')
    return dict(old_two_head_single_edge_now_split=len(split),split_RD_eligible_occurrences=len(eligible),
       split_RD_eligible_full_S5_refs=sum(len(r[7]) for r in eligible),split_no_RD_ownership=len(split)-len(eligible),
       unique_S5_transition_for_any_split=False,native_accepted=False)

if __name__=='__main__':
    a,b,p=map(Path,sys.argv[1:])
    print(json.dumps(run(a,b,strict_json(p.read_bytes())),indent=2,sort_keys=True))
