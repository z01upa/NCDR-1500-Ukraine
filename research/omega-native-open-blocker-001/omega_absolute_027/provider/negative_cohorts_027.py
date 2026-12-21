"""Substitute authentic producer editions one component at a time; never touch originals."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile
from regional_session_027 import Bundle,pack
from collect_027 import collect,collect_replica,collect_policy
def review(base,spec_a,spec_b,dir_a,pin_a,dir_b,pin_b):
    a,b=(json.loads(Path(p).read_bytes()) for p in (spec_a,spec_b));keys=['mp0','civic','s7','view_receipt','view_index','cells','expected']
    def args(a):return {k:a[k] for k in keys}
    results={}
    def reject(label,op,fragment):
        try:op()
        except (ValueError,OSError) as ex:
            if fragment not in str(ex):raise
            results[label]=str(ex)
        else:raise RuntimeError('promotion unexpectedly accepted: '+label)
    for k in ['mp0','civic','s7']:
        x=args(a);x[k]=b[k];x['expected']=dict(a['expected']);x['expected'][k]=b['expected'][k]
        reject('intact_foreign_'+k,lambda:collect(**x),'mixed civic/physical layout')
    c=collect(**args(a))
    reject('foreign_replica_owner',lambda:collect_replica(c,**b['replica']),'foreign replica')
    with Bundle(base,dir_a,pin_a) as sa,Bundle(base,dir_b,pin_b) as sb:
        for k in ('MP0.S5','S7.FIELDS','FEA.CELLS','NAV.POLICY'):
            reject('foreign_binding_'+k,lambda:sa.open(sb.bind(k)),'foreign edition')
        same_payload_key='FEA.CELLS'
        if sa.stat(same_payload_key)['sha256']!=sb.stat(same_payload_key)['sha256']:raise AssertionError('requires same bytes fixture')
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);root=d/'no-generation'; orig,n,h=c[3]['S7.FIELDS'];p=d/'bad';src=Path(orig).read_bytes();p.write_bytes(src[:-1])
        def with_bad():return pack(base,root,*c[:3],{**c[3],'S7.FIELDS':(p,n,h)})
        reject('truncated_actual_S7',with_bad,'length mismatch')
        p.write_bytes(src[:-1]+bytes([src[-1]^1]));reject('same_size_changed_S7',with_bad,'source pin mismatch')
        if root.exists():raise AssertionError('failed generation was published')
        policy=dict(a['policy']);r=json.loads(Path(policy['policy_receipt']).read_bytes())
        r['source_sha256']='e'*64;p=d/'policy.json';p.write_text(json.dumps(r));policy.update(policy_receipt=str(p),expected_policy_receipt_pin=hashlib.sha256(p.read_bytes()).hexdigest())
        reject('policy_text_redeclares_different_source',lambda:collect_policy(c,**policy),'foreign semantic generation')
    return {'schema':'ncdr.027.provider-negative-editions/1','refusal_count':len(results),'reasons':results,'publication_on_failure':False,'native':False}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('base','spec_a','spec_b','dir_a','pin_a','dir_b','pin_b'):p.add_argument(n)
    print(json.dumps(review(**vars(p.parse_args())),indent=2,sort_keys=True))
if __name__=='__main__':main()
