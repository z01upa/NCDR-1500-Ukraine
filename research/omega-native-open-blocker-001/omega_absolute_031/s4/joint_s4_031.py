"""Clean twins, real H26 or dated spans, and genuine negative readbacks of head-relative masks."""
from pathlib import Path
import argparse,copy,json
from dated_s4_compiler_031 import run,reread,ro,single,hashfile,authorize_dated_emission
def audit(geometry,spans,work,out):
    work.mkdir(exist_ok=True,parents=True);results=[]
    for sp in spans:
        f=work/(sp.name.removesuffix('-029.NON_DRIVABLE.sqlite').removesuffix('.NON_DRIVABLE.sqlite')+'.partial.jsonl')
        r=run(geometry,sp,f);g=ro(geometry);t=ro(sp);ones=single(g);pin=hashfile(sp);ref=next(map(json.loads,f.open()),None);neg={}
        if ref:
            variants={'attempted_physical_promotion':('physical_emission_authorized',True),'foreign_edition':('edition','00'*32),'wrong_local_head':('local_s0_slot',ref['local_s0_slot']+1),'unrelated_typed_id':('typed_node',-1),'missing_S5_key':('edge',ref['edge']+'-wrong'),'unrelated_S5_slot':('physical_s5_slot',ref['physical_s5_slot']+1)}
            for kind,(field,value) in variants.items():
                x=copy.deepcopy(ref);x[field]=value
                try:reread(g,t,pin,[x],ones)
                except (ValueError,TypeError,IndexError):neg[kind]='REJECTED'
                else:raise AssertionError(kind)
            x=copy.deepcopy(ref);x['head_relative_candidate_masks'].append([1,255,0])
            try:reread(g,t,pin,[x],ones)
            except ValueError:neg['unconfirmed_byte1_padding']='REJECTED'
            else:raise AssertionError('unconfirmed byte')
        if ref:
            try:authorize_dated_emission(ref)
            except ValueError:neg['local_degree_1_is_not_an_authoring_witness']='REJECTED'
            else:raise AssertionError('unwitnessed dated emission')
        g.close();t.close();results.append(dict(name=sp.name,**r,negative_controls=neg))
    out.write_text(json.dumps(dict(status='DIAGNOSTIC_CANDIDATES_ONLY_ZERO_AUTHORIZED_NATIVE_FIELDS',builds=results),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('geometry',type=Path);p.add_argument('work',type=Path);p.add_argument('out',type=Path);p.add_argument('spans',nargs='+',type=Path);a=p.parse_args();audit(a.geometry,a.spans,a.work,a.out)
