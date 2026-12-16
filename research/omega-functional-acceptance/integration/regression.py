"""Replay independent file/field assertions against pinned OEM lab transcripts, not stock startup."""
import argparse, hashlib, json, struct
from pathlib import Path
from ncdr_mac.zip1 import decode_bytes

PIN={
    'names':'64c62b72235ae1172be186ec4162da96bd0e822ab7151f1cd392602219ca330d',
    'old_trace':'c6cfeb7f1f96e685db466afcbfd88ccebbfd1deac2446d8aae3ae354810d8a4b',
    'new_trace':'faf749b10f54534135883b9effe61a2de27cafa2eb803df88b5342ad7b2e67cf',
    'old_rd':'1f43abce3f4f1cce30a7e2a01b4e1d4c1faa7a0e65599ccdb311e2aec257eca9',
    'new_rd':'f39594bdcfb71378882372915374cc958f86d48c961fd965f87fb9a65a88b3cb',
    'cty':'99719c98ab982b13aa3bb7ebf1d12a5edde04413828303e33cd22193c88eda07',
}
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,what):
    if not ok:raise ValueError(what)
def bind_receipt(before,fix,old,new,cty):
    records=[]
    for a,b in zip(before['results'],fix['results'],strict=True):
        x,y=a['rd'],b['rd']; key=x['input_key']
        need(key==y['input_key'] and a['road']==b['road'] and a['cty']==b['cty'],'relayed identity drift')
        for trace,data in ((x,old),(y,new)):
            need(trace['output_u32']==[key,0] and trace['n']==1 and trace['result']==0 and trace['boundary'] is None,'unproven reader result')
            need([(q['offset'],q['size']) for q in trace['reads']]==[(0,94),(94+60*key,60)],'RD read mismatch')
            for q in trace['reads']:
                need(sha(data[q['offset']:q['offset']+q['size']])==q['sha256'],'wrong RD bytes')
            corners=trace['output_words'][13:]
            need(len(corners)==4,'truncated rectangle')
            u,v,du,dv=struct.unpack_from('<iiii',data,94+60*key+8)
            need(corners==[u,v,u+du,v+dv],'RD rectangle transfer')
        for q in a['cty']['reads']:
            need(sha(cty[q['offset']:q['offset']+q['size']])==q['sha256'],'wrong CTY bytes')
        need(x['output_words'][:13]==y['output_words'][:13] and x['output_words'][13:]!=y['output_words'][13:],'not a geometry-only output change')
        records.append([key,a['road'],a['cty']['label']])
    return records
def check(d):
    need({k:sha(v) for k,v in d.items()}==PIN,'untrusted or cross-revision artifact')
    n,a,b=[json.loads(d[k]) for k in ('names','old_trace','new_trace')]
    need(not n['hardware'] and not n['registration'],'overstated scope')
    cty=decode_bytes(d['cty'])[1]
    r=bind_receipt(a,b,d['old_rd'],d['new_rd'],cty)
    need(r==[[e['road']['road_id'],e['road']['name'],e['city']['name']] for e in n['cases']],'lost native name control')
    need(n['negative']['status']=='0x80910000' and 'LABz.rl' not in n['negative']['files'],'missing prefix control')
    return dict(replayed_transcript_assertions=len(r),record_keys=[v[0] for v in r],
                native_executions_in_this_test=0,registration=False,hardware=False,release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in PIN:p.add_argument(k,type=Path)
    a=p.parse_args()
    raw={k:v.read_bytes() for k,v in vars(a).items()}
    report=check(raw)
    for variant in (dict(raw,new_rd=raw['old_rd']),dict(raw,names=raw['names']+b'\n')):
        try:check(variant)
        except ValueError:pass
        else:raise ValueError('negative control passed')
    report['negative_controls']=2
    print(json.dumps(report,indent=2,sort_keys=True))
