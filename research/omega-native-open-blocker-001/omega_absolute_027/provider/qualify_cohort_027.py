"""Compare bounded EditionSession reads to actual producer files. Publishes digests/counters only."""
import argparse
import hashlib
import json
from pathlib import Path
import resource
import struct
import sys
import time
from collect_027 import collect,collect_policy,collect_replica
from regional_session_027 import Bundle,CHUNK,check,enc,pack,read_s5

def run(base,root,args):
    begin=time.monotonic()
    required={'mp0','civic','s7','view_receipt','view_index','cells','expected'}
    check(required<=set(args)<=required|{'replica','policy'},'unknown or missing producer parameter')
    ids=collect(**{k:args[k] for k in required})
    if 'replica' in args:ids=collect_replica(ids,**args['replica'])
    if 'policy' in args:ids=collect_policy(ids,**args['policy'])
    prof,geo,layout,members=ids
    pin=pack(base,root,*ids)
    rows=[];boundary=0
    with Bundle(base,root,pin) as s:
        for key,(source,size,h) in sorted(members.items()):
            item=s.stat(key)
            with s.open(key) as a,s.open(key) as b,open(source,'rb') as c:
                dig=hashlib.sha256()
                for n in sorted(set(max(0,min(size,i)) for i in (0,1,2047,2048,8191,8192,65535,65536,CHUNK-1,CHUNK,size-3,size))):
                    a.seek(n);c.seek(n)
                    check(a.read(9)==c.read(9) and b.tell()==0,'boundary mismatch/second cursor moved');boundary+=1
                a.seek(0);c.seek(0);got=0
                while x:=b.read(65537):
                    check(a.read(len(x))==x==c.read(len(x)),'producer and opens disagree')
                    got+=len(x);dig.update(x)
                check(got==size==item['size'] and dig.hexdigest()==h==item['sha256'] and a.read(1)==b.read(1)==c.read(1)==b'','SHA/size/EOF differs')
                rows.append({'key':key,'size':size,'sha256':h})
        with s.open('MP0.S5') as f,members['MP0.S5'][0].open('rb') as raw:
            slots=s.stat('MP0.S5')['size']//8
            chosen=set([0,slots//2,slots-1]); inds=set()
            for i in chosen:
                raw.seek(i*8);check(read_s5(f,i)==struct.unpack('<HHI',raw.read(8)),'S5 stream decode differs');inds.add(i)
        from view_027 import View
        with s.open('FEA.VIEW') as index,s.open('FEA.CELLS') as cells:
            view=View(index,cells);check(view.pin==s.stat('FEA.CELLS')['sha256'],'foreign FEA subscriber')
            hits,metrics=view.query(view.rows[len(view.rows)//2][5])
    return {'schema':'ncdr.027.three-source-read/1','scope':'LAB_OFFLINE','profile':prof,'layout':layout,'geometry_sha256':geo,
            'edition_pin':pin,'producer_pins':dict(args['expected'],**({'replica':args['replica']['expected_build_pin']} if 'replica' in args else {}),**({'policy':args['policy']['expected_policy_receipt_pin']} if 'policy' in args else {})),'member_count':len(rows),'member_sha256':rows,'bytes_per_pass':sum(r['size'] for r in rows),
            'full_matching_passes':{'independent_session_opens':2,'producer_file_stream':1},'boundary_positions':boundary,'s5_slots_checked':len(inds),
            'viewport':metrics,'wall_s':round(time.monotonic()-begin,3),'process_maxrss_kib_linux':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            'native_gates_advanced':0,'status':'BLOCKER 001 / NO_GO'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('base',type=Path);p.add_argument('source_spec',type=Path);p.add_argument('new_private_root',type=Path)
    q=p.parse_args();sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'navigation'))
    print(json.dumps(run(q.base,q.new_private_root,json.loads(q.source_spec.read_bytes())),indent=2,sort_keys=True))
if __name__=='__main__':main()
