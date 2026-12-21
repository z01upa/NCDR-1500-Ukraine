"""Project private engineering outputs into reproducible public aggregate receipts."""
import argparse,json
from pathlib import Path
from scale_fields_027 import dump,must,sha
def load(p):return json.loads(p.read_bytes())
def collect(work,out):
 reg={};tw={};copies={};holds={};degens={}
 for n in ('h26','union'):
    records=[load(work/f'{n}-{a}.out') for a in ('a','b','a2')]
    must(records[0]['manifest']==records[2]['manifest'] and records[0]['build_sha256']==records[2]['build_sha256'],'clean repeat is not exact')
    tw[n]=load(work/f'{n}-twins.json');tw[n]['same_layout_rebuild_identical']=True
    tw[n]['repeat_build_sha256']=records[2]['build_sha256']
    reg[n]=records;copies[n]=[load(work/f'{n}-{l}-copies.json') for l in ('A','B')]
    degens[n]=load(work/f'{n}-e5.json')
    m=records[0]['manifest'];holds[n]={'logical_source':m['counts']['s5']+m['counts']['holds'],'logical_held':m['hold_reasons'],'s4_slot_holds_A':{k:v for k,v in m['s4'].items() if k!='emitted'},'s4_slot_holds_B':{k:v for k,v in records[1]['manifest']['s4'].items() if k!='emitted'},'native_permissions':0,'native_seam_transitions':0,'note':'Global source identity retained. A neutral occurrence count, a source-object count and a reference occurrence are different units.'}
 for f,x in [('STRICT-H26-TO-NEW-S5-027.json',{n:load(work/f'{n}-historical.json') for n in ('h26','union')}),('REGIONAL-COMPILATION-027.json',reg),('LOGICAL-PHYSICAL-EDITION-TWINS.json',tw),('E5-DEGENERATE-SEGMENTS.json',degens),('UNREPRESENTABLE-RECORDS-027.json',holds),('DESTINATION-COPIES-027.json',copies),('NEGATIVE-READBACK-027.json',load(work/'h26-neg.json'))]:
    (out/f).write_bytes(dump(x))
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('private_dir',type=Path);p.add_argument('receipt_dir',type=Path);a=p.parse_args();collect(a.private_dir,a.receipt_dir)
