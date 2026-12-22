"""Observe refusals on mismatched real private historical laboratory editions (no original media edits)."""
import contextlib,json,sys,tempfile
from pathlib import Path
from sparse_assembly_031 import verify
def run(geo,sdir,metric,candidate=None):
    sdir=Path(sdir);tests=[]
    for count in (1,3):
        for sp,ext in [('a','b'),('b','a')]:
            a=sdir/f'{count}-{sp}-1-029.NON_DRIVABLE.sqlite';b=sdir/f'{count}-{ext}-1-031.NON_DRIVABLE.sqlite'
            if not (a.exists() and b.exists()):continue
            try:verify(geo,a,b,metric)
            except ValueError as e:
                if str(e)!='cross-edition refusal':raise
                tests.append({'parcels':count,'input_layout':sp,'target_layout':ext,'actual_result':'REFUSED_BEFORE_FIELDS'})
            else:raise RuntimeError('false admission of mismatched editions')
    if candidate:
        # Keep the full real source cohort, change one claim about authority, not its valid physical slot.
        lines=Path(candidate).read_text().splitlines();first=json.loads(lines[0]);first['physical_emission_authorized']=True
        lines[0]=json.dumps(first,sort_keys=True)
        with tempfile.NamedTemporaryFile('w',suffix='.jsonl') as copy:
            copy.write('\n'.join(lines)+'\n');copy.flush()
            try:verify(geo,sdir/'3-a-1-029.NON_DRIVABLE.sqlite',sdir/'3-a-1-031.NON_DRIVABLE.sqlite',metric,copy.name)
            except ValueError as e:
                if str(e)!='unwitnessed S4 must remain HELD':raise
                tests.append({'parcels':3,'layout':'a','actual_result':'REFUSED_UNWITNESSED_S4_PROMOTION','candidate_row_count':len(lines)})
            else:raise ValueError('candidate falsely promoted')
    if not tests:raise ValueError('no real paired input')
    return {'tests':tests,'scope':'LAB-only A/B matched-source but foreign physical generation; no native testing'}
if __name__=='__main__':
    print(json.dumps(run(Path(sys.argv[1]),Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4] if len(sys.argv)>4 else None),sort_keys=True,indent=2))
